use std::net::{Ipv4Addr, SocketAddr};

use anyhow::Result;
use base64::{engine::general_purpose::STANDARD, Engine};
use hypha_protocol::RevocationList;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::engine::HyphaNodeHandle;

pub use hypha_protocol::{
    MatrixCell, MeshEdgeView, MeshNodeView, MeshRouteView, MeshSnapshot, MeshSubnetRouteView,
};

#[derive(Serialize)]
struct LegacyMeshSnapshot<'a> {
    access_point_name: &'a str,
    access_point_ip: Ipv4Addr,
    #[serde(flatten)]
    snapshot: &'a MeshSnapshot,
}

#[derive(Debug, Deserialize)]
struct ApiInviteReq {
    name: String,
    ip: Option<Ipv4Addr>,
    #[serde(default)]
    is_relay: bool,
    #[serde(default = "default_invite_ttl")]
    ttl_secs: u64,
    #[serde(default)]
    replace: bool,
}

fn default_invite_ttl() -> u64 {
    86400
}

#[derive(Debug, Deserialize)]
struct ApiPingReq {
    from: Option<String>,
    to: Option<String>,
    target: Option<String>,
    #[serde(default = "default_ping_count")]
    count: u32,
}

fn default_ping_count() -> u32 {
    3
}

#[derive(Debug, Deserialize)]
struct ApiCrlReq {
    crl_b64: String,
}

#[derive(Debug, Deserialize)]
struct ApiAclReq {
    policy_b64: String,
}

/// Optional HTTP management API retained for existing integrations.
pub struct ApiServer {
    listener: TcpListener,
    handle: HyphaNodeHandle,
}

impl ApiServer {
    pub async fn bind(listen_addr: SocketAddr, handle: HyphaNodeHandle) -> Result<Self> {
        let listener = TcpListener::bind(listen_addr).await?;
        Ok(Self { listener, handle })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub async fn run(self, mut shutdown: watch::Receiver<bool>) {
        let mut clients = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                _ = clients.join_next(), if !clients.is_empty() => {},
                res = self.listener.accept() => {
                    let Ok((stream, peer_addr)) = res else { continue };
                    let local_port = self.listener.local_addr().map(|a| a.port()).unwrap_or(8081);
                    let h = self.handle.clone();
                    clients.spawn(async move {
                        let _ = handle_api_connection(stream, peer_addr, local_port, h).await;
                    });
                }
            }
        }
    }
}

async fn handle_api_connection(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    local_port: u16,
    handle: HyphaNodeHandle,
) -> Result<()> {
    let mut buf = vec![0u8; 16384];
    let n = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut buf))
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or(0);
    if n == 0 {
        return Ok(());
    }

    let req_bytes = &buf[..n];
    let header_end = req_bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap_or(n);
    let header_str = String::from_utf8_lossy(&req_bytes[..header_end]);
    let mut lines = header_str.lines();
    let Some(request_line) = lines.next() else {
        return Ok(());
    };
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("/");
    let (path, query) = match raw_path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_path, None),
    };
    let from_param = query.and_then(|q| {
        q.split('&').find_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            if k == "from" && !v.is_empty() {
                decode_query_value(v)
            } else {
                None
            }
        })
    });

    if method == "OPTIONS" {
        write_response(&mut stream, "204 No Content", "text/plain", &[]).await?;
        return Ok(());
    }

    let mut content_length: usize = 0;
    let mut auth_header: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("authorization") {
                auth_header = Some(v.trim().to_string());
            }
        }
    }

    if path != "/health" {
        if let Some(expected_token) = handle.api_token().await {
            let provided = auth_header
                .as_deref()
                .and_then(|h| {
                    h.strip_prefix("Bearer ")
                        .or_else(|| h.strip_prefix("bearer "))
                })
                .unwrap_or("");
            if provided != expected_token {
                write_response(
                    &mut stream,
                    "401 Unauthorized",
                    "application/json; charset=utf-8",
                    br#"{"error":"unauthorized: invalid or missing Bearer token"}"#,
                )
                .await?;
                return Ok(());
            }
        }
        if !handle.check_http_peer_acl(peer_addr, local_port).await {
            write_response(
                &mut stream,
                "403 Forbidden",
                "application/json; charset=utf-8",
                br#"{"error":"forbidden by Mesh ACL policy"}"#,
            )
            .await?;
            return Ok(());
        }
    }

    let mut body = req_bytes[header_end..].to_vec();
    while body.len() < content_length && body.len() < 65536 {
        let mut tmp = [0u8; 4096];
        match tokio::time::timeout(std::time::Duration::from_secs(3), stream.read(&mut tmp)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(m)) => body.extend_from_slice(&tmp[..m]),
            Ok(Err(_)) => break,
        }
    }

    match (method, path) {
        ("GET", "/health") => {
            let readiness = handle.readiness().await;
            let json = serde_json::to_vec(&serde_json::json!({
                "ok": true,
                "tunnel_ready": readiness.tunnel_ready,
                "dns_addr": readiness.dns_addr,
                "dns_error": readiness.dns_error,
                "degraded": readiness.dns_error.is_some(),
            }))?;
            write_response(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                &json,
            )
            .await?;
        }
        ("GET", "/api/mesh") => {
            let snap = handle.mesh_snapshot(from_param.as_deref()).await;
            let json = serde_json::to_vec(&LegacyMeshSnapshot {
                access_point_name: &snap.local_name,
                access_point_ip: snap.local_ip,
                snapshot: &snap,
            })?;
            write_response(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                &json,
            )
            .await?;
        }
        ("GET", "/api/mesh/summary") => {
            let snap = handle.mesh_summary(from_param.as_deref()).await;
            let json = serde_json::to_vec(&LegacyMeshSnapshot {
                access_point_name: &snap.local_name,
                access_point_ip: snap.local_ip,
                snapshot: &snap,
            })?;
            write_response(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                &json,
            )
            .await?;
        }
        ("GET", "/api/mesh/matrix") => {
            let json = handle.mesh_matrix_json().await?;
            write_response(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                &json,
            )
            .await?;
        }
        ("POST", "/api/ping") => match serde_json::from_slice::<ApiPingReq>(&body) {
            Ok(req) => {
                let target = req.to.or(req.target).unwrap_or_default();
                if target.trim().is_empty() {
                    let json = serde_json::to_vec(
                        &serde_json::json!({ "error": "missing destination node (`to`)" }),
                    )?;
                    write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json; charset=utf-8",
                        &json,
                    )
                    .await?;
                    return Ok(());
                }
                let count = req.count.clamp(1, 5);
                match handle
                    .ping_from(req.from.as_deref(), target.trim(), count)
                    .await
                {
                    Ok(results) => {
                        let json = serde_json::to_vec(&serde_json::json!({
                            "from": req.from,
                            "to": target,
                            "results": results
                        }))?;
                        write_response(
                            &mut stream,
                            "200 OK",
                            "application/json; charset=utf-8",
                            &json,
                        )
                        .await?;
                    }
                    Err(e) => {
                        let json =
                            serde_json::to_vec(&serde_json::json!({ "error": e.to_string() }))?;
                        write_response(
                            &mut stream,
                            "400 Bad Request",
                            "application/json; charset=utf-8",
                            &json,
                        )
                        .await?;
                    }
                }
            }
            Err(e) => {
                let json = serde_json::to_vec(&serde_json::json!({ "error": e.to_string() }))?;
                write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json; charset=utf-8",
                    &json,
                )
                .await?;
            }
        },
        ("POST", "/api/invite") => match serde_json::from_slice::<ApiInviteReq>(&body) {
            Ok(req) => {
                let name = req.name.trim().to_string();
                if name.is_empty() {
                    let json = serde_json::to_vec(
                        &serde_json::json!({ "error": "node name cannot be empty" }),
                    )?;
                    write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json; charset=utf-8",
                        &json,
                    )
                    .await?;
                    return Ok(());
                }
                match handle
                    .create_invite_with_replacement(
                        name,
                        req.ip,
                        req.is_relay,
                        req.ttl_secs,
                        req.replace,
                    )
                    .await
                {
                    Ok((token, assigned_ip)) => match token.to_token_string() {
                        Ok(token_str) => {
                            let json = serde_json::to_vec(&serde_json::json!({
                                "token": token_str,
                                "assigned_ip": assigned_ip,
                                "expires_at": token.expires_at,
                            }))?;
                            write_response(
                                &mut stream,
                                "200 OK",
                                "application/json; charset=utf-8",
                                &json,
                            )
                            .await?;
                        }
                        Err(e) => {
                            let json =
                                serde_json::to_vec(&serde_json::json!({ "error": e.to_string() }))?;
                            write_response(
                                &mut stream,
                                "500 Internal Server Error",
                                "application/json; charset=utf-8",
                                &json,
                            )
                            .await?;
                        }
                    },
                    Err(e) => {
                        let json =
                            serde_json::to_vec(&serde_json::json!({ "error": e.to_string() }))?;
                        write_response(
                            &mut stream,
                            "400 Bad Request",
                            "application/json; charset=utf-8",
                            &json,
                        )
                        .await?;
                    }
                }
            }
            Err(e) => {
                let json = serde_json::to_vec(&serde_json::json!({ "error": e.to_string() }))?;
                write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json; charset=utf-8",
                    &json,
                )
                .await?;
            }
        },
        ("GET", "/api/acl") => {
            let status = handle.acl_status();
            let json = serde_json::to_vec(&status)?;
            write_response(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                &json,
            )
            .await?;
        }
        ("POST", "/api/acl") => match serde_json::from_slice::<ApiAclReq>(&body) {
            Ok(req) => match handle.apply_acl_policy_b64(&req.policy_b64).await {
                Ok(applied) => {
                    let status = handle.acl_status();
                    let json = serde_json::to_vec(&serde_json::json!({
                        "applied": applied,
                        "acl": status,
                    }))?;
                    write_response(
                        &mut stream,
                        "200 OK",
                        "application/json; charset=utf-8",
                        &json,
                    )
                    .await?;
                }
                Err(e) => {
                    let json = serde_json::to_vec(&serde_json::json!({ "error": e.to_string() }))?;
                    write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json; charset=utf-8",
                        &json,
                    )
                    .await?;
                }
            },
            Err(e) => {
                let json = serde_json::to_vec(&serde_json::json!({ "error": e.to_string() }))?;
                write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json; charset=utf-8",
                    &json,
                )
                .await?;
            }
        },
        ("POST", "/api/crl") => match serde_json::from_slice::<ApiCrlReq>(&body) {
            Ok(req) => {
                let decoded = STANDARD
                    .decode(req.crl_b64.trim())
                    .ok()
                    .and_then(|raw| bincode::deserialize::<RevocationList>(&raw).ok());
                match decoded {
                    Some(crl) => {
                        let applied = handle.apply_crl(crl).await;
                        let json = serde_json::to_vec(&serde_json::json!({ "applied": applied }))?;
                        write_response(
                            &mut stream,
                            if applied { "200 OK" } else { "400 Bad Request" },
                            "application/json; charset=utf-8",
                            &json,
                        )
                        .await?;
                    }
                    None => {
                        let json = serde_json::to_vec(
                            &serde_json::json!({ "error": "invalid base64 CRL payload" }),
                        )?;
                        write_response(
                            &mut stream,
                            "400 Bad Request",
                            "application/json; charset=utf-8",
                            &json,
                        )
                        .await?;
                    }
                }
            }
            Err(e) => {
                let json = serde_json::to_vec(&serde_json::json!({ "error": e.to_string() }))?;
                write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json; charset=utf-8",
                    &json,
                )
                .await?;
            }
        },
        _ => {
            let msg = br#"{"error":"Not Found"}"#;
            write_response(&mut stream, "404 Not Found", "application/json", msg).await?;
        }
    }

    Ok(())
}

fn decode_query_value(value: &str) -> Option<String> {
    let mut decoded = Vec::with_capacity(value.len());
    let mut bytes = value.as_bytes().iter().copied();
    while let Some(byte) = bytes.next() {
        decoded.push(match byte {
            b'%' => {
                let high = char::from(bytes.next()?).to_digit(16)? as u8;
                let low = char::from(bytes.next()?).to_digit(16)? as u8;
                high << 4 | low
            }
            b'+' => b' ',
            byte => byte,
        });
    }
    String::from_utf8(decoded).ok()
}

async fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}
