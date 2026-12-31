use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use anyhow::Result;
use base64::{engine::general_purpose::STANDARD, Engine};
use hypha_protocol::RevocationList;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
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
    token_digest: Option<[u8; 32]>,
}

impl ApiServer {
    pub async fn bind(listen_addr: SocketAddr, handle: HyphaNodeHandle) -> Result<Self> {
        let listener = TcpListener::bind(listen_addr).await?;
        let token_digest = handle
            .api_token()
            .await?
            .map(|token| Sha256::digest(token.as_bytes()).into());
        Ok(Self {
            listener,
            handle,
            token_digest,
        })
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
                res = self.listener.accept(), if clients.len() < 64 => {
                    let Ok((stream, peer_addr)) = res else { continue };
                    let local_port = self.listener.local_addr().map(|a| a.port()).unwrap_or(8081);
                    let h = self.handle.clone();
                    let token_digest = self.token_digest;
                    clients.spawn(async move {
                        let _ = handle_api_connection(stream, peer_addr, local_port, h, token_digest).await;
                    });
                }
            }
        }
    }
}

const MAX_HEADER: usize = 16 * 1024;
const MAX_BODY: usize = 64 * 1024;
const BAD_REQUEST: &str = "400 Bad Request";

struct RequestHead {
    method: String,
    target: String,
    authorization: Option<String>,
    body_len: usize,
    buffered_body: Vec<u8>,
}

async fn read_request_head(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
) -> Result<Option<RequestHead>, &'static str> {
    let mut buffer = Vec::new();
    let mut chunk = [0; 4096];
    let end = loop {
        let start = buffer.len().saturating_sub(3);
        let n = stream.read(&mut chunk).await.map_err(|_| BAD_REQUEST)?;
        if n == 0 {
            return if buffer.is_empty() {
                Ok(None)
            } else {
                Err(BAD_REQUEST)
            };
        }
        buffer.extend_from_slice(&chunk[..n]);
        if let Some(offset) = buffer[start..].windows(4).position(|w| w == b"\r\n\r\n") {
            break start + offset;
        }
        if buffer.len() >= MAX_HEADER {
            return Err("431 Request Header Fields Too Large");
        }
    };
    if end + 4 > MAX_HEADER {
        return Err("431 Request Header Fields Too Large");
    }
    let mut lines = std::str::from_utf8(&buffer[..end])
        .map_err(|_| BAD_REQUEST)?
        .split("\r\n");
    let mut request_line = lines.next().ok_or(BAD_REQUEST)?.split(' ');
    let method = request_line
        .next()
        .filter(|s| is_http_token(s))
        .ok_or(BAD_REQUEST)?;
    let target = request_line
        .next()
        .filter(|s| s.starts_with('/') && s.bytes().all(|b| b.is_ascii_graphic()))
        .ok_or(BAD_REQUEST)?;
    if !matches!(request_line.next(), Some("HTTP/1.0" | "HTTP/1.1"))
        || request_line.next().is_some()
    {
        return Err(BAD_REQUEST);
    }
    let mut body_len = None;
    let mut authorization = None;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .filter(|(name, value)| {
                is_http_token(name)
                    && value
                        .bytes()
                        .all(|b| b == b'\t' || (b' '..=b'~').contains(&b))
            })
            .ok_or(BAD_REQUEST)?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(BAD_REQUEST);
        }
        if name.eq_ignore_ascii_case("content-length") {
            if body_len.is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(BAD_REQUEST);
            }
            let length: usize = value.parse().map_err(|_| "413 Content Too Large")?;
            if length > MAX_BODY {
                return Err("413 Content Too Large");
            }
            body_len = Some(length);
        }
        if name.eq_ignore_ascii_case("authorization")
            && authorization.replace(value.to_owned()).is_some()
        {
            return Err(BAD_REQUEST);
        }
    }
    let body_len = body_len.unwrap_or(0);
    let buffered_body = &buffer[end + 4..];
    if buffered_body.len() > body_len {
        return Err(BAD_REQUEST);
    }
    Ok(Some(RequestHead {
        method: method.into(),
        target: target.into(),
        authorization,
        body_len,
        buffered_body: buffered_body.to_vec(),
    }))
}

fn is_http_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_|~".contains(&b) || b == 96)
}

async fn handle_api_connection(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    local_port: u16,
    handle: HyphaNodeHandle,
    token_digest: Option<[u8; 32]>,
) -> Result<()> {
    let request =
        match tokio::time::timeout(Duration::from_secs(5), read_request_head(&mut stream)).await {
            Ok(Ok(Some(request))) => request,
            Ok(Ok(None)) => return Ok(()),
            Ok(Err(status)) => {
                return write_response(&mut stream, status, "text/plain", &[])
                    .await
                    .map_err(Into::into)
            }
            Err(_) => {
                return write_response(&mut stream, "408 Request Timeout", "text/plain", &[])
                    .await
                    .map_err(Into::into)
            }
        };
    let method = request.method.as_str();
    let raw_path = request.target.as_str();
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

    if path != "/health" {
        if let Some(expected_digest) = token_digest {
            let provided = request
                .authorization
                .as_deref()
                .and_then(|header| header.split_once(' '))
                .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Bearer"))
                .map_or("", |(_, token)| token);
            let provided_digest: [u8; 32] = Sha256::digest(provided.as_bytes()).into();
            if !bool::from(provided_digest.ct_eq(&expected_digest)) {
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

    let mut body = request.buffered_body;
    let read_from = body.len();
    body.resize(request.body_len, 0);
    match tokio::time::timeout(
        Duration::from_secs(3),
        stream.read_exact(&mut body[read_from..]),
    )
    .await
    {
        Ok(Ok(_)) => {}
        Ok(Err(_)) => {
            return write_response(&mut stream, "400 Bad Request", "text/plain", &[])
                .await
                .map_err(Into::into)
        }
        Err(_) => {
            return write_response(&mut stream, "408 Request Timeout", "text/plain", &[])
                .await
                .map_err(Into::into)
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

#[cfg(test)]
mod request_tests {
    use super::*;

    #[tokio::test]
    async fn request_head_handles_fragmentation_and_rejects_ambiguous_framing() {
        let (mut sender, mut reader) = tokio::io::duplex(128);
        let writer = tokio::spawn(async move {
            sender
                .write_all(b"POST /api/ping HTTP/1.1\r\nContent-Length: 2\r\n\r")
                .await
                .unwrap();
            tokio::task::yield_now().await;
            sender.write_all(b"\n{}").await.unwrap();
        });
        let request = read_request_head(&mut reader).await.unwrap().unwrap();
        assert_eq!(request.body_len, 2);
        assert_eq!(request.target, "/api/ping");
        writer.await.unwrap();
        for input in [
            &b"POST / HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}"[..],
            &b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
            &b"POST / HTTP/1.1\r\nContent-Length: 1\r\n\r\n{}"[..],
            &b"POST / HTTP/1.1\r\nAuthorization: Bearer one\r\nAuthorization: Bearer two\r\n\r\n"[..],
        ] {
            assert_eq!(
                read_request_head(&mut &input[..]).await.err(),
                Some(BAD_REQUEST)
            );
        }
        let input = b"POST / HTTP/1.1\r\nContent-Length: 65537\r\n\r\n";
        assert_eq!(
            read_request_head(&mut &input[..]).await.err(),
            Some("413 Content Too Large")
        );
    }
}
