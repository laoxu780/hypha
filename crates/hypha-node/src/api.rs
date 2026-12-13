use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use anyhow::Result;
use base64::{engine::general_purpose::STANDARD, Engine};
use hypha_protocol::{ExitNodeStatus, RevocationList};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::acl::AclStatusSnapshot;
use crate::engine::HyphaNodeHandle;
use crate::state::TrafficSample;

#[derive(Debug, Clone, Serialize)]
pub struct MeshNodeView {
    pub id: u32,
    pub id_hex: String,
    pub name: String,
    pub virtual_ip: Ipv4Addr,
    pub is_view: bool,
    pub is_relay: bool,
    pub is_exit_node: bool,
    pub online: bool,
    pub direct: bool,
    pub direct_addr: Option<SocketAddr>,
    pub endpoints: Vec<SocketAddr>,
    pub capabilities: Vec<String>,
    pub advertised_routes: Vec<String>,
    pub rtt_ms: Option<u32>,
    pub path: Vec<String>,
    pub last_seen_secs_ago: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MeshEdgeView {
    pub from_id: u32,
    pub to_id: u32,
    pub from_name: String,
    pub to_name: String,
    pub rtt_ms: u32,
    pub direct: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct MeshRouteView {
    pub dst_name: String,
    pub dst_ip: Ipv4Addr,
    pub next_hop_name: String,
    pub direct: bool,
    pub rtt_ms: u32,
    pub cost_ms: u32,
    pub path: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MeshSubnetRouteView {
    pub cidr: String,
    pub gateway_name: String,
    pub gateway_ip: Ipv4Addr,
    pub direct: bool,
    pub rtt_ms: u32,
    pub cost_ms: u32,
    pub path: Vec<String>,
}

/// Pairwise connectivity matrix cell for any ordered pair `(from -> to)` in the mesh.
#[derive(Debug, Clone, Serialize)]
pub struct MatrixCell {
    pub from_id: u32,
    pub to_id: u32,
    pub from_name: String,
    pub to_name: String,
    pub online: bool,
    pub direct: bool,
    pub rtt_ms: Option<u32>,
    pub path: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct MeshSnapshot {
    pub network_name: String,
    pub cidr: String,
    pub dns_domain: String,
    pub access_point_name: String,
    pub access_point_ip: Ipv4Addr,
    pub view_id: u32,
    pub view_name: String,
    pub view_ip: Ipv4Addr,
    pub can_invite: bool,
    pub listen_addr: SocketAddr,
    pub listen_v6_addr: Option<SocketAddr>,
    pub external_addr: Option<SocketAddr>,
    pub uptime_secs: u64,
    pub active_exit_node: Option<String>,
    pub requested_exit_node: Option<String>,
    pub exit_node_status: ExitNodeStatus,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub total_rx_bps: u64,
    pub total_tx_bps: u64,
    pub traffic_history: Vec<TrafficSample>,
    pub nodes: Vec<MeshNodeView>,
    pub edges: Vec<MeshEdgeView>,
    pub routes: Vec<MeshRouteView>,
    pub subnet_routes: Vec<MeshSubnetRouteView>,
    pub matrix: Vec<MatrixCell>,
    pub acl: AclStatusSnapshot,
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

pub(crate) fn infer_capabilities(is_relay: bool, endpoints: &[SocketAddr]) -> Vec<String> {
    let mut caps = Vec::new();
    if is_relay {
        caps.push("Relay".into());
    }
    let mut public_v4_ips: Vec<Ipv4Addr> = Vec::new();
    let mut has_lan_v4 = false;
    let mut has_global_v6 = false;

    for ep in endpoints {
        match ep.ip() {
            IpAddr::V4(v4) => {
                if v4.is_private() {
                    has_lan_v4 = true;
                } else if !v4.is_loopback() && !v4.is_link_local() && !v4.is_unspecified() {
                    if !public_v4_ips.contains(&v4) {
                        public_v4_ips.push(v4);
                    }
                }
            }
            IpAddr::V6(v6) => {
                if (v6.segments()[0] & 0xE000) == 0x2000 {
                    has_global_v6 = true;
                }
            }
        }
    }

    if has_global_v6 {
        caps.push("IPv6".into());
    }
    if has_lan_v4 {
        caps.push("LAN".into());
    }
    if public_v4_ips.len() > 1 {
        caps.push("Multi-NAT".into());
    } else if public_v4_ips.len() == 1 && !is_relay {
        caps.push("IPv4-NAT".into());
    }
    caps
}

pub(crate) fn diagnose_pair_reason(
    online: bool,
    direct: bool,
    path: &[String],
    from_caps: &[String],
    to_caps: &[String],
) -> String {
    if !online {
        return "节点当前离线或路由不可达".into();
    }
    if direct {
        return "已建立端到端 Direct P2P 直连".into();
    }
    let via = if path.len() > 2 {
        path[1..path.len() - 1].join(" -> ")
    } else {
        "中继节点".into()
    };
    let multi_nat =
        from_caps.iter().any(|c| c == "Multi-NAT") || to_caps.iter().any(|c| c == "Multi-NAT");
    let both_v6 = from_caps.iter().any(|c| c == "IPv6") && to_caps.iter().any(|c| c == "IPv6");
    if multi_nat {
        format!("检测到多出口/对称 NAT，已自动经由 {via} 端到端加密中继")
    } else if !both_v6 {
        format!("双端 NAT 受限且无双端公网 IPv6，已自动经由 {via} 端到端加密中继")
    } else {
        format!("正在后台打洞尝试直连，当前经由 {via} 端到端加密中继")
    }
}

/// Pure headless JSON Access Point HTTP server decoupled from any Web frontend.
/// Consumed by `hypha-console`, `hypha` CLI, or any custom external monitoring/management tool.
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
            let json = serde_json::to_vec(&snap)?;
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
            let json = serde_json::to_vec(&snap)?;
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
            let msg = br#"{"error":"Not Found (this is a headless Hypha Access Point API; open hypha-console to view the Web UI)"}"#;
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

pub(crate) fn push_edge_dedup(
    edges: &mut Vec<MeshEdgeView>,
    seen: &mut HashSet<(u32, u32)>,
    from_id: u32,
    to_id: u32,
    from_name: String,
    to_name: String,
    rtt_ms: u32,
    direct: bool,
) {
    let key = if from_id < to_id {
        (from_id, to_id)
    } else {
        (to_id, from_id)
    };
    if seen.insert(key) {
        edges.push(MeshEdgeView {
            from_id,
            to_id,
            from_name,
            to_name,
            rtt_ms,
            direct,
        });
    }
}
