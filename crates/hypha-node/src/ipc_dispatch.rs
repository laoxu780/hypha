use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use hypha_protocol::{ControlRequest, ControlResponse, RevocationList};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

use crate::handle::HyphaNodeHandle;
use crate::ipc::ControlStream;
use crate::os_route::supports_system_routes;

fn decode_crl_payload(crl_b64: &str) -> Result<RevocationList> {
    use bincode::Options;
    let raw = STANDARD
        .decode(crl_b64.trim())
        .context("invalid CRL base64")?;
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(raw.len() as u64)
        .deserialize(&raw)
        .context("invalid serialized CRL")
}

pub(crate) async fn serve_ipc_client<F, Fut>(stream: ControlStream, dispatch: F) -> Result<()>
where
    F: FnOnce(ControlRequest) -> Fut,
    Fut: std::future::Future<Output = ControlResponse>,
{
    const MAX_REQUEST_BYTES: u64 = 2 * 1024 * 1024;
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half).take(MAX_REQUEST_BYTES + 1);
    let mut line = String::new();
    let n = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        reader.read_line(&mut line),
    )
    .await??;
    if n == 0 {
        return Ok(());
    }

    let response = if n as u64 > MAX_REQUEST_BYTES || !line.ends_with('\n') {
        ControlResponse::Error {
            message: "invalid or oversized control request".into(),
        }
    } else {
        match serde_json::from_str(line.trim()) {
            Ok(request) => dispatch(request).await,
            Err(error) => ControlResponse::Error {
                message: format!("invalid control request: {error}"),
            },
        }
    };
    let mut out = serde_json::to_vec(&response)?;
    out.push(b'\n');
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        write_half.write_all(&out),
    )
    .await??;
    write_half.flush().await?;
    Ok(())
}

impl HyphaNodeHandle {
    pub async fn control(&self, req: ControlRequest) -> ControlResponse {
        let handle = self;
        match req {
        ControlRequest::Profile { profile, request } if profile.as_deref().is_none_or(|profile| profile == hypha_config::DEFAULT_PROFILE) && !matches!(*request, ControlRequest::Profile { .. }) => Box::pin(handle.control(*request)).await,
        ControlRequest::Profile { .. } | ControlRequest::ListProfiles | ControlRequest::ProfilesStatus | ControlRequest::StartProfile { .. } | ControlRequest::StopProfile { .. } | ControlRequest::RemoveProfile { .. } | ControlRequest::SetProfileDnsDomain { .. } => ControlResponse::Error { message: "multiple profiles require a daemon started with --profiles".into() },
        ControlRequest::ShowConfig => {
            let config = handle.shared.control.read().await.config.redacted();
            match toml::to_string_pretty(&config) {
                Ok(toml) => ControlResponse::RedactedConfig { toml },
                Err(_) => ControlResponse::Error { message: "could not serialize redacted configuration".into() },
            }
        }
        ControlRequest::DnsRecords => handle.dns_records().await,
        ControlRequest::SetDnsRecord { name, address } => match handle.set_dns_record(&name, address).await {
            Ok(()) => ControlResponse::Ok { message: "MagicDNS records updated".into() },
            Err(error) => error_response(error),
        },
        ControlRequest::Status => handle.status().await,
        ControlRequest::Routes => handle.routes().await,
        ControlRequest::Ping { target, count } => match handle.ping_peer(&target, count).await {
            Ok(results) => ControlResponse::Ping { results },
            Err(e) => ControlResponse::Error {
                message: e.to_string(),
            },
        },
        ControlRequest::MeshSnapshot { from } => {
            match handle.control_snapshot(from.as_deref()).await {
                Ok(snapshot) => ControlResponse::MeshSnapshot(Box::new(snapshot)),
                Err(error) => ControlResponse::Error {
                    message: error.to_string(),
                },
            }
        }
        ControlRequest::MeshMatrix => match handle.control_matrix().await {
            Ok(matrix) => ControlResponse::MeshMatrix(matrix),
            Err(error) => ControlResponse::Error {
                message: error.to_string(),
            },
        },
        ControlRequest::RemotePing { from, to, count } => {
            if from.trim().is_empty() || to.trim().is_empty() {
                ControlResponse::Error {
                    message: "source and destination are required".into(),
                }
            } else {
                match handle.ping_from(Some(&from), &to, count.clamp(1, 5)).await {
                    Ok(results) => ControlResponse::RemotePing { from, to, results },
                    Err(error) => ControlResponse::Error {
                        message: error.to_string(),
                    },
                }
            }
        }
        ControlRequest::CreateInvite {
            name,
            ip,
            is_relay,
            ttl_secs,
            replace,
        } => match handle
            .create_invite_with_replacement(name, ip, is_relay, ttl_secs, replace)
            .await
        {
            Ok((token, assigned_ip)) => match token.to_token_string() {
                Ok(token_str) => ControlResponse::Invite {
                    token: token_str,
                    assigned_ip,
                    expires_at: token.expires_at,
                },
                Err(e) => ControlResponse::Error {
                    message: e.to_string(),
                },
            },
            Err(e) => ControlResponse::Error {
                message: e.to_string(),
            },
        },
        ControlRequest::SetPaused { paused } => {
            handle.set_paused(paused).await;
            ControlResponse::Ok {
                message: if paused {
                    "mesh disconnected (paused)".into()
                } else {
                    "mesh connected".into()
                },
            }
        }
        ControlRequest::SetAcceptRoutes { enabled } => {
            match handle.set_accept_routes(enabled).await {
                Ok(()) => ControlResponse::Ok {
                    message: if enabled && !handle.readiness().await.tunnel_ready {
                        "Accept Routes requested. The tunnel is unavailable.".into()
                    } else if enabled && !supports_system_routes() {
                        "Accept Routes requested. Only traffic already entering TUN can use remote subnets. System routes are not installed.".into()
                    } else {
                        format!("Accept Routes requested: {enabled}")
                    },
                },
                Err(error) => error_response(error),
            }
        }
        ControlRequest::SetManageSystemRoutes { enabled } => {
            match handle.set_manage_system_routes(enabled).await {
                Ok(()) => ControlResponse::Ok { message: format!("Automatic system routes requested: {enabled}") },
                Err(error) => error_response(error),
            }
        }
        ControlRequest::SetSubnetRouteEnabled { cidr, enabled } => {
            match handle.set_subnet_route_enabled(&cidr, enabled).await {
                Ok(()) => ControlResponse::Ok { message: format!("Remote subnet {cidr} enabled: {enabled}") },
                Err(error) => error_response(error),
            }
        }
        ControlRequest::SetAdvertiseRoutes { routes } => {
            match handle.set_advertise_routes(routes).await {
                Ok(()) => ControlResponse::Ok {
                    message: "advertise_routes updated".into(),
                },
                Err(error) => error_response(error),
            }
        }
        ControlRequest::SetAdvertiseExitNode { enabled } => {
            match handle.set_advertise_exit_node(enabled).await {
                Ok(()) => ControlResponse::Ok { message: format!("advertise_exit_node: {enabled}") },
                Err(error) => error_response(error),
            }
        }
        ControlRequest::ApplyCrl { crl_b64 } => {
            let result = match decode_crl_payload(&crl_b64) {
                Ok(crl) => handle.apply_crl_checked(crl).await,
                Err(error) => Err(error),
            };
            match result {
                Ok(()) => ControlResponse::Ok { message: "CRL applied".into() },
                Err(error) => error_response(error),
            }
        }
        ControlRequest::CrlStatus => handle.crl_status().await,
        ControlRequest::SetExitNode { target } => match handle.set_exit_node(target.clone()).await {
            Ok(()) => ControlResponse::Ok {
                message: match target.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(t) => format!(
                        "requested Exit Node '{t}'. Check `hyphactl status` for the routing state."
                    ),
                    None => {
                        "requested Exit Node shutdown. Check `hyphactl status` for the routing state."
                            .into()
                    }
                },
            },
            Err(error) => error_response(error),
        },
        ControlRequest::ApplyAcl { policy_b64 } => {
            match handle.apply_acl_policy_b64(&policy_b64).await {
                Ok(true) => {
                    let st = handle.acl_status();
                    ControlResponse::Ok {
                        message: format!(
                            "ACL policy applied (seq={}, mode={}, rules={})",
                            st.seq.unwrap_or(0),
                            st.mode.as_deref().unwrap_or("enforce"),
                            st.rule_count
                        ),
                    }
                }
                Ok(false) => ControlResponse::Ok {
                    message: "ACL policy already up-to-date (seq not newer)".into(),
                },
                Err(e) => ControlResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        ControlRequest::AclDetail => handle.shared.acl.detail(),
        ControlRequest::AclStatus => {
            let st = handle.acl_status();
            ControlResponse::AclStatus {
                seq: st.seq,
                mode: st.mode,
                default_action: st.default_action,
                rule_count: st.rule_count,
                allowed_packets: st.allowed_packets,
                denied_packets: st.denied_packets,
                spoof_dropped: st.spoof_dropped,
                conntrack_entries: st.conntrack_entries,
            }
        }
    }
    }
}

pub(crate) fn error_response(error: anyhow::Error) -> ControlResponse {
    match error.downcast::<crate::profile_routes::Conflict>() {
        Ok(conflict) => conflict.response(),
        Err(error) => ControlResponse::Error {
            message: format!("{error:#}"),
        },
    }
}
