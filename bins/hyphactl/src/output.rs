use hypha_protocol::version::{mesh_latest_version, NodeVersionState, Version};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::commands::Endpoint;
use anyhow::{bail, ensure, Context, Result};
use hypha_protocol::{ControlRequest, ControlResponse, ExitNodeState, MeshSnapshot, PingResult};

pub fn config_path(explicit: Option<PathBuf>, writing_identity: bool) -> PathBuf {
    if let Some(path) = explicit {
        return path;
    }
    let local = hypha_config::default_config_dir().join("node.toml");
    #[cfg(unix)]
    if !writing_identity && !local.is_file() {
        let system = Path::new("/etc/hypha/node.toml");
        if system.is_file() {
            return system.to_owned();
        }
    }
    #[cfg(not(unix))]
    let _ = writing_identity;
    local
}

pub fn shell_quote(path: &Path) -> String {
    if cfg!(windows) {
        format!("'{}'", path.display().to_string().replace('\'', "''"))
    } else {
        format!("'{}'", path.display().to_string().replace('\'', "'\\''"))
    }
}

pub fn next_steps(path: &Path) {
    let config = shell_quote(path);
    let administrator = if cfg!(windows) {
        "In an Administrator terminal: "
    } else {
        "sudo "
    };
    println!("\nRun in the foreground: {administrator}hyphactl --config {config} up");
    println!(
        "Install the background service: {administrator}hyphactl --config {config} service install"
    );
}

pub fn print_json<T: serde::Serialize>(value: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

pub fn json_response(response: &ControlResponse) -> Result<()> {
    print_json(response)?;
    if let Some(message) = response.error_message() {
        bail!("{message}");
    }
    Ok(())
}

pub async fn send_ok(endpoint: &Endpoint, request: ControlRequest, json: bool) -> Result<()> {
    let response = endpoint.request(&request).await?;
    if json {
        return json_response(&response);
    }
    match response {
        ControlResponse::Ok { message } => println!("{message}"),
        ControlResponse::Error { message } => bail!("{message}"),
        other => bail!("unexpected daemon response: {other:?}"),
    }
    Ok(())
}

pub fn payload(value: &str) -> Result<String> {
    if Path::new(value).is_file() {
        return Ok(std::fs::read_to_string(value)
            .with_context(|| format!("could not read {value}"))?
            .trim()
            .into());
    }
    Ok(value.trim().into())
}

pub fn parse_exit_target(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty() && !value.eq_ignore_ascii_case("none") && !value.eq_ignore_ascii_case("off"))
        .then(|| value.to_owned())
}

pub fn timestamp(time: u64) -> String {
    hypha_config::format_unix_timestamp(time)
}

pub async fn status(
    endpoint: &Endpoint,
    json: bool,
    verbose: bool,
    watch: Option<u64>,
) -> Result<()> {
    loop {
        let response = endpoint.request(&ControlRequest::Status).await?;
        if json {
            if watch.is_some() {
                println!("{}", serde_json::to_string(&response)?);
            } else {
                json_response(&response)?;
            }
        }
        if let Some(message) = response.error_message() {
            bail!("{message}");
        }
        ensure!(
            matches!(response, ControlResponse::Status { .. }),
            "unexpected daemon response: {response:?}"
        );
        let mesh = if verbose {
            match endpoint
                .request(&ControlRequest::MeshSnapshot { from: None })
                .await
            {
                Ok(ControlResponse::MeshSnapshot(snapshot)) => Some(snapshot),
                _ => None,
            }
        } else {
            None
        };
        if !json {
            if watch.is_some() && std::io::stdout().is_terminal() {
                print!("\x1b[2J\x1b[H");
            }
            print_status(response, mesh.as_deref(), verbose);
        }
        let Some(seconds) = watch else {
            return Ok(());
        };
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(seconds)) => (),
            result = tokio::signal::ctrl_c() => return Ok(result?),
        }
    }
}

fn status_version(version: Option<&str>, latest: Option<&Version>) -> String {
    let suffix = if NodeVersionState::classify(version, latest) == NodeVersionState::Outdated {
        "*"
    } else {
        ""
    };
    format!("{}{suffix}", version.unwrap_or("-"))
}

pub(crate) fn print_status(response: ControlResponse, mesh: Option<&MeshSnapshot>, verbose: bool) {
    let ControlResponse::Status {
        network_name,
        self_id,
        self_name,
        self_ip,
        software_version,
        platform,
        listen_addr,
        external_addr,
        is_relay,
        nat_type,
        dns_domain,
        peers,
        paused,
        accept_routes,
        accept_routes_mode,
        tun_name,
        advertised_routes,
        advertise_exit_node,
        subnet_routes,
        api_addr,
        active_exit_node,
        requested_exit_node,
        exit_node_status,
        exit_nodes,
        readiness,
        ..
    } = response
    else {
        return;
    };
    let latest = mesh_latest_version(
        software_version.as_deref().into_iter().chain(
            peers
                .iter()
                .filter_map(|peer| peer.software_version.as_deref()),
        ),
    );
    println!(
        "Software: {}  |  Platform: {}",
        software_version.as_deref().unwrap_or("-"),
        platform.as_deref().unwrap_or("-")
    );
    let mode = accept_routes_mode
        .map(|mode| format!("{mode:?}"))
        .unwrap_or_else(|| {
            if accept_routes {
                "Requested".into()
            } else {
                "Off".into()
            }
        });
    let advertise_exit_node =
        advertise_exit_node || advertised_routes.iter().any(|route| route == "0.0.0.0/0");
    println!("Hypha Mesh: {network_name}  |  Self: {self_name}.{dns_domain} ({self_ip}, id={self_id:08x}{})", if paused { ", paused" } else { "" });
    println!(
        "Listen: {listen_addr}  |  IPv4 NAT: {nat_type}  |  External: {}",
        external_addr
            .map(|addr| addr.to_string())
            .unwrap_or_else(|| "discovering".into())
    );
    println!(
        "Accept Routes Mode: {mode}  |  Advertise Exit: {}",
        if advertise_exit_node { "on" } else { "off" }
    );
    if let Some(api) = api_addr {
        println!("Legacy API: {api}");
    }
    println!(
        "Exit Node requested={} effective={} ({:?})",
        requested_exit_node.as_deref().unwrap_or("off"),
        if exit_node_status.state == ExitNodeState::Unknown {
            "unknown"
        } else {
            active_exit_node.as_deref().unwrap_or("none")
        },
        exit_node_status.state
    );
    if !exit_node_status.remaining_split_routes.is_empty() {
        println!(
            "Remaining exit routes: {}",
            exit_node_status.remaining_split_routes.join(", ")
        );
    }
    if let Some(error) = exit_node_status.error {
        println!("Exit Node error: {error}");
    }
    if let Some(ready) = readiness {
        println!(
            "Tunnel: {}  |  MagicDNS: {}",
            if ready.tunnel_ready {
                "ready"
            } else {
                "inactive"
            },
            ready
                .dns_error
                .or_else(|| ready.dns_addr.map(|addr| addr.to_string()))
                .unwrap_or_else(|| "disabled".into())
        );
    }
    if !exit_nodes.is_empty() {
        println!("Available Exit Nodes: {}", exit_nodes.join(", "));
    }
    if !advertised_routes.is_empty() {
        println!("Advertising: {}", advertised_routes.join(", "));
    }
    println!();
    let headers = [
        "NAME",
        "ID (hex)",
        "VIRTUAL IP",
        "STATE",
        "PATH/HOP",
        "RTT",
        "FLAGS",
        "IPv4 NAT",
        "VERSION",
        "PLATFORM",
    ];
    let flags = |relay, exit| match (relay, exit) {
        (true, true) => "relay,exit",
        (true, false) => "relay",
        (false, true) => "exit",
        (false, false) => "-",
    };
    let mut rows = vec![vec![
        self_name,
        format!("{self_id:08x}"),
        self_ip.to_string(),
        if paused { "paused" } else { "local" }.into(),
        "-".into(),
        "-".into(),
        flags(is_relay, advertise_exit_node).into(),
        nat_type.to_string(),
        status_version(software_version.as_deref(), latest.as_ref()),
        platform.unwrap_or_else(|| "-".into()),
    ]];
    let mut details = Vec::new();
    for peer in peers {
        let link = if peer.direct_addr.is_some() {
            "direct"
        } else if !peer.path.is_empty() {
            "relay"
        } else {
            "offline"
        };
        if verbose {
            let counters = mesh
                .and_then(|mesh| mesh.nodes.iter().find(|node| node.id == peer.node_id))
                .map(|node| {
                    format!(
                        "rx={} B ({} B/s), tx={} B ({} B/s)",
                        node.rx_bytes, node.rx_bps, node.tx_bytes, node.tx_bps
                    )
                })
                .unwrap_or_else(|| "traffic counters unavailable".into());
            details.push(format!(
                "  {}: endpoint={}, seen {}s ago, {counters}",
                peer.name,
                peer.direct_addr
                    .map(|addr| addr.to_string())
                    .unwrap_or_else(|| "-".into()),
                peer.last_seen_secs_ago
            ));
        }
        rows.push(vec![
            peer.name,
            format!("{:08x}", peer.node_id),
            peer.virtual_ip.to_string(),
            link.into(),
            if peer.path.is_empty() {
                "-".into()
            } else {
                peer.path.join(" -> ")
            },
            peer.rtt_ms
                .map(|ms| format!("{ms}ms"))
                .unwrap_or_else(|| "-".into()),
            flags(peer.is_relay, peer.is_exit_node).into(),
            peer.nat_type.to_string(),
            status_version(peer.software_version.as_deref(), latest.as_ref()),
            peer.platform.unwrap_or_else(|| "-".into()),
        ]);
    }
    table(&headers, &rows);
    for detail in details {
        println!("{detail}");
    }
    if let Some(mesh) = mesh {
        println!(
            "Local traffic: rx={} B ({} B/s), tx={} B ({} B/s)",
            mesh.total_rx_bytes, mesh.total_rx_bps, mesh.total_tx_bytes, mesh.total_tx_bps
        );
    }
    if cfg!(any(target_os = "macos", windows)) {
        println!("System routing is IPv4 only. Hypha preserves existing host routes. Exit Node requires verified IPv4 split routes and underlay bypasses.");
    }
    if !subnet_routes.is_empty() {
        println!("\nRemote Subnet Routes:");
        for route in subnet_routes {
            println!(
                "  {} via {} ({}) [{}ms]",
                route.cidr, route.gateway_name, route.gateway_ip, route.rtt_ms
            );
            if let Some(profile) = &route.conflicting_profile {
                println!("    Conflicts with profile: {profile}");
            }
            if cfg!(any(target_os = "macos", windows))
                && route.conflicting_profile.is_none()
                && route.enabled
                && !route.local_lan_conflict
                && !route.os_route_installed
            {
                if let Some(command) = hypha_protocol::manual_route_command(
                    std::env::consts::OS,
                    &route.cidr,
                    tun_name.as_deref().unwrap_or_default(),
                    self_ip,
                ) {
                    println!("    Reference: {command}");
                }
            }
        }
    }
}

fn table(headers: &[&str], rows: &[Vec<String>]) {
    let mut widths: Vec<_> = headers.iter().map(|cell| cell.chars().count()).collect();
    for row in rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let print = |cells: &[&str]| {
        let line = widths
            .iter()
            .zip(cells)
            .map(|(width, cell)| format!("{cell:<width$}"))
            .collect::<Vec<_>>()
            .join("  ");
        println!("{}", line.trim_end());
    };
    print(headers);
    for row in rows {
        print(&row.iter().map(String::as_str).collect::<Vec<_>>());
    }
}

#[derive(serde::Serialize)]
struct PingSummary {
    transmitted: u32,
    received: usize,
    loss_percent: f64,
    min_ms: Option<f64>,
    avg_ms: Option<f64>,
    max_ms: Option<f64>,
}

fn ping_summary(results: &[PingResult], count: u32) -> PingSummary {
    let samples: Vec<_> = results.iter().filter_map(|probe| probe.rtt_ms).collect();
    let received = samples.len();
    PingSummary {
        transmitted: count,
        received,
        loss_percent: 100. * (1. - (received as f64 / f64::from(count)).min(1.)),
        min_ms: samples.iter().copied().reduce(f64::min),
        max_ms: samples.iter().copied().reduce(f64::max),
        avg_ms: (received > 0).then(|| samples.iter().sum::<f64>() / received as f64),
    }
}

pub async fn ping(
    endpoint: &Endpoint,
    target: String,
    count: u32,
    from: Option<String>,
    json: bool,
) -> Result<()> {
    let count = if from.is_some() { count.min(5) } else { count };
    let request = if let Some(source) = from.clone() {
        ControlRequest::RemotePing {
            from: source,
            to: target.clone(),
            count,
        }
    } else {
        ControlRequest::Ping {
            target: target.clone(),
            count,
        }
    };
    let response = endpoint.request(&request).await?;
    let results = match response {
        ControlResponse::Ping { results } | ControlResponse::RemotePing { results, .. } => results,
        ControlResponse::Error { message } => {
            if json {
                json_response(&ControlResponse::Error {
                    message: message.clone(),
                })?;
            }
            bail!("{message}")
        }
        other => bail!("unexpected daemon response: {other:?}"),
    };
    let summary = ping_summary(&results, count);
    if json {
        print_json(
            &serde_json::json!({ "from": from, "target": target, "results": results, "summary": summary }),
        )?;
    } else {
        for probe in results {
            if let Some(ms) = probe.rtt_ms {
                println!(
                    "pong from {} ({}) seq={} time={ms:.2}ms via={} path={}",
                    probe.target_name,
                    probe.target_ip,
                    probe.seq,
                    if probe.path.len() == 1 {
                        "local"
                    } else if probe.via_relay {
                        "relay"
                    } else {
                        "direct"
                    },
                    probe.path.join(" -> ")
                );
            } else {
                println!(
                    "timeout waiting for {} ({}) seq={}",
                    probe.target_name, probe.target_ip, probe.seq
                );
            }
        }
        println!(
            "{} transmitted, {} received, {:.1}% loss",
            summary.transmitted, summary.received, summary.loss_percent
        );
        if let (Some(min), Some(avg), Some(max)) = (summary.min_ms, summary.avg_ms, summary.max_ms)
        {
            println!("RTT min/avg/max = {min:.2}/{avg:.2}/{max:.2} ms");
        }
    }
    ensure!(summary.received > 0, "no replies from {target}");
    Ok(())
}

pub async fn matrix(endpoint: &Endpoint, json: bool) -> Result<()> {
    let response = endpoint.request(&ControlRequest::MeshMatrix).await?;
    if json {
        return json_response(&response);
    }
    let snapshot = match response {
        ControlResponse::MeshMatrix(snapshot) => snapshot,
        ControlResponse::Error { message } => bail!("{message}"),
        other => bail!("unexpected daemon response: {other:?}"),
    };
    let mut headers = vec!["FROM / TO"];
    headers.extend(snapshot.nodes.iter().map(|node| node.name.as_str()));
    let cells: std::collections::HashMap<_, _> = snapshot
        .matrix
        .iter()
        .map(|cell| ((cell.from_id, cell.to_id), cell))
        .collect();
    let rows = snapshot
        .nodes
        .iter()
        .map(|from| {
            std::iter::once(from.name.clone())
                .chain(snapshot.nodes.iter().map(|to| {
                    if from.id == to.id {
                        return "-".into();
                    }
                    let Some(cell) = cells.get(&(from.id, to.id)).filter(|cell| cell.online) else {
                        return "X".into();
                    };
                    let link = if cell.direct { "D" } else { "R" };
                    cell.rtt_ms
                        .map_or_else(|| format!("{link}(?)"), |ms| format!("{link}({ms}ms)"))
                }))
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    table(&headers, &rows);
    Ok(())
}
