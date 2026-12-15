use std::io::{BufRead, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use hypha_client::send_control_request;
use hypha_config::{now_unix_secs, resolve_socket_path, ActivationPaths, NodeConfig};
use hypha_protocol::{ControlRequest, ControlResponse, NatType};
use serde::Serialize;

use crate::{output, service};

#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
enum Level {
    Ok,
    Warn,
    Fail,
}

#[derive(Serialize)]
struct Check {
    name: &'static str,
    level: Level,
    message: String,
}

fn check(name: &'static str, level: Level, message: impl Into<String>) -> Check {
    Check {
        name,
        level,
        message: message.into(),
    }
}

pub fn whoami(path: &Path, json: bool) -> Result<()> {
    let config = NodeConfig::load(path)?;
    let cert = config.cert()?;
    let domain = format!("{}.{}", cert.name, config.dns_domain);
    let id = format!("{:08x}", cert.node_id);
    if json {
        output::print_json(
            &serde_json::json!({ "network": config.network_name, "name": cert.name, "node_id": id, "virtual_ip": cert.virtual_ip,
            "magic_dns": domain, "relay": cert.is_relay, "has_ca_key": config.ca_secret_hex.is_some(), "config_path": path, "version": env!("CARGO_PKG_VERSION") }),
        )?;
    } else {
        println!(
            "{} ({})  ·  {}  ·  {}",
            domain, cert.virtual_ip, id, config.network_name
        );
        println!(
            "Config: {}  |  CA key: {}",
            path.display(),
            if config.ca_secret_hex.is_some() {
                "present"
            } else {
                "absent"
            }
        );
    }
    Ok(())
}

fn identity_checks(path: &Path, node: &Result<NodeConfig>, now: u64) -> Vec<Check> {
    let mut checks = Vec::new();
    match node {
        Ok(config) => {
            checks.push(check("config", Level::Ok, path.display().to_string()));
            match (config.cert(), config.validate_identity()) {
                (Ok(cert), Ok(())) => {
                    let expires = cert.expires_at;
                    let expiring = expires != 0 && expires.saturating_sub(now) <= 30 * 86400;
                    checks.push(check(
                        "certificate",
                        if expiring { Level::Warn } else { Level::Ok },
                        if expires == 0 {
                            "valid without expiry".to_string()
                        } else {
                            format!("expires {} UTC", output::timestamp(expires))
                        },
                    ));
                }
                (_, Err(error)) | (Err(error), _) => {
                    checks.push(check("certificate", Level::Fail, format!("{error:#}")))
                }
            }
            checks.push(check(
                "CA key",
                if config.ca_secret_hex.is_some() {
                    Level::Warn
                } else {
                    Level::Ok
                },
                if config.ca_secret_hex.is_some() {
                    "CA signing key is present in node.toml; keep a protected offline backup"
                } else {
                    "offline CA key is not present in this config"
                },
            ));
        }
        Err(error) => checks.push(check("config", Level::Fail, format!("{error:#}"))),
    }
    checks.push(check("activation", if ActivationPaths(path).journal().is_file() { Level::Warn } else { Level::Ok },
        if ActivationPaths(path).journal().is_file() { "activation journal found; run service install --recover with this config and administrator privileges" } else { "no pending local activation journal" }));
    checks
}

async fn network_checks(response: Result<ControlResponse>) -> Vec<Check> {
    let mut checks = Vec::new();
    let (name, ip, external, nat, peers, readiness, domain) = match response {
        Ok(ControlResponse::Status {
            self_name,
            self_ip,
            external_addr,
            nat_type,
            peers,
            readiness,
            dns_domain,
            ..
        }) => {
            checks.push(check(
                "IPC",
                Level::Ok,
                "daemon answered over the local control socket",
            ));
            (
                self_name,
                self_ip,
                external_addr,
                nat_type,
                peers,
                readiness,
                dns_domain,
            )
        }
        Ok(other) => {
            return vec![check(
                "IPC",
                Level::Fail,
                format!("unexpected reply: {other:?}"),
            )]
        }
        Err(error) => return vec![check("IPC", Level::Fail, format!("{error:#}"))],
    };
    let tunnel = readiness.as_ref().is_some_and(|state| state.tunnel_ready);
    checks.push(check(
        "TUN",
        if tunnel { Level::Ok } else { Level::Fail },
        if tunnel {
            "daemon reports an active TUN interface"
        } else {
            "daemon reports no active TUN interface"
        },
    ));
    let online = peers
        .iter()
        .filter(|peer| peer.direct_addr.is_some() || !peer.path.is_empty())
        .count();
    checks.push(check(
        "NAT",
        if nat == NatType::Unknown {
            Level::Warn
        } else {
            Level::Ok
        },
        format!(
            "{nat}; external {}; {online}/{} peers reachable",
            external
                .map(|addr| addr.to_string())
                .unwrap_or_else(|| "unavailable".into()),
            peers.len()
        ),
    ));
    let name = format!("{name}.{domain}");
    match readiness {
        Some(ready) if ready.dns_addr.is_some() && ready.dns_error.is_none() => {
            match tokio::time::timeout(
                Duration::from_secs(3),
                tokio::net::lookup_host((name.as_str(), 0)),
            )
            .await
            {
                Ok(Ok(addrs)) => {
                    let addresses: Vec<_> = addrs.map(|addr| addr.ip()).collect();
                    let expected = addresses.contains(&std::net::IpAddr::V4(ip));
                    checks.push(check(
                        "MagicDNS",
                        if expected { Level::Ok } else { Level::Fail },
                        format!("{name} resolves to {addresses:?}; expected {ip}"),
                    ));
                    let fake = addresses
                        .iter()
                        .any(|addr| matches!(addr, std::net::IpAddr::V4(v4) if fake_ip(*v4)));
                    checks.push(check("proxy Fake-IP", if fake { Level::Warn } else { Level::Ok }, if fake { "resolver returned 198.18.0.0/15; add the mesh DNS suffix to the proxy's fake-ip-filter and route it to MagicDNS" } else { "system DNS did not return a typical Fake-IP address" }));
                }
                Ok(Err(error)) => {
                    checks.push(check("MagicDNS", Level::Fail, format!("{name}: {error}")))
                }
                Err(_) => checks.push(check(
                    "MagicDNS",
                    Level::Fail,
                    format!("system DNS lookup timed out for {name}"),
                )),
            }
        }
        Some(state) => checks.push(check(
            "MagicDNS",
            Level::Warn,
            state
                .dns_error
                .unwrap_or_else(|| "listener disabled".into()),
        )),
        None => checks.push(check(
            "MagicDNS",
            Level::Warn,
            "daemon did not report DNS readiness",
        )),
    }
    checks
}

fn fake_ip(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 198 && (b == 18 || b == 19)
}

fn fake_ip_route() -> Option<String> {
    #[cfg(target_os = "linux")]
    let result = std::process::Command::new("ip")
        .args(["-4", "route", "show", "root", "198.18.0.0/15"])
        .output()
        .ok()?;
    #[cfg(target_os = "macos")]
    let result = std::process::Command::new("/usr/sbin/netstat")
        .args(["-rn", "-f", "inet"])
        .output()
        .ok()?;
    #[cfg(windows)]
    let result = std::process::Command::new("route")
        .args(["PRINT", "-4"])
        .output()
        .ok()?;
    if !result.status.success() {
        return None;
    }
    String::from_utf8_lossy(&result.stdout)
        .lines()
        .map(str::trim)
        .find(|line| {
            line.split_whitespace()
                .next()
                .is_some_and(|dst| dst.starts_with("198.18") || dst.starts_with("198.19"))
        })
        .map(str::to_owned)
}

pub async fn doctor(path: &Path, socket: Option<PathBuf>, json: bool) -> Result<()> {
    let config = NodeConfig::load(path);
    let mut checks = identity_checks(path, &config, now_unix_secs());
    match service::inspect_service().await {
        Ok(report) => {
            checks.push(check(
                "service",
                if report.running {
                    Level::Ok
                } else {
                    Level::Warn
                },
                report.state,
            ));
            if report.recovery_pending == Some(true) {
                checks.push(check(
                    "system recovery",
                    Level::Warn,
                    "system activation journal needs recovery",
                ));
            }
        }
        Err(error) => checks.push(check("service", Level::Warn, format!("{error:#}"))),
    }
    let socket = resolve_socket_path(socket, config.as_ref().ok());
    let request = send_control_request(&socket, &ControlRequest::Status);
    let response = tokio::time::timeout(Duration::from_secs(2), request)
        .await
        .context("local control socket did not respond")
        .and_then(|result| result);
    checks.extend(network_checks(response).await);
    if let Some(route) = fake_ip_route() {
        checks.push(check("proxy route", Level::Warn, format!("Fake-IP range routed via {route}; exclude the mesh CIDR and use conditional DNS forwarding if mesh names return Fake-IP addresses")));
    }
    if json {
        output::print_json(&checks)?;
    } else {
        for check in &checks {
            let label = match check.level {
                Level::Ok => "OK",
                Level::Warn => "WARN",
                Level::Fail => "FAIL",
            };
            println!("[{label:4}] {:<15} {}", check.name, check.message);
        }
    }
    ensure!(
        checks.iter().all(|check| check.level != Level::Fail),
        "diagnostics found failures"
    );
    Ok(())
}

fn log_file(config: &Path) -> Option<PathBuf> {
    if cfg!(windows) {
        return Some(config.with_file_name("hyphad.log"));
    }
    if cfg!(target_os = "macos") || Path::new("/etc/unraid-version").is_file() {
        return Some("/var/log/hypha.log".into());
    }
    None
}

fn tail_start(file: &mut std::fs::File, lines: usize) -> Result<u64> {
    let end = file.seek(SeekFrom::End(0))?;
    if lines == 0 || end == 0 {
        return Ok(end);
    }
    let mut cursor = end;
    let mut remaining = lines;
    let mut buffer = [0; 8192];
    while cursor > 0 {
        let count = cursor.min(buffer.len() as u64) as usize;
        cursor -= count as u64;
        file.seek(SeekFrom::Start(cursor))?;
        file.read_exact(&mut buffer[..count])?;
        for (i, byte) in buffer[..count].iter().enumerate().rev() {
            let offset = cursor + i as u64;
            if *byte == b'\n' && offset + 1 != end {
                remaining -= 1;
                if remaining == 0 {
                    return Ok(offset + 1);
                }
            }
        }
    }
    Ok(0)
}

pub async fn logs(config: &Path, follow: bool, lines: usize) -> Result<()> {
    let Some(path) = log_file(config) else {
        let mut command = tokio::process::Command::new("journalctl");
        command.args([
            "-u",
            "hypha.service",
            "--no-pager",
            "-n",
            &lines.to_string(),
        ]);
        if follow {
            command.arg("-f");
        }
        ensure!(command.status().await?.success(), "journalctl failed");
        return Ok(());
    };
    let mut file =
        std::fs::File::open(&path).with_context(|| format!("could not open {}", path.display()))?;
    let mut position = tail_start(&mut file, lines)?;
    loop {
        let size = file.metadata()?.len();
        if size < position {
            position = 0;
        }
        file.seek(SeekFrom::Start(position))?;
        let mut reader = std::io::BufReader::new(&file);
        let mut line = Vec::new();
        while reader.read_until(b'\n', &mut line)? != 0 {
            std::io::stdout().write_all(&line)?;
            position += line.len() as u64;
            line.clear();
        }
        std::io::stdout().flush()?;
        if !follow {
            return Ok(());
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(300)) => (),
            signal = tokio::signal::ctrl_c() => return Ok(signal?),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn doctor_reports_missing_identity_and_ipc_without_host_changes() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("node.toml");
        let checks = identity_checks(&path, &NodeConfig::load(&path), 0);
        assert_eq!(checks[0].level, Level::Fail);
        assert_eq!(checks[1].level, Level::Ok);
        assert_eq!(
            network_checks(Err(anyhow::anyhow!("stub IPC unavailable"))).await[0].level,
            Level::Fail
        );
        assert!(fake_ip("198.19.2.3".parse().unwrap()));
        assert!(!fake_ip("198.20.2.3".parse().unwrap()));
    }

    #[test]
    fn tail_handles_long_lines_and_missing_final_newline() {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(b"first\nsecond\nthird").unwrap();
        assert_eq!(tail_start(&mut file, 1).unwrap(), 13);
        assert_eq!(tail_start(&mut file, 2).unwrap(), 6);
        assert_eq!(tail_start(&mut file, 3).unwrap(), 0);
    }
}
