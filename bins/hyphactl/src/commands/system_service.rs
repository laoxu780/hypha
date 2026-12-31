use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result};
use hypha_config::{
    normalize_dns_domain, resolve_socket_path, runtime_state_path, ExitNodeOverride, NodeConfig,
    NodeRuntimeState,
};
use hypha_protocol::ControlResponse;

use crate::service::{resolve_hyphad_path, DnsSnapshot, ServiceInstallParams, SystemService};
use crate::{activation, output, service, update, ServiceCommands, ServiceInstallArgs};

pub(super) async fn run(
    action: ServiceCommands,
    config_path: PathBuf,
    explicit_config: bool,
    socket: Option<PathBuf>,
    json: bool,
) -> Result<()> {
    match action {
        ServiceCommands::Install(ServiceInstallArgs {
            hyphad,
            api_listen,
            no_wait,
            activate_pending,
            recover,
            activation_error_file,
            dns_listen,
            accept_routes,
            advertise_exit_node,
            exit_node,
            no_dns,
            advertise_routes,
            tcp_listen,
            tcp_fallback,
            tcp_public_endpoints,
        }) => {
            service::require_admin("service install")?;
            let config_path = service::installation_config(config_path, explicit_config)?;
            if activate_pending || recover {
                let absolute = std::path::absolute(&config_path)?;
                let hyphad_bin = resolve_hyphad_path(hyphad)?;
                let runtime = tokio::runtime::Handle::current();
                let result = tokio::task::spawn_blocking(move || {
                    activation::run(&absolute, &hyphad_bin, recover, &runtime)
                })
                .await?;
                #[cfg(windows)]
                if let (Err(error), Some(path)) = (&result, activation_error_file) {
                    use std::io::Write;
                    use std::os::windows::fs::OpenOptionsExt;
                    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
                    if let Ok(mut file) = std::fs::OpenOptions::new()
                        .append(true)
                        .read(true)
                        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                        .open(path)
                    {
                        if file.metadata().is_ok_and(|m| {
                                use std::os::windows::fs::MetadataExt;
                                use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
                                m.is_file() && m.len() == 0 && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
                            }) {
                                let _ = writeln!(file, "{error:#}");
                            }
                    }
                }
                #[cfg(not(windows))]
                let _ = activation_error_file;
                return result;
            }
            let config_path = config_path.canonicalize()?;
            let _config_lock = hypha_config::lock_config(&config_path)?;
            let cfg = NodeConfig::load_raw(&config_path)?;
            let system = SystemService::lock()?;
            system.ensure_idle()?;
            system.check_owner(&config_path)?;
            let sock_path = std::path::absolute(resolve_socket_path(socket, Some(&cfg)))?;
            let hyphad_bin = resolve_hyphad_path(hyphad)?;
            let virtual_ip = cfg.cert()?.virtual_ip;
            let dns_domain = normalize_dns_domain(&cfg.dns_domain)?;
            // Smart default MagicDNS bind:
            // - macOS: 127.0.0.1:15353 (avoids mDNS/Clash port 5353 conflict; /etc/resolver/<domain> supports custom port)
            // - Windows / Linux: <virtual_ip>:53 (standard port 53 on TUN IP for NRPT / systemd-resolved)
            let effective_dns = (!no_dns).then(|| {
                dns_listen.unwrap_or_else(|| {
                    if cfg!(target_os = "macos") {
                        "127.0.0.1:15353".parse().unwrap()
                    } else {
                        SocketAddr::from((virtual_ip, 53))
                    }
                })
            });
            let mut candidate = cfg.clone();
            candidate.control_socket = Some(sock_path.clone());
            if tcp_listen.is_some() {
                candidate.tcp_listen = tcp_listen;
            }
            if !tcp_public_endpoints.is_empty() {
                candidate.tcp_public_endpoints = tcp_public_endpoints;
            }
            let identity_changed = candidate.control_socket != cfg.control_socket
                || candidate.tcp_listen != cfg.tcp_listen
                || candidate.tcp_public_endpoints != cfg.tcp_public_endpoints;
            let settings_changed = accept_routes.is_some()
                || advertise_exit_node
                || exit_node.is_some()
                || !advertise_routes.is_empty()
                || !tcp_fallback.is_empty();
            let state_path = runtime_state_path(&config_path);
            let settings = if settings_changed {
                let previous = match std::fs::read(&state_path) {
                    Ok(bytes) => Some(bytes),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                    Err(error) => return Err(error.into()),
                };
                let mut state = NodeRuntimeState::load_for(&config_path, &cfg)?;
                if let Some(enabled) = accept_routes {
                    state.accept_routes = Some(enabled);
                }
                if advertise_exit_node {
                    state.advertise_exit_node = Some(true);
                }
                if let Some(target) = exit_node {
                    state.exit_node = Some(
                        output::parse_exit_target(&target)
                            .map_or(ExitNodeOverride::Clear, ExitNodeOverride::Set),
                    );
                }
                if !advertise_routes.is_empty() {
                    state.advertise_routes = Some(advertise_routes);
                }
                if !tcp_fallback.is_empty() {
                    state.tcp_fallback = Some(tcp_fallback);
                }
                Some((previous, state))
            } else {
                None
            };
            let params = ServiceInstallParams {
                hyphad_bin,
                config_path,
                socket_path: sock_path.clone(),
                api_listen,
                dns_listen: effective_dns,
                dns_domain,
            };
            let change = system.prepare(&params)?;
            let dns = DnsSnapshot::capture()?;
            let mut dns_started = false;
            let mut identity_written = false;
            let mut state_written = false;
            let mut service_started = false;
            let result = async {
                if identity_changed {
                    candidate.save(&params.config_path)?;
                    identity_written = true;
                }
                if let Some((_, state)) = &settings {
                    state.save_for(&params.config_path)?;
                    state_written = true;
                }
                service_started = true;
                system.apply(&change)?;
                if no_wait {
                    dns_started = true;
                    return service::configure_dns(&params);
                }
                match activation::wait_for_identity_at(
                    &params.config_path,
                    &candidate,
                    &sock_path,
                    false,
                )
                .await?
                {
                    ControlResponse::Status {
                        readiness: Some(state),
                        ..
                    } => {
                        anyhow::ensure!(
                            state.tunnel_ready,
                            "system service is running but the tunnel is inactive"
                        );
                        if let Some(ref error) = state.dns_error {
                            eprintln!("Tunnel ready. MagicDNS unavailable: {error}");
                        } else {
                            println!("Tunnel ready.");
                        }
                        dns_started = true;
                        service::activate_dns(
                            &params,
                            state.dns_addr.is_some() && state.dns_error.is_none(),
                        )?;
                    }
                    _ => println!("Daemon answered local control requests."),
                }
                Ok(())
            }
            .await;
            if let Err(error) = result {
                let restored = (|| -> Result<()> {
                    if service_started {
                        system.check_recovery(&change)?;
                    }
                    if state_written {
                        match settings
                            .as_ref()
                            .and_then(|(previous, _)| previous.as_ref())
                        {
                            Some(previous) => hypha_config::write_private_file(
                                &state_path,
                                previous,
                                true,
                                Some(&params.config_path),
                            )?,
                            None => NodeRuntimeState::remove_for(&params.config_path)?,
                        }
                    }
                    if identity_written {
                        cfg.save(&params.config_path)?;
                    }
                    if service_started {
                        system.restore(&change, identity_written || state_written)?;
                    }
                    if dns_started {
                        dns.restore()?;
                    }
                    Ok(())
                })();
                return Err(match restored {
                    Ok(()) => error,
                    Err(restore) => {
                        error.context(format!("system service recovery failed: {restore:#}"))
                    }
                });
            }
            #[cfg(target_os = "macos")]
            if let Err(error) = system.prune_daemons(&change) {
                eprintln!("Could not remove old Hypha daemon binaries: {error:#}");
            }
        }
        ServiceCommands::Uninstall { force } => {
            service::require_admin("service uninstall")?;
            let path = service::registered_config(config_path, explicit_config)?;
            let removed = SystemService::lock()?.uninstall(&std::path::absolute(path)?, force)?;
            if json {
                output::print_json(&serde_json::json!({ "removed": removed }))?;
            } else {
                println!(
                    "{}",
                    if removed {
                        "Hypha service uninstalled."
                    } else {
                        "Hypha service is not installed."
                    }
                );
            }
        }
        ServiceCommands::Status => service::service_status(json).await?,
        ServiceCommands::Start { if_installed } | ServiceCommands::Stop { if_installed } => {
            let operation = if matches!(action, ServiceCommands::Start { .. }) {
                "start"
            } else {
                "stop"
            };
            service::require_admin(&format!("service {operation}"))?;
            if operation == "start" {
                update::recover_before_start(&config_path, socket.as_deref()).await?;
            }
            SystemService::lock()?.lifecycle(operation, if_installed)?;
            if json {
                output::print_json(
                    &serde_json::json!({ "operation": operation, "success": true }),
                )?;
            } else {
                println!("Hypha service {operation} completed.");
            }
        }
        ServiceCommands::Restart => {
            let operation = "restart";
            service::require_admin(&format!("service {operation}"))?;
            update::recover_before_start(&config_path, socket.as_deref()).await?;
            SystemService::lock()?.lifecycle(operation, false)?;
            if json {
                output::print_json(
                    &serde_json::json!({ "operation": operation, "success": true }),
                )?;
            } else {
                println!("Hypha service {operation} completed.");
            }
        }
    }
    Ok(())
}

pub(super) async fn install_now(path: &std::path::Path, socket: &std::path::Path) -> Result<()> {
    run(
        ServiceCommands::Install(ServiceInstallArgs::default()),
        path.to_owned(),
        true,
        Some(socket.to_owned()),
        false,
    )
    .await
    .with_context(|| {
        format!(
            "identity saved at {}, but system service installation failed",
            path.display()
        )
    })
}
