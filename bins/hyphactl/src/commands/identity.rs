use std::path::Path;

use anyhow::{anyhow, Context, Result};
use hypha_client::join_network;
use hypha_config::{normalize_dns_domain, NodeConfig, ProfileStore};
use hypha_protocol::{ControlRequest, ControlResponse, InviteToken};

use super::{system_service, Endpoint};
use crate::{output, service, Commands};

fn overwrite_identity_error(path: &Path) -> anyhow::Error {
    anyhow!(
        "config {} already exists; back up node.toml, then pass --force to replace it",
        path.display()
    )
}

fn check_identity_destination(path: &Path, force: bool) -> Result<()> {
    if force {
        return Ok(());
    }
    match std::fs::symlink_metadata(path) {
        Ok(_) => Err(overwrite_identity_error(path)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("failed checking {}", path.display())),
    }
}

fn save_identity(config: &NodeConfig, path: &Path, force: bool) -> Result<()> {
    if force && path.is_file() {
        let _lock = hypha_config::lock_config(path)?;
        return config.save(path);
    }
    config.save_new(path).map_err(|error| {
        if error
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::AlreadyExists)
            || std::fs::symlink_metadata(path).is_ok()
        {
            overwrite_identity_error(path)
        } else {
            error
        }
    })
}

fn check_install(install: bool, endpoint: &Endpoint) -> Result<()> {
    if install {
        anyhow::ensure!(endpoint.profile_id().is_default(), "install the system service with the default profile, then use 'profile up' for additional profiles");
        service::require_admin("install the Hypha system service")?;
    }
    Ok(())
}

fn save_profile(
    store: &ProfileStore,
    endpoint: &Endpoint,
    config: &NodeConfig,
    path: &Path,
    force: bool,
) -> Result<()> {
    let id = endpoint.profile_id();
    if id.is_default() {
        save_identity(config, path, force)
    } else {
        store.add(&id, config)
    }
}

async fn after_save(
    endpoint: &Endpoint,
    path: &Path,
    install: bool,
    explicit_config: bool,
) -> Result<()> {
    if install {
        let path = service::installation_config(path.to_owned(), explicit_config)?;
        system_service::install_now(&path, &endpoint.socket).await?;
    } else if endpoint.profile_id().is_default() {
        output::next_steps(path);
    } else {
        println!(
            "Start the profile with: hyphactl profile up {}",
            endpoint.profile_id()
        );
    }
    Ok(())
}

pub(super) async fn run(
    command: Commands,
    store: &ProfileStore,
    config_path: &Path,
    endpoint: &Endpoint,
    json: bool,
    explicit_config: bool,
) -> Result<()> {
    match command {
        Commands::Init {
            install,
            force,
            name,
            network,
            cidr,
            domain,
            listen,
            public_endpoints,
            relay,
        } => {
            check_install(install, endpoint)?;
            anyhow::ensure!(
                endpoint.profile_id().is_default() || !force,
                "use a new profile name or remove the existing inactive profile first"
            );
            check_identity_destination(config_path, force)?;
            let socket = endpoint
                .profile_id()
                .is_default()
                .then(|| endpoint.socket.clone());
            let listen =
                listen.unwrap_or_else(|| ([0, 0, 0, 0], if relay { 51820 } else { 0 }).into());
            let mut cfg = NodeConfig::init_network(
                network.clone(),
                name.clone(),
                cidr.clone(),
                listen,
                public_endpoints,
                relay,
                socket,
            )?;
            let clean_domain = domain.trim().trim_matches('.').to_lowercase();
            if !clean_domain.is_empty() {
                cfg.dns_domain = normalize_dns_domain(&clean_domain)?;
            }
            let cert = cfg.cert()?;
            save_profile(store, endpoint, &cfg, config_path, force)?;
            println!("Initialized Hypha mesh network '{network}'!");
            println!("  Node name  : {}", cert.name);
            println!("  Node ID    : {:08x}", cert.node_id);
            println!("  Virtual IP : {}/{}", cert.virtual_ip, cert.cidr_prefix);
            println!("  MagicDNS   : *.{}", cfg.dns_domain);
            println!("  Relay mode : {}", cert.is_relay);
            println!("  Config     : {}", config_path.display());
            after_save(endpoint, config_path, install, explicit_config).await?;
        }

        Commands::Invite {
            name,
            ip,
            relay,
            ttl,
            replace,
            token_only,
            qr,
        } => {
            let resp = endpoint
                .request(&ControlRequest::CreateInvite {
                    name: name.clone(),
                    ip,
                    is_relay: relay,
                    ttl_secs: ttl,
                    replace,
                })
                .await?;

            if json {
                output::json_response(&resp)?;
                return Ok(());
            }
            match resp {
                ControlResponse::Invite {
                    token,
                    assigned_ip,
                    expires_at,
                } => {
                    if qr {
                        let code = qrcode::QrCode::new(token.as_bytes())
                            .context("invite is too large for a QR code")?;
                        println!(
                            "{}",
                            code.render::<qrcode::render::unicode::Dense1x2>()
                                .quiet_zone(true)
                                .build()
                        );
                    }
                    if token_only {
                        println!("{token}");
                        return Ok(());
                    }
                    println!("Created one-time invite for '{name}' ({assigned_ip}):");
                    println!("\n  hyphactl join {token}\n");
                    println!(
                        "Expires: {} (UTC, in {ttl}s)",
                        output::timestamp(expires_at)
                    );
                }
                ControlResponse::Error { message } => return Err(anyhow!(message)),
                other => return Err(anyhow!("unexpected daemon response: {other:?}")),
            }
        }

        Commands::Join {
            install,
            force,
            token,
            name,
            domain,
            listen,
            tcp_fallback,
            public_endpoints,
        } => {
            check_install(install, endpoint)?;
            anyhow::ensure!(
                endpoint.profile_id().is_default() || !force,
                "use a new profile name or remove the existing inactive profile first"
            );
            check_identity_destination(config_path, force)?;
            let parsed = InviteToken::from_token_string(&token)?;
            let domain = domain
                .as_deref()
                .filter(|d| !d.trim().trim_matches('.').is_empty())
                .map(normalize_dns_domain)
                .transpose()?;
            println!(
                "Joining mesh '{}' via {:?}...",
                parsed.network_name, parsed.bootstrap_addrs
            );
            let mut cfg = join_network(&parsed, listen, name, tcp_fallback).await?;
            if let Some(domain) = domain {
                cfg.dns_domain = domain;
            }
            cfg.public_endpoints = public_endpoints;
            cfg.control_socket = endpoint
                .profile_id()
                .is_default()
                .then(|| endpoint.socket.clone());
            let cert = cfg.cert()?;
            save_profile(store, endpoint, &cfg, config_path, force)?;
            println!("Successfully joined Hypha mesh '{}'!", cfg.network_name);
            println!("  Node name  : {}", cert.name);
            println!("  Node ID    : {:08x}", cert.node_id);
            println!("  Virtual IP : {}/{}", cert.virtual_ip, cert.cidr_prefix);
            println!("  MagicDNS   : *.{}", cfg.dns_domain);
            println!("  Config     : {}", config_path.display());
            after_save(endpoint, config_path, install, explicit_config).await?;
        }

        _ => unreachable!(),
    }
    Ok(())
}
