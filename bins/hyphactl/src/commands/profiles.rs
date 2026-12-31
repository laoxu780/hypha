use std::net::Ipv4Addr;
use std::path::PathBuf;

use anyhow::{bail, ensure, Result};
use clap::Subcommand;
use hypha_config::{save_dns_domain, save_dns_record, NodeConfig, ProfileId, ProfileStore};
use hypha_protocol::{ControlRequest, ControlResponse, ProfileStatus};

use super::Endpoint;
use crate::output;

#[derive(Subcommand)]
pub(crate) enum ProfileCommands {
    /// List configured and active profiles.
    List,
    /// Show live status for every active profile.
    Status,
    /// Import an existing node config as a new profile.
    Add { name: String, config_file: PathBuf },
    /// Remove a stopped profile.
    Remove { name: Option<String> },
    /// Start a saved profile in the running daemon.
    Up { name: Option<String> },
    /// Stop a profile while leaving the other tunnels running.
    Down { name: Option<String> },
}

#[derive(Subcommand)]
pub(crate) enum DnsCommands {
    /// List static IPv4 records and the MagicDNS suffix.
    List,
    /// Create or replace a static IPv4 alias.
    Add { name: String, address: Ipv4Addr },
    /// Remove a static IPv4 alias.
    Remove { name: String },
    /// Set the suffix of a stopped named profile.
    Domain { suffix: String },
}

pub(super) async fn profile(
    action: ProfileCommands,
    store: &ProfileStore,
    endpoint: &Endpoint,
    json: bool,
) -> Result<()> {
    let pick = |name: Option<String>| -> Result<String> {
        Ok(name
            .as_deref()
            .map(ProfileId::new)
            .transpose()?
            .unwrap_or_else(|| endpoint.profile_id())
            .to_string())
    };
    let response = match action {
        ProfileCommands::Add { name, config_file } => {
            let id = ProfileId::new(&name)?;
            store.add(&id, &NodeConfig::load_raw(&config_file)?)?;
            ControlResponse::Ok {
                message: format!("profile '{id}' saved at {}", store.path(&id).display()),
            }
        }
        ProfileCommands::Up { name } => {
            endpoint
                .daemon_request(&ControlRequest::StartProfile {
                    profile: pick(name)?,
                })
                .await?
        }
        ProfileCommands::Down { name } => {
            endpoint
                .daemon_request(&ControlRequest::StopProfile {
                    profile: pick(name)?,
                })
                .await?
        }
        ProfileCommands::Remove { name } => {
            let profile = pick(name)?;
            match endpoint
                .daemon_request(&ControlRequest::RemoveProfile {
                    profile: profile.clone(),
                })
                .await
            {
                Ok(response) => response,
                Err(error) if disconnected(&error) => {
                    store.remove(&ProfileId::new(&profile)?)?;
                    ControlResponse::Ok {
                        message: format!("profile '{profile}' removed"),
                    }
                }
                Err(error) => return Err(error),
            }
        }
        ProfileCommands::List => match endpoint.daemon_request(&ControlRequest::ListProfiles).await
        {
            Ok(response @ ControlResponse::Profiles { .. }) => response,
            Ok(_) => offline_profiles(store)?,
            Err(error) if disconnected(&error) => offline_profiles(store)?,
            Err(error) => return Err(error),
        },
        ProfileCommands::Status => {
            endpoint
                .daemon_request(&ControlRequest::ProfilesStatus)
                .await?
        }
    };
    if json {
        return output::json_response(&response);
    }
    match response {
        ControlResponse::Ok { message } => println!("{message}"),
        ControlResponse::Profiles { profiles } => {
            println!(
                "{:<18} {:<10} {:<22} {:<18} SUFFIX",
                "PROFILE", "STATE", "NETWORK", "CIDR"
            );
            for item in profiles {
                println!(
                    "{:<18} {:<10} {:<22} {:<18} {}",
                    item.profile,
                    if item.reconnecting {
                        "retrying"
                    } else if item.error.is_some() {
                        "error"
                    } else if item.active {
                        "active"
                    } else {
                        "stopped"
                    },
                    item.network_name.unwrap_or_default(),
                    item.cidr.unwrap_or_default(),
                    item.dns_domain.unwrap_or_default()
                );
                if let Some(error) = item.error {
                    println!("  {error}");
                }
                if let Some(status) = item.status {
                    output::print_status(*status, None, false);
                }
            }
        }
        response => unexpected(response)?,
    }
    Ok(())
}

fn offline_profiles(store: &ProfileStore) -> Result<ControlResponse> {
    let profiles = store
        .ids()?
        .into_iter()
        .map(|id| {
            let config = store.load(&id);
            let error = config.as_ref().err().map(|error| format!("{error:#}"));
            let config = config.ok();
            ProfileStatus {
                profile: id.to_string(),
                active: false,
                reconnecting: false,
                network_name: config.as_ref().map(|c| c.network_name.clone()),
                cidr: config.as_ref().map(|c| c.cidr.clone()),
                dns_domain: config.map(|c| c.dns_domain),
                status: None,
                error,
            }
        })
        .collect();
    Ok(ControlResponse::Profiles { profiles })
}

pub(super) fn disconnected(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|e| match e.kind() {
            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => true,
            _ => false,
        })
}

fn unexpected(response: ControlResponse) -> Result<()> {
    if let Some(message) = response.error_message() {
        bail!("{message}");
    }
    bail!("unexpected daemon response: {response:?}")
}

pub(super) async fn dns(
    action: DnsCommands,
    store: &ProfileStore,
    endpoint: &Endpoint,
    json: bool,
) -> Result<()> {
    let id = endpoint.profile_id();
    let request = match &action {
        DnsCommands::List => ControlRequest::DnsRecords,
        DnsCommands::Add { name, address } => ControlRequest::SetDnsRecord {
            name: name.clone(),
            address: Some(*address),
        },
        DnsCommands::Remove { name } => ControlRequest::SetDnsRecord {
            name: name.clone(),
            address: None,
        },
        DnsCommands::Domain { suffix } => {
            ensure!(!id.is_default(), "change the default profile suffix in node.toml while the system service is stopped, then reinstall the service to update system split DNS");
            ControlRequest::SetProfileDnsDomain {
                profile: id.to_string(),
                domain: suffix.clone(),
            }
        }
    };
    let result = if matches!(action, DnsCommands::Domain { .. }) {
        endpoint.daemon_request(&request).await
    } else if id.is_default() {
        let scoped = request.clone().for_profile(Some(id.as_str()));
        match endpoint.daemon_request(&scoped).await {
            Ok(ControlResponse::Error { .. }) => endpoint.request(&request).await,
            result => result,
        }
    } else {
        endpoint.request(&request).await
    };
    let response = match result {
        Ok(response) => response,
        Err(error) if disconnected(&error) => edit_dns(action, store, &id)?,
        Err(error) => return Err(error),
    };
    if json {
        return output::json_response(&response);
    }
    match response {
        ControlResponse::DnsRecords { domain, records } => {
            println!("MagicDNS suffix: {domain}");
            for (name, ip) in records {
                println!("{name:<32} {ip}");
            }
        }
        ControlResponse::Ok { message } => println!("{message}"),
        response => unexpected(response)?,
    }
    Ok(())
}

fn edit_dns(action: DnsCommands, store: &ProfileStore, id: &ProfileId) -> Result<ControlResponse> {
    let config = store.load(id)?;
    let path = store.path(id);
    match action {
        DnsCommands::List => {
            return Ok(ControlResponse::DnsRecords {
                domain: config.dns_domain,
                records: config.dns_records.into_iter().collect(),
            })
        }
        DnsCommands::Add { name, address } => {
            save_dns_record(&path, &config.cert_b64, &name, Some(address))?
        }
        DnsCommands::Remove { name } => save_dns_record(&path, &config.cert_b64, &name, None)?,
        DnsCommands::Domain { suffix } => {
            save_dns_domain(&path, &suffix)?;
        }
    }
    Ok(ControlResponse::Ok {
        message: format!("MagicDNS configuration saved to {}", path.display()),
    })
}
