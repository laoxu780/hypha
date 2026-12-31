use anyhow::{anyhow, bail, Result};
use hypha_protocol::{ControlRequest, ControlResponse};

use super::Endpoint;
use crate::{output, AclCliCommands, Commands, CrlCommands};

pub(super) async fn run(command: Commands, endpoint: &Endpoint, json: bool) -> Result<()> {
    match command {
        Commands::Acl { action } => {
            match action {
                AclCliCommands::Apply { policy } => {
                    let b64 = if std::path::Path::new(&policy).is_file() {
                        std::fs::read_to_string(&policy)?.trim().to_string()
                    } else {
                        policy.trim().to_string()
                    };
                    match endpoint
                        .request(&ControlRequest::ApplyAcl { policy_b64: b64 })
                        .await?
                    {
                        ControlResponse::Ok { message } => println!("{message}"),
                        ControlResponse::Error { message } => return Err(anyhow!(message)),
                        other => return Err(anyhow!("unexpected response: {other:?}")),
                    }
                }
                AclCliCommands::Status => {
                    let response = endpoint.request(&ControlRequest::AclStatus).await?;
                    if json {
                        output::json_response(&response)?;
                        return Ok(());
                    }
                    match response {
                        ControlResponse::AclStatus {
                            seq,
                            mode,
                            default_action,
                            rule_count,
                            allowed_packets,
                            denied_packets,
                            spoof_dropped,
                            conntrack_entries,
                        } => {
                            if let Some(s) = seq {
                                println!(
                                    "Mesh ACL Active: seq={}  |  mode={}  |  default={}  |  rules={}",
                                    s,
                                    mode.as_deref().unwrap_or("enforce"),
                                    default_action.as_deref().unwrap_or("deny"),
                                    rule_count
                                );
                            } else {
                                println!("Mesh ACL Active: none (default allow-all, anti-spoofing active)");
                            }
                            println!(
                                "Counters       : allowed={}  |  denied={}  |  anti-spoof={}  |  conntrack={}",
                                allowed_packets, denied_packets, spoof_dropped, conntrack_entries
                            );
                        }
                        ControlResponse::Error { message } => return Err(anyhow!(message)),
                        other => return Err(anyhow!("unexpected response: {other:?}")),
                    }
                }
            }
        }

        Commands::Crl { action } => match action {
            CrlCommands::Apply { file_or_b64 } => {
                let crl_b64 = output::payload(&file_or_b64)?;
                output::send_ok(&endpoint, ControlRequest::ApplyCrl { crl_b64 }, json).await?;
            }
            CrlCommands::Status => {
                let response = endpoint.request(&ControlRequest::CrlStatus).await?;
                if json {
                    output::json_response(&response)?;
                } else {
                    match response {
                        ControlResponse::CrlStatus { seq, revoked_ids } => {
                            println!("CRL sequence: {seq} · {} revoked nodes", revoked_ids.len());
                            for id in revoked_ids {
                                println!("  {id}");
                            }
                        }
                        ControlResponse::Error { message } => bail!("{message}"),
                        other => bail!("unexpected response: {other:?}"),
                    }
                }
            }
        },
        _ => unreachable!(),
    }
    Ok(())
}
