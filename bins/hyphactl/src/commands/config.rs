use anyhow::{bail, Context, Result};
use clap::Subcommand;
use hypha_config::{NodeConfig, ProfileStore};
use hypha_protocol::{ControlRequest, ControlResponse};

use super::{profiles::disconnected, Endpoint};
use crate::output;

#[derive(Subcommand)]
pub(crate) enum ConfigCommands {
    /// Show effective configuration with all secrets redacted.
    Show,
    /// Protect saved secrets with Windows machine DPAPI.
    Seal,
    /// Restore portable plaintext fields on the machine that sealed them.
    Unseal,
}

pub(super) async fn run(
    action: ConfigCommands,
    store: &ProfileStore,
    endpoint: &Endpoint,
    json: bool,
) -> Result<()> {
    let id = endpoint.profile_id();
    let path = store.path(&id);
    match action {
        ConfigCommands::Show => {
            let request = ControlRequest::ShowConfig.for_profile(Some(id.as_str()));
            let config = match endpoint.daemon_request(&request).await {
                Ok(ControlResponse::RedactedConfig { toml }) => NodeConfig::from_toml(&toml)?,
                Ok(ControlResponse::Error { .. }) if id.is_default() => {
                    match endpoint.daemon_request(&ControlRequest::ShowConfig).await {
                        Ok(ControlResponse::RedactedConfig { toml }) => {
                            NodeConfig::from_toml(&toml)?
                        }
                        Ok(ControlResponse::Error { .. }) => store.load(&id)?,
                        Err(error) if disconnected(&error) => store.load(&id)?,
                        Err(error) => return Err(error),
                        Ok(_) => bail!("unexpected response to config show"),
                    }
                }
                Ok(ControlResponse::Error { .. }) => store.load(&id)?,
                Err(error) if disconnected(&error) => store.load(&id)?,
                Err(error) => return Err(error),
                Ok(_) => bail!("unexpected response to config show"),
            };
            let safe = config.redacted();
            if json {
                output::print_json(&safe)?;
            } else {
                print!("{}", toml::to_string_pretty(&safe)?);
            }
        }
        ConfigCommands::Seal | ConfigCommands::Unseal => {
            if !cfg!(windows) {
                bail!("DPAPI machine protection is available only on Windows; use private file permissions (0600) and offline CA storage (hypha-ca extract) on this platform");
            }
            store.load_raw(&id)?;
            let _lock = hypha_config::lock_config(&path)?;
            let mut config = store.load_raw(&id)?;
            let sealed = matches!(action, ConfigCommands::Seal);
            config.set_sealed(sealed)?;
            config
                .save(&path)
                .context("could not publish the updated identity")?;
            if json {
                output::print_json(
                    &serde_json::json!({ "profile": id.as_str(), "sealed": sealed }),
                )?;
            } else {
                let status = if sealed { "sealed" } else { "unsealed" };
                println!("Profile '{id}' secrets {status} in {}", path.display());
            }
        }
    }
    Ok(())
}
