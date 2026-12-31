pub(crate) mod config;
mod identity;
pub(crate) mod profiles;
mod security;
mod system_service;

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Result};
use clap::CommandFactory;
use hypha_config::{resolve_socket_path, NodeConfig, ProfileId};
use hypha_protocol::{ControlRequest, ControlResponse};

use crate::{diagnostics, output, update, Cli, Commands, CompletionShell};

pub(crate) struct Endpoint {
    socket: PathBuf,
    profile: Option<ProfileId>,
}

impl Endpoint {
    fn new(default_config: &Path, explicit: Option<PathBuf>, profile: Option<ProfileId>) -> Self {
        let config = NodeConfig::load(default_config).ok();
        Self {
            socket: resolve_socket_path(explicit, config.as_ref()),
            profile,
        }
    }

    fn profile_id(&self) -> ProfileId {
        self.profile.clone().unwrap_or_default()
    }

    pub(crate) async fn request(&self, request: &ControlRequest) -> Result<ControlResponse> {
        let profile = self
            .profile
            .as_ref()
            .filter(|id| !id.is_default())
            .map(ProfileId::as_str);
        hypha_client::send_control_request(&self.socket, &request.clone().for_profile(profile))
            .await
    }

    async fn daemon_request(&self, request: &ControlRequest) -> Result<ControlResponse> {
        hypha_client::send_control_request(&self.socket, request).await
    }
}

pub(super) async fn run(cli: Cli) -> Result<()> {
    let explicit_config = cli.config.is_some();
    let writes_default = cli
        .profile
        .as_deref()
        .is_none_or(|name| name == hypha_config::DEFAULT_PROFILE)
        && matches!(cli.command, Commands::Init { .. } | Commands::Join { .. });
    let config_path = output::config_path(cli.config, writes_default);
    let profile_command = cli.profile.is_some()
        || matches!(
            cli.command,
            Commands::Profile { .. } | Commands::Dns { .. } | Commands::Config { .. }
        );
    let config_path = if profile_command && !explicit_config && !writes_default {
        crate::service::registered_config(config_path.clone(), false).unwrap_or(config_path)
    } else {
        config_path
    };
    let store = hypha_config::ProfileStore::new(config_path.clone());
    let profile = cli
        .profile
        .as_deref()
        .map(hypha_config::ProfileId::new)
        .transpose()?;
    let endpoint = Endpoint::new(&config_path, cli.socket.clone(), profile);
    let config_path = store.path(&endpoint.profile_id());
    if !endpoint.profile_id().is_default()
        && matches!(
            cli.command,
            Commands::Up(_)
                | Commands::Service { .. }
                | Commands::Update { .. }
                | Commands::Logs { .. }
                | Commands::Doctor
        )
    {
        bail!("this command operates on the daemon; use 'hyphactl profile up' to start a named profile");
    }

    match cli.command {
        command @ (Commands::Init { .. } | Commands::Join { .. } | Commands::Invite { .. }) => {
            identity::run(
                command,
                &store,
                &config_path,
                &endpoint,
                cli.json,
                explicit_config,
            )
            .await?;
        }
        Commands::Profile { action } => {
            profiles::profile(action, &store, &endpoint, cli.json).await?
        }
        Commands::Config { action } => config::run(action, &store, &endpoint, cli.json).await?,
        Commands::Dns { action } => profiles::dns(action, &store, &endpoint, cli.json).await?,

        Commands::Up(args) => hypha_node::run_node(Some(config_path), cli.socket, args).await?,

        Commands::Status { verbose, watch } => {
            output::status(&endpoint, cli.json, verbose, watch).await?;
        }

        Commands::Mesh => {
            let response = endpoint
                .request(&ControlRequest::MeshSnapshot { from: None })
                .await?;
            match response {
                snapshot @ ControlResponse::MeshSnapshot(_) => output::json_response(&snapshot)?,
                ControlResponse::Error { message } => bail!(message),
                other => bail!("unexpected daemon response: {other:?}"),
            }
        }

        Commands::Routes => {
            let resp = endpoint.request(&ControlRequest::Routes).await?;
            if cli.json {
                output::json_response(&resp)?;
                return Ok(());
            }
            match resp {
                ControlResponse::Routes { routes } => {
                    if routes.is_empty() {
                        println!("Routing table is empty.");
                    } else {
                        println!(
                            "{:<14} {:<16} {:<12} {:<8} {:<8} {}",
                            "DESTINATION", "IP", "NEXT HOP", "TYPE", "COST", "FULL PATH"
                        );
                        for r in routes {
                            println!(
                                "{:<14} {:<16} {:<12} {:<8} {:<8} {}",
                                r.dst_name,
                                r.dst_ip,
                                r.next_hop_name,
                                if r.direct { "direct" } else { "relay" },
                                format!("{}ms", r.cost_ms),
                                r.path.join(" -> ")
                            );
                        }
                    }
                }
                ControlResponse::Error { message } => return Err(anyhow!(message)),
                other => return Err(anyhow!("unexpected response: {other:?}")),
            }
        }

        Commands::Ping {
            target,
            count,
            from,
        } => {
            output::ping(&endpoint, target, count, from, cli.json).await?;
        }

        Commands::Connect => {
            match endpoint
                .request(&ControlRequest::SetPaused { paused: false })
                .await?
            {
                ControlResponse::Ok { message } => println!("{message}"),
                ControlResponse::Error { message } => return Err(anyhow!(message)),
                other => return Err(anyhow!("unexpected response: {other:?}")),
            }
        }

        Commands::Disconnect => {
            match endpoint
                .request(&ControlRequest::SetPaused { paused: true })
                .await?
            {
                ControlResponse::Ok { message } => println!("{message}"),
                ControlResponse::Error { message } => return Err(anyhow!(message)),
                other => return Err(anyhow!("unexpected response: {other:?}")),
            }
        }

        Commands::Set {
            accept_routes,
            manage_system_routes,
            enable_subnet,
            disable_subnet,
            advertise_routes,
            exit_node,
            advertise_exit_node,
        } => {
            let routes = advertise_routes.map(|routes| {
                routes
                    .into_iter()
                    .map(|route| route.trim().to_owned())
                    .filter(|route| !route.is_empty())
                    .collect()
            });
            let requests = [
                routes.map(|routes| ControlRequest::SetAdvertiseRoutes { routes }),
                accept_routes.map(|enabled| ControlRequest::SetAcceptRoutes { enabled }),
                manage_system_routes
                    .map(|enabled| ControlRequest::SetManageSystemRoutes { enabled }),
                advertise_exit_node.map(|enabled| ControlRequest::SetAdvertiseExitNode { enabled }),
                exit_node.map(|target| ControlRequest::SetExitNode {
                    target: output::parse_exit_target(&target),
                }),
            ];
            let mut responses = Vec::new();
            for request in requests.into_iter().flatten().chain(
                enable_subnet
                    .into_iter()
                    .map(|cidr| ControlRequest::SetSubnetRouteEnabled {
                        cidr,
                        enabled: true,
                    })
                    .chain(disable_subnet.into_iter().map(|cidr| {
                        ControlRequest::SetSubnetRouteEnabled {
                            cidr,
                            enabled: false,
                        }
                    })),
            ) {
                let response = endpoint.request(&request).await?;
                match response {
                    ControlResponse::Ok { message } if !cli.json => println!("{message}"),
                    response @ ControlResponse::Ok { .. } => responses.push(response),
                    response if response.error_message().is_some() => {
                        if cli.json {
                            output::json_response(&response)?;
                        }
                        bail!("{}", response.error_message().unwrap_or_default())
                    }
                    response => bail!("unexpected daemon response: {response:?}"),
                }
            }
            if cli.json {
                output::print_json(&responses)?;
            }
        }

        Commands::Service { action } => {
            system_service::run(action, config_path, explicit_config, cli.socket, cli.json).await?
        }

        command @ (Commands::Acl { .. } | Commands::Crl { .. }) => {
            security::run(command, &endpoint, cli.json).await?
        }
        Commands::Matrix => {
            output::matrix(&endpoint, cli.json).await?;
        }
        Commands::Whoami => diagnostics::whoami(&config_path, cli.json)?,
        Commands::Doctor => diagnostics::doctor(&config_path, cli.socket, cli.json).await?,
        Commands::Logs { follow, lines } => diagnostics::logs(&config_path, follow, lines).await?,
        Commands::Completions { shell } => {
            let shell = match shell {
                CompletionShell::Bash => clap_complete::Shell::Bash,
                CompletionShell::Zsh => clap_complete::Shell::Zsh,
                CompletionShell::Fish => clap_complete::Shell::Fish,
                CompletionShell::Powershell => clap_complete::Shell::PowerShell,
            };
            let mut completion = Vec::new();
            clap_complete::generate(shell, &mut Cli::command(), "hyphactl", &mut completion);
            if let Err(error) = io::stdout().lock().write_all(&completion) {
                if error.kind() != io::ErrorKind::BrokenPipe {
                    return Err(error.into());
                }
            }
        }

        Commands::Update { action } => {
            if let Err(error) =
                update::run(action, &config_path, cli.socket.as_deref(), cli.json).await
            {
                if let Some(failure) =
                    error.downcast_ref::<hypha_updater::commit::InstallationFailure>()
                {
                    eprintln!("{error:#}");
                    std::process::exit(if failure.rolled_back { 41 } else { 42 });
                }
                return Err(error);
            }
        }
    }

    Ok(())
}
