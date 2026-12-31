use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Args;
use hypha_config::{default_config_dir, resolve_socket_path, NodeConfig};
use hypha_transport::{TcpFallbackTransport, Transport};

#[cfg(not(target_os = "android"))]
use crate::RealTunDevice;
use crate::{HyphaNode, NodeOptions, TunDevice};

/// Shared options for foreground and system-service nodes.
#[derive(Args, Clone, Default)]
pub struct RunArgs {
    /// Run as a relay without an OS TUN interface.
    #[arg(long)]
    no_tun: bool,
    /// MagicDNS UDP listen address.
    #[arg(long)]
    dns_listen: Option<SocketAddr>,
    /// Legacy JSON management API listen address (disabled by default).
    #[arg(long)]
    api_listen: Option<SocketAddr>,
    /// TCP tunnel listen address.
    #[arg(long)]
    tcp_listen: Option<SocketAddr>,
    /// Outbound TCP relay endpoint(s).
    #[arg(long)]
    tcp_fallback: Vec<SocketAddr>,
    /// Public TCP tunnel address(es) to advertise in invitations.
    #[arg(long = "tcp-public")]
    tcp_public_endpoints: Vec<SocketAddr>,
    /// STUN server(s) to use for endpoint discovery.
    #[arg(long = "stun")]
    stun_servers: Vec<String>,
    /// Disable STUN probes.
    #[arg(long)]
    no_stun: bool,
    /// Local LAN subnets to advertise.
    #[arg(long, value_delimiter = ',')]
    advertise_routes: Vec<String>,
    /// Install routes to remote LAN subnets.
    #[arg(long)]
    accept_routes: bool,
    /// Override whether the daemon maintains system routes automatically.
    #[arg(long, value_name = "true|false")]
    manage_system_routes: Option<bool>,
    /// Advertise this node as an Exit Node.
    #[arg(long)]
    advertise_exit_node: bool,
    /// Exit Node name or virtual IP.
    #[arg(long)]
    exit_node: Option<String>,
    /// Bearer token for the management API.
    #[arg(long)]
    api_token: Option<String>,
    /// Disable automatic NAT-PMP and UPnP port mapping.
    #[arg(long)]
    no_upnp: bool,
}

pub async fn run_node(
    config_path: Option<PathBuf>,
    socket: Option<PathBuf>,
    args: RunArgs,
) -> Result<()> {
    let stopping = ShutdownSignal::new()?;
    let config_path =
        std::path::absolute(config_path.unwrap_or_else(|| default_config_dir().join("node.toml")))?;
    let mut config = NodeConfig::load(&config_path).context(
        "initialize with `hyphactl init` or import an invite with `hyphactl join` before starting",
    )?;
    config.control_socket = Some(resolve_socket_path(socket, Some(&config)));
    args.apply(&mut config);
    let handle = spawn_config(config, config_path, &args, None).await?;
    let stopping = stopping.wait();
    tokio::select! {
        result = handle.wait_stopped() => result,
        result = stopping => {
            handle.shutdown();
            handle.wait_stopped().await?;
            result?;
            Ok(())
        }
    }
}

impl RunArgs {
    pub(crate) fn apply(&self, config: &mut NodeConfig) {
        if !self.stun_servers.is_empty() {
            config.stun_servers = self.stun_servers.clone();
        }
        if !self.advertise_routes.is_empty() {
            config.advertise_routes = self.advertise_routes.clone();
        }
        config.accept_routes |= self.accept_routes;
        if let Some(enabled) = self.manage_system_routes {
            config.manage_system_routes = enabled;
        }
        config.advertise_exit_node |= self.advertise_exit_node;
        config.upnp_enabled &= !self.no_upnp;
        if let Some(exit) = self.exit_node.clone() {
            config.exit_node = nonempty(exit);
        }
        if let Some(token) = self.api_token.clone() {
            config.api_token = nonempty(token);
        }
        if self.tcp_listen.is_some() {
            config.tcp_listen = self.tcp_listen;
        }
        config
            .tcp_fallback
            .extend(self.tcp_fallback.iter().copied());
        config.tcp_fallback.sort_unstable();
        config.tcp_fallback.dedup();
        if !self.tcp_public_endpoints.is_empty() {
            config.tcp_public_endpoints = self.tcp_public_endpoints.clone();
        }
    }

    pub(crate) fn for_named_profile(&self, config: &NodeConfig) -> Result<Self> {
        let dns_listen = if self.no_tun {
            None
        } else if cfg!(target_os = "macos") {
            Some((std::net::Ipv4Addr::LOCALHOST, 0).into())
        } else {
            Some((config.cert()?.virtual_ip, 53).into())
        };
        Ok(Self {
            no_tun: self.no_tun,
            no_stun: self.no_stun,
            no_upnp: self.no_upnp,
            dns_listen,
            ..Self::default()
        })
    }

    pub(crate) fn listeners(&self) -> (Option<SocketAddr>, Option<SocketAddr>) {
        (self.api_listen, self.dns_listen)
    }
}

pub(crate) async fn spawn_config(
    config: NodeConfig,
    config_path: PathBuf,
    args: &RunArgs,
    profile: Option<(
        &hypha_config::ProfileId,
        crate::profile_routes::ProfileRoutes,
    )>,
) -> Result<crate::HyphaNodeHandle> {
    let cert = config.cert()?;
    let transport = Arc::new(
        TcpFallbackTransport::bind(
            config.listen_addr,
            config.tcp_listen,
            config.tcp_fallback.clone(),
        )
        .await
        .context("could not start mesh transport")?,
    );
    let tun: Option<Arc<dyn TunDevice>> = if args.no_tun {
        None
    } else {
        #[cfg(target_os = "android")]
        anyhow::bail!("Android requires a VpnService-provided TUN descriptor");
        #[cfg(not(target_os = "android"))]
        let dev = RealTunDevice::create_for_profile(
            cert.virtual_ip,
            cert.cidr_prefix,
            config.mtu,
            profile.as_ref().map(|(id, _)| id.as_str()),
        )
        .context(
            "could not create TUN interface; check system privileges and driver availability",
        )?;
        #[cfg(not(target_os = "android"))]
        Some(Arc::new(dev))
    };
    let options = NodeOptions {
        enable_stun: !args.no_stun,
        discover_local_interfaces: !cfg!(test),
        dns_listen: args.dns_listen,
        api_listen: args.api_listen,
        config_path: Some(config_path),
        ..NodeOptions::default()
    };
    let network = config.network_name.clone();
    let handle = HyphaNode::new_with_profile(
        config,
        transport.clone(),
        tun,
        options,
        profile.map(|(_, routes)| routes),
    )?
    .spawn()
    .await?;
    println!(
        "Hypha node '{}' ({}, network {}) listening on {}",
        cert.name,
        cert.virtual_ip,
        network,
        transport.local_addr()
    );
    if let Some(addr) = transport.tcp_listen_addr() {
        println!("TCP fallback listening on {addr}");
    }

    Ok(handle)
}

pub(crate) struct ShutdownSignal {
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
}

impl ShutdownSignal {
    pub(crate) fn new() -> std::io::Result<Self> {
        Ok(Self {
            #[cfg(unix)]
            terminate: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?,
        })
    }

    pub(crate) async fn wait(self) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            let mut terminate = self.terminate;
            tokio::select! {
                result = tokio::signal::ctrl_c() => result,
                _ = terminate.recv() => Ok(()),
            }
        }
        #[cfg(not(unix))]
        tokio::signal::ctrl_c().await
    }
}

fn nonempty(value: String) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}
