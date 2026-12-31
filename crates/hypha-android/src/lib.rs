#![cfg(unix)]

use hypha_protocol::recover_lock;

use std::{
    collections::VecDeque,
    io::{self, Write},
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{ensure, Context, Result};
use hypha_node::{
    ExternalTunDevice, HyphaNode, HyphaNodeHandle, NodeOptions, RouteDelegate, TunDevice,
};
use hypha_protocol::{ControlRequest, ControlResponse, InviteToken};
use hypha_transport::TcpFallbackTransport;
use serde_json::json;
use tokio::runtime::{Builder, Runtime};
use tracing_subscriber::fmt::MakeWriter;

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum AndroidError {
    #[error("{reason}")]
    Operation { reason: String },
}

impl From<anyhow::Error> for AndroidError {
    fn from(error: anyhow::Error) -> Self {
        Self::Operation {
            reason: format!("{error:#}"),
        }
    }
}

#[derive(Clone, uniffi::Record)]
pub struct AndroidRouteSpec {
    pub virtual_ip: String,
    pub prefix_len: u8,
    pub mtu: u16,
    pub dns_server: String,
    pub dns_search_domain: String,
    pub routes: Vec<String>,
    pub exit_active: bool,
}

impl From<hypha_node::AndroidRouteSpec> for AndroidRouteSpec {
    fn from(spec: hypha_node::AndroidRouteSpec) -> Self {
        Self {
            virtual_ip: spec.virtual_ip,
            prefix_len: spec.prefix_len,
            mtu: spec.mtu,
            dns_server: spec.dns_server,
            dns_search_domain: spec.dns_search_domain,
            routes: spec.routes,
            exit_active: spec.exit_active,
        }
    }
}

#[uniffi::export(callback_interface)]
pub trait AndroidVpnCallback: Send + Sync {
    fn rebuild_vpn(&self, spec: AndroidRouteSpec) -> std::result::Result<i32, AndroidError>;
    fn protect_socket(&self, fd: i32) -> bool;
    fn on_state_changed(&self);
}

struct Delegate(Arc<dyn AndroidVpnCallback>);

impl RouteDelegate for Delegate {
    fn rebuild(&self, spec: hypha_node::AndroidRouteSpec) -> Result<Arc<dyn TunDevice>> {
        let mtu = spec.mtu;
        let fd = self.0.rebuild_vpn(spec.into())?;
        adopt_tun(fd, mtu)
    }
}

struct Active {
    node: HyphaNodeHandle,
    routes: tokio::task::JoinHandle<()>,
    stopping: tokio::sync::watch::Sender<bool>,
    rebuild: Arc<tokio::sync::Notify>,
}

impl Active {
    async fn stop(self) {
        self.stopping.send_replace(true);
        let _ = self.routes.await;
        self.node.shutdown();
        if let Err(error) = self.node.wait_stopped().await {
            tracing::warn!(%error, "node stopped with an error");
        }
    }
}

#[derive(uniffi::Object)]
pub struct HyphaAndroidEngine {
    config_path: PathBuf,
    callback: Arc<dyn AndroidVpnCallback>,
    runtime: Runtime,
    active: Mutex<Option<Active>>,
}

#[uniffi::export]
impl HyphaAndroidEngine {
    #[uniffi::constructor]
    pub fn new(
        config_dir: String,
        callback: Box<dyn AndroidVpnCallback>,
    ) -> std::result::Result<Self, AndroidError> {
        let directory = PathBuf::from(config_dir);
        if !directory.is_absolute() {
            return Err(anyhow::anyhow!("configuration directory must be absolute").into());
        }
        let runtime = Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(anyhow::Error::from)?;
        install_logging();
        Ok(Self {
            config_path: directory.join("node.toml"),
            callback: callback.into(),
            runtime,
            active: Mutex::new(None),
        })
    }

    pub fn preview_invite(&self, input: String) -> std::result::Result<String, AndroidError> {
        let token = validated_invite(&input)?;
        Ok(
            json!({"network": token.network_name, "name": token.node_name, "ip": token.assigned_ip,
            "expires_at": token.expires_at})
            .to_string(),
        )
    }

    pub fn join_network(
        &self,
        input: String,
        device_name: Option<String>,
    ) -> std::result::Result<String, AndroidError> {
        let token = validated_invite(&input)?;
        let active = recover_lock(self.active.lock());
        if active.is_some() {
            return Err(anyhow::anyhow!("stop VPN before joining another network").into());
        }
        let name = device_name
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        if let Some(name) = &name {
            if name.contains('.') || hypha_config::normalize_dns_domain(name).is_err() {
                return Err(anyhow::anyhow!("invalid device name").into());
            }
        }
        let mut config = self.runtime.block_on(hypha_client::join_network(
            &token,
            "0.0.0.0:0".parse().unwrap(),
            name,
            Vec::new(),
        ))?;
        config.control_socket = None;
        config.upnp_enabled = false;
        config.mtu = 1280;
        config.save(&self.config_path)?;
        drop(active);
        self.callback.on_state_changed();
        self.identity()
    }

    pub fn identity(&self) -> std::result::Result<String, AndroidError> {
        let config = hypha_config::NodeConfig::load(&self.config_path)?;
        let cert = config.cert()?;
        Ok(json!({"network": config.network_name, "name": cert.name, "ip": cert.virtual_ip, "prefix_len": cert.cidr_prefix,
            "dns_domain": config.dns_domain, "mtu": config.mtu, "version": hypha_node::SOFTWARE_VERSION}).to_string())
    }

    pub fn start(
        &self,
        initial_tun_fd: i32,
        upstream_dns: Vec<String>,
    ) -> std::result::Result<(), AndroidError> {
        let mut active = recover_lock(self.active.lock());
        let _runtime = self.runtime.enter();
        // Always consume a detached fd, including a repeated start or failed config load.
        let initial_tun = if initial_tun_fd >= 0 {
            Some(adopt_tun(initial_tun_fd, 1280)?)
        } else {
            None
        };
        if active.is_some() {
            return Ok(());
        }
        let mut config = hypha_config::NodeConfig::load(&self.config_path)?;
        config.control_socket = None;
        config.upnp_enabled = false;
        config.mtu = 1280;
        let initial_spec = initial_route_spec(&config)?;
        let initial_tun = match initial_tun {
            Some(tun) => tun,
            None => adopt_tun(self.callback.rebuild_vpn(initial_spec.clone())?, config.mtu)?,
        };
        let stopping = tokio::sync::watch::channel(false).0;
        let rebuild = Arc::new(tokio::sync::Notify::new());
        let (node, routes) = self.runtime.block_on(async {
            let tcp = config.tcp_fallback.clone();
            let transport =
                Arc::new(TcpFallbackTransport::bind(config.listen_addr, None, tcp).await?);
            let node = HyphaNode::new(
                config,
                transport,
                Some(initial_tun),
                NodeOptions {
                    config_path: Some(self.config_path.clone()),
                    virtual_dns: Some(upstreams(upstream_dns)),
                    ..NodeOptions::default()
                },
            )?
            .spawn()
            .await?;
            let routes = tokio::spawn(observe_routes(
                node.clone(),
                self.callback.clone(),
                initial_spec.routes,
                stopping.subscribe(),
                rebuild.clone(),
            ));
            Ok::<_, anyhow::Error>((node, routes))
        })?;
        *active = Some(Active {
            node,
            routes,
            stopping,
            rebuild,
        });
        Ok(())
    }

    pub fn stop(&self) {
        let mut active = recover_lock(self.active.lock());
        if let Some(service) = active.take() {
            self.runtime.block_on(service.stop());
        }
        drop(active);
        self.callback.on_state_changed();
    }

    pub fn rebuild_routes(&self) {
        if let Some(active) = recover_lock(self.active.lock()).as_ref() {
            active.rebuild.notify_one();
        }
    }

    pub fn notify_network_changed(&self, upstream_dns: Vec<String>) {
        if let Some(node) = self.node() {
            self.runtime.spawn(async move {
                if let Err(error) = node.notify_network_changed(upstreams(upstream_dns)).await {
                    tracing::warn!(%error, "underlay rebind failed");
                }
            });
        }
    }

    pub fn control(&self, request_json: String) -> std::result::Result<String, AndroidError> {
        let request: ControlRequest =
            serde_json::from_str(&request_json).context("invalid local control request")?;
        let node = self.node().context("VPN service is not running")?;
        let response = self.runtime.block_on(node.control(request));
        Ok(serde_json::to_string(&response).context("could not encode local status")?)
    }

    pub fn recent_logs(&self, max_lines: u32) -> String {
        let ring = recover_lock(LOGS.lock());
        ring.iter()
            .skip(ring.len().saturating_sub(max_lines as usize))
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn export_diagnostics(&self) -> std::result::Result<String, AndroidError> {
        let summary = self.node().map(|node| self.runtime.block_on(node.status()));
        let state = match summary {
            Some(ControlResponse::Status {
                peers,
                paused,
                accept_routes,
                exit_node_status,
                ..
            }) => json!({
                "paused": paused, "peer_count": peers.len(), "direct_count": peers.iter().filter(|p|p.direct_addr.is_some()).count(),
                "accept_routes": accept_routes, "exit_state": exit_node_status.state,
            }),
            _ => json!({"running": false}),
        };
        Ok(json!({"version": hypha_node::SOFTWARE_VERSION, "platform": "android", "arch": std::env::consts::ARCH, "status": state}).to_string())
    }

    pub fn forget_identity(&self) -> std::result::Result<(), AndroidError> {
        let active = recover_lock(self.active.lock());
        if active.is_some() {
            return Err(anyhow::anyhow!("stop VPN before forgetting the identity").into());
        }
        match std::fs::remove_file(&self.config_path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(anyhow::Error::from(error).into()),
        }
    }
}

impl HyphaAndroidEngine {
    fn node(&self) -> Option<HyphaNodeHandle> {
        recover_lock(self.active.lock())
            .as_ref()
            .map(|active| active.node.clone())
    }
}

impl Drop for HyphaAndroidEngine {
    fn drop(&mut self) {
        if let Some(active) = self.active.get_mut().unwrap().take() {
            self.runtime.block_on(active.stop());
        }
    }
}

fn adopt_tun(fd: i32, mtu: u16) -> Result<Arc<dyn TunDevice>> {
    ensure!(
        fd >= 0,
        "Android VPN permission missing or tunnel unavailable"
    );
    // SAFETY: the VpnService callback transfers its detached descriptor to Rust.
    Ok(Arc::new(unsafe {
        ExternalTunDevice::from_raw_fd(fd, "Hypha VPN".into(), mtu)?
    }))
}

fn initial_route_spec(config: &hypha_config::NodeConfig) -> Result<AndroidRouteSpec> {
    let cert = config.cert()?;
    Ok(AndroidRouteSpec {
        virtual_ip: cert.virtual_ip.to_string(),
        prefix_len: cert.cidr_prefix,
        mtu: config.mtu,
        dns_server: "100.100.100.100".into(),
        dns_search_domain: config.dns_domain.clone(),
        routes: Vec::new(),
        exit_active: false,
    })
}

fn upstreams(values: Vec<String>) -> Vec<IpAddr> {
    values
        .iter()
        .filter_map(|value| value.parse().ok())
        .collect()
}

fn validated_invite(input: &str) -> Result<InviteToken> {
    ensure!(input.len() <= 32 * 1024, "invitation is too long");
    let encoded = input
        .split(|ch: char| !(ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-')))
        .find(|word| word.starts_with("hypha1_") || word.starts_with("hypha2_"))
        .context("missing Hypha invitation")?;
    let token = InviteToken::from_token_string(encoded)?;
    hypha_crypto::verify_invite_token(&token, hypha_config::now_unix_secs())?;
    Ok(token)
}

async fn observe_routes(
    node: HyphaNodeHandle,
    callback: Arc<dyn AndroidVpnCallback>,
    mut installed: Vec<String>,
    mut stopping: tokio::sync::watch::Receiver<bool>,
    rebuild: Arc<tokio::sync::Notify>,
) {
    let delegate = Arc::new(Delegate(callback.clone()));
    let mut ticks = tokio::time::interval(Duration::from_secs(1));
    loop {
        let forced = tokio::select! {
            biased;
            _ = stopping.changed() => break,
            _ = rebuild.notified() => true,
            _ = ticks.tick() => false,
        };
        let spec = node.route_spec().await;
        if forced || spec.routes != installed {
            let desired = spec.routes.clone();
            match node.apply_route_delegate(delegate.clone(), spec).await {
                Ok(()) => installed = desired,
                Err(error) => tracing::warn!(%error, "Android VPN route rebuild failed"),
            }
        }
        callback.on_state_changed();
    }
}

static LOGS: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

struct LineBuffer(Vec<u8>);

impl Write for LineBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let room = 4096usize.saturating_sub(self.0.len());
        self.0.extend_from_slice(&bytes[..room.min(bytes.len())]);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for LineBuffer {
    fn drop(&mut self) {
        let mut log = recover_lock(LOGS.lock());
        if log.len() == 256 {
            log.pop_front();
        }
        log.push_back(String::from_utf8_lossy(&self.0).trim_end().to_owned());
    }
}

struct LogWriter;
impl<'a> MakeWriter<'a> for LogWriter {
    type Writer = LineBuffer;
    fn make_writer(&'a self) -> Self::Writer {
        LineBuffer(Vec::new())
    }
}

fn install_logging() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(LogWriter)
            .try_init();
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Callback;
    impl AndroidVpnCallback for Callback {
        fn rebuild_vpn(&self, _: AndroidRouteSpec) -> std::result::Result<i32, AndroidError> {
            Ok(-1)
        }
        fn protect_socket(&self, _: i32) -> bool {
            false
        }
        fn on_state_changed(&self) {}
    }

    #[test]
    fn preserves_private_config_and_handles_missing_tun_without_host_changes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let engine =
            HyphaAndroidEngine::new(dir.path().display().to_string(), Box::new(Callback)).unwrap();
        assert!(engine
            .preview_invite("https://example.invalid/invalid".into())
            .is_err());
        let config = hypha_config::NodeConfig::init_network(
            "mesh".into(),
            "android".into(),
            "10.66.0.0/24".into(),
            "127.0.0.1:0".parse().unwrap(),
            vec![],
            false,
            None,
        )
        .unwrap();
        config.save(&engine.config_path).unwrap();
        assert_eq!(
            engine.config_path.metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(engine.start(-1, vec![]).is_err());
        let export = engine.export_diagnostics().unwrap();
        assert!(!export.contains("10.66.0.1"));
        assert!(!export.contains("mesh"));
        engine.forget_identity().unwrap();
        assert!(!engine.config_path.exists());
    }
}
