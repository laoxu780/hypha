use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use hypha_config::{
    default_config_dir, normalize_dns_domain, resolve_socket_path, NodeConfig, ProfileId,
    ProfileStore,
};
use hypha_protocol::{ControlRequest, ControlResponse, ProfileStatus};
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::handle::StopOutcome;

use crate::ipc::ControlListener;
use crate::ipc_dispatch::{error_response, serve_ipc_client};
use crate::profile_dns::ProfileDns;
use crate::profile_routes::ProfileRoutes;
use crate::runtime::{spawn_config, RunArgs, ShutdownSignal};
use crate::HyphaNodeHandle;

struct ActiveProfile {
    handle: HyphaNodeHandle,
    routes: ProfileRoutes,
    dns: Option<ProfileDns>,
    cleanup_error: Option<String>,
    route_cleanup_failed: bool,
}

const RETRY_DELAYS: [Duration; 5] = [
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(15),
    Duration::from_secs(30),
];

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct SavedProfiles {
    profiles: BTreeSet<String>,
}

struct Retry {
    attempts: usize,
    at: Instant,
    error: String,
}

struct Supervisor {
    stopping: bool,
    store: ProfileStore,
    args: RunArgs,
    registry: ProfileRoutes,
    active: BTreeMap<ProfileId, ActiveProfile>,
    desired: BTreeSet<ProfileId>,
    retries: BTreeMap<ProfileId, Retry>,
    desired_path: PathBuf,
}

impl Supervisor {
    fn new(store: ProfileStore, args: RunArgs) -> Self {
        let default_path = store.path(&ProfileId::default());
        Self {
            desired_path: default_path.with_extension("active-profiles.toml"),
            desired: BTreeSet::from([ProfileId::default()]),
            retries: BTreeMap::new(),
            stopping: false,
            store,
            args,
            registry: ProfileRoutes::new(ProfileId::default(), None),
            active: BTreeMap::new(),
        }
    }

    fn save_desired(&self, desired: &BTreeSet<ProfileId>) -> Result<()> {
        let settings = SavedProfiles {
            profiles: desired
                .iter()
                .filter(|id| !id.is_default())
                .map(ToString::to_string)
                .collect(),
        };
        hypha_config::write_private_file(
            &self.desired_path,
            toml::to_string_pretty(&settings)?.as_bytes(),
            true,
            Some(&self.store.path(&ProfileId::default())),
        )
    }

    fn set_desired(&mut self, id: &ProfileId, active: bool) -> Result<()> {
        let mut desired = self.desired.clone();
        let changed = if active {
            desired.insert(id.clone())
        } else {
            desired.remove(id)
        };
        if changed && !id.is_default() {
            self.save_desired(&desired)?;
        }
        self.desired = desired;
        if !active {
            self.retries.remove(id);
        }
        Ok(())
    }

    fn load_desired(&mut self) -> Result<()> {
        let text = match std::fs::symlink_metadata(&self.desired_path) {
            Ok(metadata) if metadata.is_file() => std::fs::read_to_string(&self.desired_path)?,
            Ok(_) => anyhow::bail!("active profile list must be a regular file"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let saved: SavedProfiles = toml::from_str(&text)?;
        for name in saved.profiles {
            let id = ProfileId::new(&name)?;
            if self.store.path(&id).is_file() {
                self.desired.insert(id);
            }
        }
        Ok(())
    }

    fn schedule_retry(&mut self, id: ProfileId, error: String) {
        let attempts = self.retries.get(&id).map_or(0, |retry| retry.attempts);
        let delay = RETRY_DELAYS[attempts.min(RETRY_DELAYS.len() - 1)];
        tracing::warn!(profile = %id, %error, ?delay, "profile restart scheduled");
        self.retries.insert(
            id,
            Retry {
                attempts: attempts.saturating_add(1),
                at: Instant::now() + delay,
                error,
            },
        );
    }

    async fn restore_desired(&mut self) {
        let desired: Vec<_> = self
            .desired
            .iter()
            .filter(|id| !id.is_default())
            .cloned()
            .collect();
        for id in desired {
            if let Err(error) = self.start(id.clone()).await {
                self.schedule_retry(id, format!("{error:#}"));
            }
        }
    }

    async fn user_start(&mut self, id: ProfileId) -> Result<()> {
        self.store.load_raw(&id)?;
        let was_active = self.active.contains_key(&id);
        self.start(id.clone()).await?;
        if let Err(error) = self.set_desired(&id, true) {
            if !was_active {
                self.stop(&id).await?;
            }
            return Err(error);
        }
        self.retries.remove(&id);
        Ok(())
    }

    async fn user_stop(&mut self, id: &ProfileId) -> Result<()> {
        self.set_desired(id, false)?;
        self.stop(id).await
    }

    async fn start(&mut self, id: ProfileId) -> Result<()> {
        if let Some(profile) = self.active.get(&id) {
            ensure!(
                profile.handle.stopped.borrow().is_none(),
                "profile '{id}' is still being cleaned up"
            );
            ensure!(
                profile.cleanup_error.is_none(),
                "profile '{id}' still requires cleanup"
            );
            return Ok(());
        }
        let mut config = self.store.load(&id)?;
        if !id.is_default() {
            config.validate_identity()?;
        }
        config.control_socket = None;
        config.dns_domain = normalize_dns_domain(&config.dns_domain)?;
        let args = if id.is_default() {
            self.args.clone()
        } else {
            self.args.for_named_profile(&config)?
        };
        args.apply(&mut config);
        let domain = config.dns_domain.clone();
        let path = self.store.path(&id);
        let routes = ProfileRoutes::new(id.clone(), Some(&self.registry));
        let (api, dns) = args.listeners();
        routes.reserve(&config, api, dns)?;
        let handle = match spawn_config(config, path, &args, Some((&id, routes.clone()))).await {
            Ok(node) => node,
            Err(error) => {
                routes.release();
                return Err(error.context(format!("could not start profile '{id}'")));
            }
        };
        let readiness = handle.readiness().await;
        let transport = &handle.transport;
        routes.update_bound(
            [
                Some(transport.local_addr()),
                transport.local_v6_addr(),
                readiness.dns_addr,
            ]
            .into_iter()
            .flatten(),
            transport.tcp_listen_addr(),
        );
        let mut binding = None;
        if !id.is_default() {
            let interface = handle.shared.control.read().await.tun_name.clone();
            if let (Some(address), Some(interface)) = (readiness.dns_addr, interface) {
                match ProfileDns::install(domain, address, interface).await {
                    Ok(dns) => binding = Some(dns),
                    Err(error) => {
                        tracing::warn!(profile = %id, %error, "could not configure system MagicDNS");
                        handle.shared.control.write().await.dns_error =
                            Some(format!("could not configure system MagicDNS: {error:#}"));
                    }
                }
            }
        }
        self.active.insert(
            id,
            ActiveProfile {
                handle,
                routes,
                dns: binding,
                cleanup_error: None,
                route_cleanup_failed: false,
            },
        );
        self.refresh_exit().await;
        Ok(())
    }

    async fn shutdown(&mut self) -> Result<()> {
        let mut failure = None;
        let ids: Vec<_> = self.active.keys().cloned().collect();
        for id in ids.into_iter().rev() {
            if let Err(error) = self.stop(&id).await {
                tracing::error!(%error, "profile shutdown failed");
                failure = Some(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }

    async fn stop(&mut self, id: &ProfileId) -> Result<()> {
        let Some(profile) = self.active.get_mut(id) else {
            return Ok(());
        };
        let dns_result = if let Some(dns) = &profile.dns {
            dns.remove().await
        } else {
            Ok(())
        };
        if dns_result.is_ok() {
            profile.dns = None;
        }
        profile.handle.shutdown();
        let outcome = profile.handle.stop_outcome().await;
        profile.route_cleanup_failed =
            !matches!(outcome, Ok(StopOutcome::Clean | StopOutcome::TaskFailed));
        let node_result = match outcome {
            Ok(StopOutcome::Clean | StopOutcome::TaskFailed) => Ok(()),
            Ok(StopOutcome::RouteCleanupFailed) => Err(anyhow::anyhow!(
                "system route cleanup failed; see daemon logs"
            )),
            Err(error) => Err(error),
        };
        if let Err(error) = node_result.and(dns_result) {
            profile.cleanup_error = Some(format!("{error:#}"));
            return Err(error.context(format!("could not fully clean up profile '{id}'")));
        }
        profile.routes.release();
        self.active.remove(id);
        self.refresh_exit().await;
        Ok(())
    }

    async fn refresh_exit(&self) {
        for profile in self
            .active
            .values()
            .filter(|profile| profile.cleanup_error.is_none())
        {
            if profile
                .handle
                .shared
                .control
                .read()
                .await
                .exit_node
                .is_some()
            {
                profile.handle.shared.sync_fast_routes().await;
            }
        }
    }

    fn remove(&mut self, id: &ProfileId) -> Result<()> {
        ensure!(
            !id.is_default(),
            "the default profile is managed through node.toml"
        );
        ensure!(
            !self.active.contains_key(id),
            "profile '{id}' must be stopped before removal"
        );
        self.set_desired(id, false)?;
        self.store.remove(id)
    }

    async fn status(&self, detailed: bool) -> Result<ControlResponse> {
        let ids: BTreeSet<_> = self
            .store
            .ids()?
            .into_iter()
            .chain(self.active.keys().cloned())
            .chain(self.retries.keys().cloned())
            .collect();
        let mut profiles = Vec::with_capacity(ids.len());
        for id in ids {
            let live = self.active.get(&id);
            let active = live
                .is_some_and(|p| p.cleanup_error.is_none() && p.handle.stopped.borrow().is_none());
            let config = self.store.load(&id);
            let status = match live.filter(|_| detailed && active) {
                Some(profile) => Some(Box::new(profile.handle.status().await)),
                _ => None,
            };
            let error = live
                .and_then(|p| p.cleanup_error.clone())
                .or_else(|| self.retries.get(&id).map(|retry| retry.error.clone()))
                .or_else(|| config.as_ref().err().map(|e| format!("{e:#}")));
            let config = config.ok();
            profiles.push(ProfileStatus {
                profile: id.to_string(),
                active,
                reconnecting: self.desired.contains(&id)
                    && !active
                    && live.is_none_or(|profile| !profile.route_cleanup_failed),
                network_name: config.as_ref().map(|cfg| cfg.network_name.clone()),
                cidr: config.as_ref().map(|cfg| cfg.cidr.clone()),
                dns_domain: config.map(|cfg| cfg.dns_domain),
                status,
                error,
            });
        }
        Ok(ControlResponse::Profiles { profiles })
    }

    async fn reap(&mut self) {
        let stopped: Vec<_> = self
            .active
            .iter()
            .filter(|(_, profile)| {
                !profile.route_cleanup_failed && profile.handle.stopped.borrow().is_some()
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in stopped {
            if let Err(error) = self.stop(&id).await {
                tracing::error!(profile = %id, %error, "could not clean up stopped profile");
                continue;
            }
            if self.desired.contains(&id) {
                self.schedule_retry(id, "tunnel stopped unexpectedly".into());
            }
        }
        let ready = self
            .retries
            .iter()
            .find(|(id, retry)| self.desired.contains(*id) && retry.at <= Instant::now())
            .map(|(id, _)| id.clone());
        if let Some(id) = ready {
            match self.start(id.clone()).await {
                Ok(()) => {
                    self.retries.remove(&id);
                }
                Err(error) => self.schedule_retry(id, format!("{error:#}")),
            }
        }
    }
}

async fn dispatch(supervisor: Arc<Mutex<Supervisor>>, request: ControlRequest) -> ControlResponse {
    dispatch_request(supervisor, request)
        .await
        .unwrap_or_else(error_response)
}

async fn dispatch_request(
    supervisor: Arc<Mutex<Supervisor>>,
    request: ControlRequest,
) -> Result<ControlResponse> {
    let mut state = supervisor.lock().await;
    ensure!(!state.stopping, "daemon is shutting down");
    match request {
        ControlRequest::ListProfiles => state.status(false).await,
        ControlRequest::ProfilesStatus => state.status(true).await,
        ControlRequest::StartProfile { profile } => {
            state.user_start(ProfileId::new(&profile)?).await?;
            Ok(ControlResponse::Ok {
                message: format!("profile '{profile}' started"),
            })
        }
        ControlRequest::StopProfile { profile } => {
            state.user_stop(&ProfileId::new(&profile)?).await?;
            Ok(ControlResponse::Ok {
                message: format!("profile '{profile}' stopped"),
            })
        }
        ControlRequest::SetProfileDnsDomain { profile, domain } => {
            let id = ProfileId::new(&profile)?;
            ensure!(
                !id.is_default(),
                "update the default DNS domain through system service installation"
            );
            ensure!(
                !state.active.contains_key(&id),
                "profile '{profile}' must be stopped before changing its DNS domain"
            );
            state.store.load_raw(&id)?;
            let config = hypha_config::save_dns_domain(&state.store.path(&id), &domain)?;
            Ok(ControlResponse::Ok {
                message: format!(
                    "MagicDNS suffix for profile '{profile}': {}",
                    config.dns_domain
                ),
            })
        }
        ControlRequest::Profile { profile, request }
            if matches!(
                *request,
                ControlRequest::DnsRecords
                    | ControlRequest::SetDnsRecord { .. }
                    | ControlRequest::ShowConfig
            ) =>
        {
            let id = profile
                .as_deref()
                .map(ProfileId::new)
                .transpose()?
                .unwrap_or_default();
            if let Some(profile) = state.active.get(&id) {
                ensure!(
                    profile.cleanup_error.is_none(),
                    "profile '{id}' still requires cleanup"
                );
                return Ok(profile.handle.control(*request).await);
            }
            let config = state.store.load(&id)?;
            match *request {
                ControlRequest::SetDnsRecord { name, address } => {
                    hypha_config::save_dns_record(
                        &state.store.path(&id),
                        &config.cert_b64,
                        &name,
                        address,
                    )?;
                    Ok(ControlResponse::Ok {
                        message: "MagicDNS records updated".into(),
                    })
                }
                ControlRequest::ShowConfig => Ok(ControlResponse::RedactedConfig {
                    toml: toml::to_string_pretty(&config.redacted())?,
                }),
                _ => Ok(ControlResponse::DnsRecords {
                    domain: config.dns_domain,
                    records: config.dns_records.into_iter().collect(),
                }),
            }
        }
        ControlRequest::RemoveProfile { profile } => {
            state.remove(&ProfileId::new(&profile)?)?;
            Ok(ControlResponse::Ok {
                message: format!("profile '{profile}' removed"),
            })
        }
        other => {
            let (id, request) = match other {
                ControlRequest::Profile { profile, request } => (
                    profile
                        .as_deref()
                        .map(ProfileId::new)
                        .transpose()?
                        .unwrap_or_default(),
                    *request,
                ),
                request => (ProfileId::default(), request),
            };
            let profile = state
                .active
                .get(&id)
                .filter(|p| p.cleanup_error.is_none() && p.handle.stopped.borrow().is_none())
                .with_context(|| format!("profile '{id}' is not active"))?;
            let handle = profile.handle.clone();
            // Keep lifecycle operations serialized with writes. Slow queries can run independently.
            if matches!(
                &request,
                ControlRequest::Status
                    | ControlRequest::Routes
                    | ControlRequest::MeshSnapshot { .. }
                    | ControlRequest::MeshMatrix
                    | ControlRequest::Ping { .. }
                    | ControlRequest::RemotePing { .. }
                    | ControlRequest::AclStatus
                    | ControlRequest::AclDetail
                    | ControlRequest::CrlStatus
                    | ControlRequest::DnsRecords
                    | ControlRequest::ShowConfig
            ) {
                drop(state);
            }
            Ok(handle.control(request).await)
        }
    }
}

/// Runs the service IPC endpoint and supervises all profiles on this Tokio runtime.
/// The default config remains the service owner and starts automatically as before.
pub async fn run_profiles(
    config_path: Option<PathBuf>,
    socket: Option<PathBuf>,
    args: RunArgs,
) -> Result<()> {
    let stopping = ShutdownSignal::new()?;
    let path =
        std::path::absolute(config_path.unwrap_or_else(|| default_config_dir().join("node.toml")))?;
    let config = NodeConfig::load(&path)
        .context("initialize the default profile before starting the daemon")?;
    let socket = resolve_socket_path(socket, Some(&config));
    let mut listener = ControlListener::bind(&socket, Some(&path)).await?;
    let mut supervisor = Supervisor::new(ProfileStore::new(path), args);
    supervisor.start(ProfileId::default()).await?;
    if let Err(error) = supervisor.load_desired() {
        tracing::warn!(%error, "could not read active profiles from previous run");
    }
    supervisor.restore_desired().await;
    let supervisor = Arc::new(Mutex::new(supervisor));
    let mut clients = JoinSet::new();
    let mut reap = tokio::time::interval(Duration::from_secs(1));
    let stopping = stopping.wait();
    tokio::pin!(stopping);
    let signal = loop {
        tokio::select! {
            result = &mut stopping => break result,
            _ = reap.tick() => {
                if let Ok(mut supervisor) = supervisor.clone().try_lock_owned() {
                    clients.spawn(async move { supervisor.reap().await });
                }
            }
            _ = clients.join_next(), if !clients.is_empty() => {},
            accepted = listener.accept(), if clients.len() < 64 => match accepted {
                Ok(stream) => {
                    let supervisor = supervisor.clone();
                    clients.spawn(async move {
                        let _ = serve_ipc_client(stream, |request| dispatch(supervisor, request)).await;
                    });
                }
                Err(error) => {
                    tracing::warn!(%error, "could not accept profile IPC client");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    };
    drop(listener);
    let mut supervisor = supervisor.lock().await;
    supervisor.stopping = true;
    clients.shutdown().await;
    let result = supervisor.shutdown().await;
    signal?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_test_ipv4_packet, HyphaNode, MockTunDevice, NodeOptions};
    use hypha_protocol::{parse_ipv4_cidr, ProfileConflictKind};
    use hypha_transport::{NatBehavior, SimNetwork};

    fn config(name: &str, cidr: &str, domain: &str) -> NodeConfig {
        let mut config = NodeConfig::init_network(
            name.into(),
            name.into(),
            cidr.into(),
            "127.0.0.1:0".parse().unwrap(),
            vec![],
            false,
            None,
        )
        .unwrap();
        config.dns_domain = domain.into();
        config.upnp_enabled = false;
        config
    }

    fn id(name: &str) -> ProfileId {
        ProfileId::new(name).unwrap()
    }

    fn conflict(error: anyhow::Error, expected: ProfileConflictKind) {
        assert!(
            matches!(error_response(error), ControlResponse::ProfileConflict { kind, .. } if kind == expected)
        );
    }

    fn test_args() -> RunArgs {
        #[derive(clap::Parser)]
        struct TestArgs {
            #[command(flatten)]
            run: RunArgs,
        }
        <TestArgs as clap::Parser>::parse_from(["test", "--no-tun", "--no-stun", "--no-upnp"]).run
    }

    #[tokio::test]
    async fn supervisor_restores_desired_profiles_and_cancels_retries_on_stop() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.toml");
        config("home", "100.65.0.0/24", "home.test")
            .save_new(&path)
            .unwrap();
        let store = ProfileStore::new(path);
        let work = id("work");
        let travel = id("travel");
        store
            .add(&work, &config("work", "100.66.0.0/24", "work.test"))
            .unwrap();
        store
            .add(&travel, &config("travel", "100.67.0.0/24", "travel.test"))
            .unwrap();
        let mut original = Supervisor::new(store.clone(), test_args());
        original.start(ProfileId::default()).await.unwrap();
        original.user_start(work.clone()).await.unwrap();
        original.user_start(travel.clone()).await.unwrap();
        original.shutdown().await.unwrap();

        let mut restarted = Supervisor::new(store.clone(), test_args());
        restarted.start(ProfileId::default()).await.unwrap();
        restarted.load_desired().unwrap();
        restarted.restore_desired().await;
        assert!(restarted.active.contains_key(&work) && restarted.active.contains_key(&travel));
        let handle = restarted.active[&work].handle.clone();
        handle.transport.request_shutdown();
        assert!(matches!(
            handle.stop_outcome().await.unwrap(),
            StopOutcome::TaskFailed
        ));
        drop(handle);
        restarted.reap().await;
        assert!(!restarted.active.contains_key(&work));
        let retry = &restarted.retries[&work];
        assert_eq!(retry.attempts, 1);
        assert!(retry.at > Instant::now());
        restarted.retries.get_mut(&work).unwrap().at = Instant::now();
        restarted.reap().await;
        assert!(restarted.active.contains_key(&work));

        let handle = restarted.active[&travel].handle.clone();
        handle.transport.request_shutdown();
        handle.stop_outcome().await.unwrap();
        drop(handle);
        restarted.reap().await;
        assert!(restarted.retries.contains_key(&travel));
        restarted.user_stop(&travel).await.unwrap();
        assert!(!restarted.retries.contains_key(&travel));
        restarted.reap().await;
        assert!(!restarted.active.contains_key(&travel));
        let mut check = Supervisor::new(store, test_args());
        check.load_desired().unwrap();
        assert!(!check.desired.contains(&travel));
        assert_eq!(check.desired, BTreeSet::from([ProfileId::default(), work]));
        restarted.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn supervisor_routes_legacy_and_named_ipc_and_rejects_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.toml");
        let mut home = config("home", "100.65.0.0/24", "home.test");
        let reservation = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        home.listen_addr = reservation.local_addr().unwrap();
        drop(reservation);
        home.exit_node = Some("gateway".into());
        home.save_new(&path).unwrap();
        let store = ProfileStore::new(path);
        let work = config("work", "100.66.0.0/24", "work.test");
        store.add(&id("work"), &work).unwrap();
        store
            .add(
                &id("overlap"),
                &config("overlap", "100.65.0.0/28", "overlap.test"),
            )
            .unwrap();
        store
            .add(&id("dns"), &config("dns", "100.67.0.0/24", "HOME.Test."))
            .unwrap();
        let mut blocked_port = config("port", "100.68.0.0/24", "port.test");
        blocked_port.listen_addr = home.listen_addr;
        store.add(&id("port"), &blocked_port).unwrap();
        let mut other_exit = config("exit", "100.69.0.0/24", "exit.test");
        other_exit.exit_node = Some("gateway".into());
        store.add(&id("exit"), &other_exit).unwrap();
        let args = test_args();
        let mut supervisor = Supervisor::new(store, args);
        supervisor.start(id("default")).await.unwrap();
        supervisor.start(id("work")).await.unwrap();
        for (name, kind) in [
            ("overlap", ProfileConflictKind::Cidr),
            ("dns", ProfileConflictKind::DnsDomain),
            ("port", ProfileConflictKind::UdpPort),
            ("exit", ProfileConflictKind::ExitNode),
        ] {
            conflict(supervisor.start(id(name)).await.unwrap_err(), kind);
        }
        let supervisor = Arc::new(Mutex::new(supervisor));
        #[cfg(unix)]
        {
            let socket = dir.path().join("hypha.sock");
            let owner = dir.path().join("node.toml");
            let mut listener = ControlListener::bind(&socket, Some(&owner)).await.unwrap();
            let handler = supervisor.clone();
            let ipc = tokio::spawn(async move {
                for _ in 0..2 {
                    let stream = listener.accept().await.unwrap();
                    let handler = handler.clone();
                    serve_ipc_client(stream, move |req| dispatch(handler, req))
                        .await
                        .unwrap();
                }
            });
            for (profile, name) in [(None, "home"), (Some("work"), "work")] {
                let response = hypha_client::send_control_request(
                    &socket,
                    &ControlRequest::Status.for_profile(profile),
                )
                .await
                .unwrap();
                assert!(
                    matches!(response, ControlResponse::Status { network_name, .. } if network_name == name)
                );
            }
            ipc.await.unwrap();
        }
        let mut supervisor = supervisor.lock().await;
        let response = supervisor.status(true).await.unwrap();
        assert!(
            matches!(response, ControlResponse::Profiles { profiles } if profiles.iter().filter(|p| p.active && p.status.is_some()).count() == 2)
        );
        supervisor.stop(&id("default")).await.unwrap();
        assert!(supervisor.active.contains_key(&id("work")));
        supervisor.start(id("exit")).await.unwrap();
        supervisor.stop(&id("exit")).await.unwrap();
        supervisor.stop(&id("work")).await.unwrap();
    }

    #[test]
    fn exit_and_subnet_reservations_survive_until_cleanup() {
        let a = ProfileRoutes::new(id("one"), None);
        let b = ProfileRoutes::new(id("two"), Some(&a));
        a.reserve(&config("one", "100.70.0.0/24", "one.test"), None, None)
            .unwrap();
        b.reserve(&config("two", "100.71.0.0/24", "two.test"), None, None)
            .unwrap();
        a.update_exit(true, || Ok(())).unwrap();
        a.update_exit(false, || Ok(())).unwrap();
        conflict(
            b.update_exit(true, || Ok(())).unwrap_err(),
            ProfileConflictKind::ExitNode,
        );
        a.exit_cleaned();
        b.update_exit(true, || Ok(())).unwrap();

        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        {
            let learned = parse_ipv4_cidr("192.0.2.0/24").unwrap();
            a.publish_remote([learned].into_iter(), true);
            a.publish_remote(std::iter::empty(), true);
            assert!(b.publish_remote([learned].into_iter(), true).is_empty());
            a.reconciled_subnets(std::iter::empty());
            assert_eq!(b.publish_remote([learned].into_iter(), true).len(), 1);
        }
    }

    #[tokio::test]
    async fn two_tuns_keep_independent_data_and_remote_route_reservations() {
        let network = SimNetwork::new();
        let one = config("one", "100.70.0.0/24", "one.test");
        let two = config("two", "100.71.0.0/24", "two.test");
        let a = ProfileRoutes::new(id("one"), None);
        let b = ProfileRoutes::new(id("two"), Some(&a));
        a.reserve(&one, None, None).unwrap();
        b.reserve(&two, None, None).unwrap();
        let mut nodes = Vec::new();
        for (index, (config, routes)) in
            [(one, a.clone()), (two, b.clone())].into_iter().enumerate()
        {
            let (tun, client) = MockTunDevice::pair(config.mtu);
            let transport = network.add_node(
                (std::net::Ipv4Addr::new(127, 0, 0, 1), 51000 + index as u16).into(),
                NatBehavior::Public,
            );
            let handle = HyphaNode::new_with_profile(
                config,
                transport,
                Some(tun),
                NodeOptions::fast_for_tests(),
                Some(routes),
            )
            .unwrap()
            .spawn()
            .await
            .unwrap();
            nodes.push((handle, client));
        }
        for (index, (handle, client)) in nodes.iter().enumerate() {
            let ip = handle.local_ip().await;
            let packet = build_test_ipv4_packet(ip, ip, &[index as u8]);
            client.inject_outbound_ip(packet.clone());
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), client.recv_delivered_ip())
                    .await
                    .unwrap(),
                Some(packet)
            );
        }
        let learned = parse_ipv4_cidr("192.0.2.0/24").unwrap();
        assert_eq!(a.publish_remote([learned].into_iter(), false).len(), 1);
        assert!(b.publish_remote([learned].into_iter(), false).is_empty());
        let later = ProfileRoutes::new(id("later"), Some(&a));
        conflict(
            later
                .reserve(&config("later", "192.0.2.0/25", "later.test"), None, None)
                .unwrap_err(),
            ProfileConflictKind::Cidr,
        );
        for (handle, _) in nodes {
            handle.shutdown();
            handle.wait_stopped().await.unwrap();
        }
    }
}
