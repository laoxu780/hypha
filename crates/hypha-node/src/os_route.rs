use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use anyhow::{bail, ensure, Result};
use hypha_nat::local_lan_overlaps_cidr;
use tokio::sync::watch;

use crate::state::{FastRouteEntry, SharedNode};

#[cfg_attr(target_os = "linux", path = "os_route/linux.rs")]
#[cfg_attr(target_os = "macos", path = "os_route/macos.rs")]
#[cfg_attr(target_os = "windows", path = "os_route/windows.rs")]
mod platform;

#[cfg(test)]
#[path = "os_route/tests.rs"]
mod tests;

type Prefix = (Ipv4Addr, u8);
const SPLIT_DEFAULTS: [Prefix; 2] = [(Ipv4Addr::UNSPECIFIED, 1), (Ipv4Addr::new(128, 0, 0, 0), 1)];

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct DesiredOsRoutes {
    subnets: Vec<Prefix>,
    pub(crate) exit: Option<FastRouteEntry>,
    bypass: Vec<Ipv4Addr>,
}

impl DesiredOsRoutes {
    pub(crate) fn new(
        mut subnets: Vec<Prefix>,
        exit: Option<FastRouteEntry>,
        mut bypass: Vec<Ipv4Addr>,
    ) -> Self {
        subnets.sort_unstable();
        subnets.dedup();
        bypass.sort_unstable();
        bypass.dedup();
        Self {
            subnets,
            exit,
            bypass,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Path {
    interface: platform::Interface,
    gateway: Option<Ipv4Addr>,
}

pub(crate) struct Entry {
    path: Option<Path>,
    marked: bool,
    usable: bool,
    // Darwin can replace its own ephemeral route-cache entry with a static route.
    cached: bool,
}

pub(crate) struct SelectedRoute {
    path: Path,
    prefix_len: u8,
}

pub(crate) trait RouteBackend {
    fn tun_path(&mut self) -> Result<Path>;
    fn exact(&mut self, prefix: Prefix) -> Result<Vec<Entry>>;
    fn best_route(&mut self, host: Ipv4Addr) -> Result<SelectedRoute>;
    fn add(&mut self, prefix: Prefix, path: &Path) -> Result<()>;
    fn delete(&mut self, prefix: Prefix, path: &Path) -> Result<()>;
}

/// Reconciles IPv4 routes for the system TUN. Only successful creates confer ownership.
pub(crate) struct OsRouteInstaller<B = platform::SystemRoutes> {
    backend: B,
    local_virtual_ip: Ipv4Addr,
    subnets: BTreeMap<Prefix, Path>,
    splits: BTreeMap<Prefix, Path>,
    bypass: BTreeMap<Prefix, Path>,
    exit_active: bool,
}

impl OsRouteInstaller {
    pub(crate) fn new(
        if_name: Option<String>,
        if_index: Option<u32>,
        local_virtual_ip: Ipv4Addr,
    ) -> Self {
        Self::with_backend(
            platform::SystemRoutes::new(if_name, if_index),
            local_virtual_ip,
        )
    }

    pub(crate) async fn run(
        mut self,
        mut desired: watch::Receiver<DesiredOsRoutes>,
        mut shutdown: watch::Receiver<bool>,
        shared: SharedNode,
    ) -> Result<()> {
        let mut retry = tokio::time::interval(Duration::from_secs(5));
        retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        while !*shutdown.borrow() {
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                result = desired.changed() => {
                    if result.is_err() { break; }
                }
                _ = retry.tick() => {}
            }
            let target = desired.borrow_and_update().clone();
            if target == DesiredOsRoutes::default() && self.is_clean() {
                continue;
            }
            let latest = desired.clone();
            let stopping = shutdown.clone();
            let (worker, applied) = tokio::task::spawn_blocking(move || {
                self.reconcile_when_current(&target, || {
                    !*stopping.borrow() && *latest.borrow() == target
                });
                (self, target)
            })
            .await?;
            self = worker;
            let active = self.exit_active && !*shutdown.borrow();
            shared.publish_system_exit(&applied, active).await;
        }
        shared.data.write().await.exit_route = None;
        tokio::task::spawn_blocking(move || self.shutdown_cleanup()).await?
    }
}

impl<B: RouteBackend> OsRouteInstaller<B> {
    fn with_backend(backend: B, local_virtual_ip: Ipv4Addr) -> Self {
        Self {
            backend,
            local_virtual_ip,
            subnets: BTreeMap::new(),
            splits: BTreeMap::new(),
            bypass: BTreeMap::new(),
            exit_active: false,
        }
    }

    fn reconcile_when_current(&mut self, target: &DesiredOsRoutes, is_current: impl Fn() -> bool) {
        if !is_current() {
            return;
        }
        let required: Vec<_> = target
            .bypass
            .iter()
            .copied()
            .filter(|ip| !ip.is_unspecified() && !ip.is_loopback() && *ip != self.local_virtual_ip)
            .collect();
        let conflicts_with_exit = |(net, len)| {
            SPLIT_DEFAULTS.contains(&(net, len))
                || required.iter().any(|ip| in_subnet(*ip, net, len))
        };
        let subnets: Vec<_> = target
            .subnets
            .iter()
            .copied()
            .filter(|&(net, len)| {
                (1..=32).contains(&len)
                    && !(target.exit.is_some() && conflicts_with_exit((net, len)))
                    && !local_lan_overlaps_cidr(net, len, Some(self.local_virtual_ip))
            })
            .collect();
        remove_routes(&mut self.backend, &mut self.subnets, |prefix| {
            subnets.contains(&prefix)
        });
        if target.exit.is_some() && self.subnets.keys().copied().any(conflicts_with_exit) {
            // A failed withdrawal of a conflicting subnet can still redirect a peer.
            self.cleanup_exit_node();
        } else {
            self.sync_exit_node(target.exit.is_some(), &required, &is_current);
        }
        if !subnets.is_empty() && is_current() {
            match self.backend.tun_path() {
                Ok(tun) => {
                    for prefix in subnets {
                        if self.subnets.contains_key(&prefix)
                            || self.bypass.contains_key(&prefix)
                            || self.splits.contains_key(&prefix)
                        {
                            continue;
                        }
                        match install(&mut self.backend, prefix, &tun) {
                            Ok(()) => {
                                self.subnets.insert(prefix, tun.clone());
                            }
                            Err(error) => {
                                tracing::warn!(cidr = %cidr(prefix), %error, "could not install subnet route")
                            }
                        }
                    }
                }
                Err(error) => tracing::warn!(%error, "could not identify the system TUN"),
            }
        }
    }

    fn sync_exit_node(
        &mut self,
        enabled: bool,
        required: &[Ipv4Addr],
        is_current: impl Fn() -> bool,
    ) {
        if !enabled {
            self.cleanup_exit_node();
            return;
        }
        if let Err(error) = self.ensure_exit_node(required, is_current) {
            tracing::warn!(%error, "could not establish Exit Node system routes");
            self.cleanup_exit_node();
        }
    }

    fn ensure_exit_node(
        &mut self,
        required: &[Ipv4Addr],
        is_current: impl Fn() -> bool,
    ) -> Result<()> {
        let tun = self.backend.tun_path()?;
        if self.exit_active {
            let mut ready = true;
            for host in required {
                ready &= self.physical_bypass(*host, &tun)?;
            }
            for (&prefix, path) in &self.splits {
                ready &= still_usable(&mut self.backend, prefix, path)?;
            }
            if ready {
                if is_current() {
                    self.remove_unused_bypasses(required);
                }
                return Ok(());
            }
        }

        // The split defaults may hide a new peer's physical route. Leave the existing
        // bypasses in place until every owned split has been removed.
        if !self.remove_splits() {
            return Ok(());
        }
        for prefix in SPLIT_DEFAULTS {
            ensure_available(&mut self.backend, prefix)?;
        }
        for &host in required {
            self.ensure_bypass(host, &tun)?;
        }
        self.check_bypasses(required, &tun)?;
        for prefix in SPLIT_DEFAULTS {
            ensure!(
                is_current(),
                "Exit Node routing changed while preparing the split defaults"
            );
            install(&mut self.backend, prefix, &tun)?;
            self.splits.insert(prefix, tun.clone());
        }
        for prefix in SPLIT_DEFAULTS {
            ensure!(
                still_usable(&mut self.backend, prefix, &tun)?,
                "Exit Node route {} is no longer usable",
                cidr(prefix)
            );
        }
        // A policy route or a concurrent change may make a /32 ineffective once the
        // split defaults are present. Recheck before keeping the new default routes.
        self.check_bypasses(required, &tun)?;
        ensure!(
            is_current(),
            "Exit Node routing changed while installing the split defaults"
        );
        self.exit_active = true;
        self.remove_unused_bypasses(required);
        tracing::info!(
            bypass_count = required.len(),
            "installed Exit Node split-default OS routes"
        );
        Ok(())
    }

    fn physical_bypass(&mut self, host: Ipv4Addr, tun: &Path) -> Result<bool> {
        let prefix = (host, 32);
        let entries = self.backend.exact(prefix)?;
        if entries.iter().all(|entry| !entry.usable) {
            return Ok(false);
        }
        let selected = self.backend.best_route(host)?;
        Ok(selected.prefix_len == 32
            && selected.path.interface != tun.interface
            && entries
                .iter()
                .any(|entry| entry.usable && entry.path.as_ref() == Some(&selected.path)))
    }

    fn check_bypasses(&mut self, required: &[Ipv4Addr], tun: &Path) -> Result<()> {
        for &host in required {
            ensure!(
                self.physical_bypass(host, tun)?,
                "no selected physical bypass for {host}"
            );
        }
        Ok(())
    }

    fn ensure_bypass(&mut self, host: Ipv4Addr, tun: &Path) -> Result<()> {
        let prefix = (host, 32);
        if let Some(owned) = self.bypass.get(&prefix) {
            if !still_owned(&mut self.backend, prefix, owned)? {
                self.bypass.remove(&prefix);
            }
        }
        if self.physical_bypass(host, tun)? {
            return Ok(());
        }
        // Recreate a pin if its interface is down or it is no longer preferred.
        // This runs only after all split defaults are confirmed gone.
        if self.bypass.contains_key(&prefix) {
            remove_routes(&mut self.backend, &mut self.bypass, |key| key != prefix);
            ensure!(
                !self.bypass.contains_key(&prefix),
                "could not retire stale bypass for {host}"
            );
        }
        let path = self.backend.best_route(host)?.path;
        ensure!(
            path.interface != tun.interface,
            "physical route for bypass {host} resolves through Hypha TUN"
        );
        install(&mut self.backend, prefix, &path)?;
        self.bypass.insert(prefix, path);
        Ok(())
    }

    fn remove_splits(&mut self) -> bool {
        self.exit_active = false;
        remove_routes(&mut self.backend, &mut self.splits, |_| false);
        self.splits.is_empty()
    }

    fn remove_unused_bypasses(&mut self, required: &[Ipv4Addr]) {
        remove_routes(&mut self.backend, &mut self.bypass, |(host, _)| {
            required.contains(&host)
        });
    }

    fn cleanup_exit_node(&mut self) {
        if self.remove_splits() {
            self.remove_unused_bypasses(&[]);
        }
    }

    fn is_clean(&self) -> bool {
        self.subnets.is_empty() && self.splits.is_empty() && self.bypass.is_empty()
    }

    fn shutdown_cleanup(&mut self) -> Result<()> {
        for attempt in 0..3 {
            if attempt != 0 {
                std::thread::sleep(Duration::from_millis(100));
            }
            self.cleanup_exit_node();
            remove_routes(&mut self.backend, &mut self.subnets, |_| false);
            if self.is_clean() {
                return Ok(());
            }
        }
        let unresolved: Vec<_> = self
            .splits
            .keys()
            .chain(self.bypass.keys())
            .chain(self.subnets.keys())
            .copied()
            .map(cidr)
            .collect();
        bail!(
            "system route cleanup incomplete after three attempts: {}",
            unresolved.join(", ")
        )
    }
}

fn cidr((net, len): Prefix) -> String {
    format!("{net}/{len}")
}

fn in_subnet(host: Ipv4Addr, net: Ipv4Addr, len: u8) -> bool {
    let mask = u32::MAX << (32 - len);
    (u32::from(host) & mask) == u32::from(net)
}

fn install(backend: &mut impl RouteBackend, prefix: Prefix, path: &Path) -> Result<()> {
    ensure_available(backend, prefix)?;
    backend.add(prefix, path)
}

fn ensure_available(backend: &mut impl RouteBackend, prefix: Prefix) -> Result<()> {
    ensure!(
        backend.exact(prefix)?.iter().all(|entry| entry.cached),
        "route {} already exists",
        cidr(prefix)
    );
    Ok(())
}

fn still_owned(backend: &mut impl RouteBackend, prefix: Prefix, path: &Path) -> Result<bool> {
    Ok(backend
        .exact(prefix)?
        .iter()
        .any(|entry| entry.marked && entry.path.as_ref() == Some(path)))
}

fn still_usable(backend: &mut impl RouteBackend, prefix: Prefix, path: &Path) -> Result<bool> {
    let entries = backend.exact(prefix)?;
    let mut routes = entries.iter().filter(|entry| !entry.cached);
    Ok(routes
        .next()
        .is_some_and(|entry| entry.marked && entry.usable && entry.path.as_ref() == Some(path))
        && routes.next().is_none())
}

fn remove_routes(
    backend: &mut impl RouteBackend,
    owned: &mut BTreeMap<Prefix, Path>,
    keep: impl Fn(Prefix) -> bool,
) {
    owned.retain(|&prefix, path| {
        if keep(prefix) {
            return true;
        }
        if let Err(error) = remove_if_owned(backend, prefix, path) {
            tracing::warn!(
                cidr = %cidr(prefix), ?path, %error,
                "could not confirm removal of Hypha route; retaining ownership"
            );
            return true;
        }
        false
    });
}

fn remove_if_owned(backend: &mut impl RouteBackend, prefix: Prefix, path: &Path) -> Result<()> {
    if still_owned(backend, prefix, path)? {
        if let Err(error) = backend.delete(prefix, path) {
            if still_owned(backend, prefix, path)? {
                return Err(error);
            }
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn run_command(program: &str, args: &[&str]) -> Result<std::process::Output> {
    use anyhow::Context;
    std::process::Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .with_context(|| format!("could not run {program} {}", args.join(" ")))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn check_output(program: &str, args: &[&str], output: std::process::Output) -> Result<String> {
    use anyhow::Context;
    ensure!(
        output.status.success(),
        "{program} {} failed ({}): {}",
        args.join(" "),
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    String::from_utf8(output.stdout).with_context(|| format!("non-UTF-8 output from {program}"))
}
