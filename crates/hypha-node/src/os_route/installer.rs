use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use anyhow::{bail, ensure, Result};
use hypha_nat::local_lan_overlaps_cidr;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use tokio::sync::watch;

use super::{DesiredOsRoutes, Prefix, SplitDefaults, SystemExitRoutes, SPLIT_DEFAULTS};
use crate::state::FastRouteEntry;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use crate::state::SharedNode;

#[cfg(target_os = "macos")]
#[path = "darwin.rs"]
mod darwin;
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod linux;
#[cfg(test)]
#[path = "tests.rs"]
mod tests;
#[cfg(target_os = "windows")]
#[path = "windows.rs"]
mod windows;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Path {
    interface: String,
    gateway: Option<Ipv4Addr>,
}

#[derive(Clone, Debug)]
pub(crate) struct Entry {
    path: Option<Path>,
    marked: bool,
    usable: bool,
}

pub(crate) struct SelectedRoute {
    path: Path,
    prefix_len: u8,
}

pub(crate) trait RouteBackend {
    fn delete_matches_owner(&self) -> bool;
    fn tun_path(&mut self) -> Result<Path>;
    fn exact(&mut self, prefix: Prefix) -> Result<Vec<Entry>>;
    fn best_route(&mut self, host: Ipv4Addr) -> Result<SelectedRoute>;
    fn verify_egress(&mut self, _prefix: Prefix, _path: &Path) -> Result<()> {
        Ok(())
    }
    fn add(&mut self, prefix: Prefix, path: &Path) -> Result<()>;
    /// Revalidate ownership immediately before attempting a qualified deletion.
    fn delete_owned(&mut self, prefix: Prefix, path: &Path) -> Result<()>;
}

#[cfg(target_os = "linux")]
pub(crate) type OsRouteInstaller = Installer<linux::SystemRoutes>;
#[cfg(target_os = "macos")]
pub(crate) type OsRouteInstaller = Installer<darwin::SystemRoutes>;
#[cfg(target_os = "windows")]
pub(crate) type OsRouteInstaller = Installer<windows::SystemRoutes>;

/// Reconciles IPv4 routes for the system TUN. Only successful creates confer ownership.
pub(crate) struct Installer<B> {
    backend: B,
    local_virtual_ip: Ipv4Addr,
    subnets: BTreeMap<Prefix, Path>,
    splits: BTreeMap<Prefix, Path>,
    bypass: BTreeMap<Prefix, Path>,
    fallback: Option<FastRouteEntry>,
    fallback_usable: bool,
    exit_ready: bool,
    cleaning: bool,
    installing: bool,
    exit_error: Option<String>,
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
impl OsRouteInstaller {
    pub(crate) fn new(
        if_name: String,
        index: Option<u32>,
        local_virtual_ip: Ipv4Addr,
    ) -> Option<Self> {
        #[cfg(target_os = "linux")]
        let backend = {
            let _ = index;
            linux::SystemRoutes::new(if_name)
        };
        #[cfg(target_os = "macos")]
        let backend = darwin::SystemRoutes::new(if_name, index)
            .inspect_err(
                |error| tracing::warn!(%error, "could not identify utun for system routes"),
            )
            .ok()?;
        #[cfg(target_os = "windows")]
        let backend = windows::SystemRoutes::new(if_name, index)
            .inspect_err(
                |error| tracing::warn!(%error, "could not identify Wintun for system routes"),
            )
            .ok()?;
        Self::with_backend(backend, local_virtual_ip).ok()
    }

    pub(crate) async fn run(
        mut self,
        mut desired: watch::Receiver<DesiredOsRoutes>,
        mut shutdown: watch::Receiver<bool>,
        shared: SharedNode,
    ) -> Result<()> {
        while !*shutdown.borrow() {
            let retry = if !self.exit_ready && !self.splits.is_empty() {
                Duration::from_millis(250)
            } else {
                Duration::from_secs(5)
            };
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                result = desired.changed() => {
                    if result.is_err() { break; }
                }
                _ = tokio::time::sleep(retry) => {}
            }
            let target = desired.borrow_and_update().clone();
            if target == DesiredOsRoutes::default() && self.is_clean() && self.exit_error.is_none()
            {
                if let Some(registry) = &shared.profile_routes {
                    registry.exit_cleaned();
                }
                continue;
            }
            let latest = desired.clone();
            let stopping = shutdown.clone();
            let worker_shared = shared.clone();
            self = tokio::task::spawn_blocking(move || {
                self.reconcile(
                    &target,
                    || !*stopping.borrow() && *latest.borrow() == target,
                    |state| worker_shared.publish_system_exit(&target, state),
                );
                if target.exit.is_none() && self.splits.is_empty() && self.bypass.is_empty() {
                    if let Some(registry) = &worker_shared.profile_routes {
                        registry.exit_cleaned();
                    }
                }
                let installed = self.observe_subnets();
                if let Some(registry) = &worker_shared.profile_routes {
                    // Serialize with route publication so old ownership is never released early.
                    let _publish = worker_shared.route_publish.blocking_lock();
                    if *latest.borrow() == target {
                        registry.reconciled_subnets(self.subnets.keys().copied());
                    }
                }
                worker_shared.update_data(|dp| dp.installed_subnets = installed);
                self
            })
            .await?;
        }
        tokio::task::spawn_blocking(move || {
            let result = self.shutdown_cleanup();
            let installed = self.observe_subnets();
            shared.update_data(|dp| dp.installed_subnets = installed);
            shared.publish_system_exit(&DesiredOsRoutes::default(), self.exit_state());
            result
        })
        .await?
    }
}

impl<B: RouteBackend> Installer<B> {
    fn with_backend(backend: B, local_virtual_ip: Ipv4Addr) -> std::result::Result<Self, B> {
        if !backend.delete_matches_owner() {
            return Err(backend);
        }
        Ok(Self {
            backend,
            local_virtual_ip,
            subnets: BTreeMap::new(),
            splits: BTreeMap::new(),
            bypass: BTreeMap::new(),
            fallback: None,
            fallback_usable: false,
            exit_ready: false,
            cleaning: false,
            installing: false,
            exit_error: None,
        })
    }

    fn reconcile(
        &mut self,
        target: &DesiredOsRoutes,
        is_current: impl Fn() -> bool,
        publish: impl Fn(SystemExitRoutes),
    ) {
        if !is_current() {
            return;
        }
        if target.exit.is_some() && self.splits.is_empty() {
            self.installing = true;
        }
        publish(self.exit_state());
        if !is_current() {
            self.installing = false;
            publish(self.exit_state());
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
        self.subnets.retain(|&prefix, path| {
            // A failed query confers no information about ownership. Keep the entry for cleanup.
            still_owned(&mut self.backend, prefix, path).unwrap_or(true)
        });
        let conflict =
            target.exit.is_some() && self.subnets.keys().copied().any(conflicts_with_exit);
        self.sync_exit_node(target.exit, &required, conflict, &is_current, &publish);
        if !subnets.is_empty() && is_current() {
            match self.backend.tun_path() {
                Ok(tun) => {
                    for prefix in subnets {
                        if !is_current() {
                            break;
                        }
                        if self.subnets.contains_key(&prefix)
                            || self.bypass.contains_key(&prefix)
                            || self.splits.contains_key(&prefix)
                        {
                            continue;
                        }
                        match install(&mut self.backend, prefix, &tun) {
                            Ok(()) => {
                                self.subnets.insert(prefix, tun.clone());
                                if let Err(error) = self.backend.verify_egress(prefix, &tun) {
                                    tracing::warn!(cidr = %cidr(prefix), %error, "could not verify selected subnet route");
                                    remove_routes(&mut self.backend, &mut self.subnets, |key| {
                                        key != prefix
                                    });
                                }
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

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows", test))]
    fn observe_subnets(&mut self) -> Vec<Prefix> {
        self.subnets
            .iter()
            .filter_map(|(&prefix, path)| {
                (still_usable(&mut self.backend, prefix, path).unwrap_or(false)
                    && self.backend.verify_egress(prefix, path).is_ok())
                .then_some(prefix)
            })
            .collect()
    }

    fn sync_exit_node(
        &mut self,
        target: Option<FastRouteEntry>,
        required: &[Ipv4Addr],
        conflict: bool,
        is_current: impl Fn() -> bool,
        publish: &impl Fn(SystemExitRoutes),
    ) {
        self.exit_error = None;
        let result = match target {
            Some(_) if conflict => Err(anyhow::anyhow!(
                "could not withdraw a conflicting subnet route"
            )),
            Some(exit) => self.ensure_exit_node(exit, required, is_current, publish),
            None => Ok(()),
        };
        if target.is_none() || result.is_err() {
            // Keep a previously verified path only if it still has a selected physical bypass.
            self.recheck_fallback();
            self.cleanup_exit_node(publish);
        }
        if let Err(error) = result {
            tracing::warn!(%error, "could not establish Exit Node system routes");
            self.exit_error = Some(error.to_string());
        }
        if self.cleaning && (!self.splits.is_empty() || !self.bypass.is_empty()) {
            self.exit_error
                .get_or_insert_with(|| "could not withdraw all Exit Node system routes".into());
        }
        publish(self.exit_state());
    }

    fn ensure_exit_node(
        &mut self,
        exit: FastRouteEntry,
        required: &[Ipv4Addr],
        is_current: impl Fn() -> bool,
        publish: &impl Fn(SystemExitRoutes),
    ) -> Result<()> {
        let tun = self.backend.tun_path()?;
        if self.exit_ready {
            let mut ready = self.bypass.keys().all(|(host, _)| required.contains(host));
            for &host in required {
                ready &= self.physical_bypass(host, &tun)?;
            }
            let mut absent = Vec::new();
            for (&prefix, path) in &self.splits {
                let entries = self.backend.exact(prefix)?;
                if !entries
                    .iter()
                    .any(|entry| entry.marked && entry.path.as_ref() == Some(path))
                {
                    absent.push(prefix);
                }
                ready &= exclusively_usable(&entries, path)
                    && self.backend.verify_egress(prefix, path).is_ok();
            }
            for prefix in absent {
                self.splits.remove(&prefix);
            }
            if ready {
                if is_current() {
                    self.confirm_exit(exit);
                    publish(self.exit_state());
                }
                return Ok(());
            }
        }

        // The split defaults may hide a new peer's physical route. Leave the existing
        // bypasses in place until every owned split has been removed.
        self.recheck_fallback();
        if !self.remove_splits(publish) {
            return Ok(());
        }
        self.remove_unused_bypasses(required);
        self.installing = true;
        self.cleaning = false;
        publish(self.exit_state());
        for prefix in SPLIT_DEFAULTS {
            ensure_available(&mut self.backend, prefix)?;
        }
        for &host in required {
            self.ensure_bypass(host, &tun)?;
        }
        self.check_bypasses(required, &tun)?;
        // Publish a verified forwarding candidate as soon as a split starts capturing
        // traffic. It remains useful during rollback even if the request has changed.
        self.fallback = Some(exit);
        self.recheck_fallback();
        ensure!(
            self.fallback_usable,
            "Exit Node endpoint has no verified physical bypass"
        );
        for prefix in SPLIT_DEFAULTS {
            ensure!(
                is_current(),
                "Exit Node routing changed while preparing the split defaults"
            );
            install(&mut self.backend, prefix, &tun)?;
            self.splits.insert(prefix, tun.clone());
            publish(self.exit_state());
            self.backend.verify_egress(prefix, &tun)?;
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
        self.recheck_fallback();
        ensure!(
            self.fallback_usable,
            "Exit Node endpoint lost its verified physical bypass"
        );
        ensure!(
            is_current(),
            "Exit Node routing changed while installing the split defaults"
        );
        self.confirm_exit(exit);
        publish(self.exit_state());

        tracing::info!(
            bypass_count = required.len(),
            "installed Exit Node split-default OS routes"
        );
        Ok(())
    }

    fn confirm_exit(&mut self, exit: FastRouteEntry) {
        self.fallback = Some(exit);
        self.fallback_usable = true;
        self.installing = false;
        self.exit_ready = true;
    }

    fn recheck_fallback(&mut self) {
        self.fallback_usable = self.fallback.is_some_and(|exit| match exit.next_addr.ip() {
            std::net::IpAddr::V4(host) if host.is_unspecified() => false,
            std::net::IpAddr::V4(host) if !host.is_loopback() => {
                let Ok(tun) = self.backend.tun_path() else {
                    return false;
                };
                self.physical_bypass(host, &tun).unwrap_or(false)
            }
            _ => true,
        });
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

    fn remove_splits(&mut self, publish: &impl Fn(SystemExitRoutes)) -> bool {
        self.exit_ready = false;
        self.cleaning = true;
        if !self.splits.is_empty() {
            publish(self.exit_state());
        }
        for prefix in SPLIT_DEFAULTS {
            let Some(path) = self.splits.get(&prefix) else {
                continue;
            };
            if withdraw(&mut self.backend, prefix, path) {
                self.splits.remove(&prefix);
                publish(self.exit_state());
            }
        }
        if self.splits.is_empty() {
            self.fallback = None;
            self.fallback_usable = false;
        }
        self.splits.is_empty()
    }

    fn remove_unused_bypasses(&mut self, required: &[Ipv4Addr]) {
        remove_routes(&mut self.backend, &mut self.bypass, |(host, _)| {
            required.contains(&host)
        });
    }

    fn cleanup_exit_node(&mut self, publish: &impl Fn(SystemExitRoutes)) {
        let splits_removed = self.remove_splits(publish);
        self.installing = false;
        if splits_removed {
            self.remove_unused_bypasses(&[]);
        }
    }

    fn exit_state(&self) -> SystemExitRoutes {
        let splits = SplitDefaults::from_installed(|prefix| self.splits.contains_key(&prefix));
        SystemExitRoutes {
            splits,
            fallback: self.fallback.filter(|_| self.fallback_usable),
            installing: self.installing,
            ready: self.exit_ready,
            cleaning: self.cleaning && (!self.splits.is_empty() || !self.bypass.is_empty()),
            error: self.exit_error.clone(),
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
            self.cleanup_exit_node(&|_| {});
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
        backend.exact(prefix)?.is_empty(),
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
    Ok(exclusively_usable(&entries, path))
}

fn exclusively_usable(entries: &[Entry], path: &Path) -> bool {
    matches!(entries, [entry] if entry.marked && entry.usable && entry.path.as_ref() == Some(path))
}

fn remove_routes(
    backend: &mut impl RouteBackend,
    owned: &mut BTreeMap<Prefix, Path>,
    keep: impl Fn(Prefix) -> bool,
) {
    owned.retain(|&prefix, path| keep(prefix) || !withdraw(backend, prefix, path));
}

fn withdraw(backend: &mut impl RouteBackend, prefix: Prefix, path: &Path) -> bool {
    let result = (|| {
        if still_owned(backend, prefix, path)? {
            if let Err(error) = backend.delete_owned(prefix, path) {
                if still_owned(backend, prefix, path)? {
                    return Err(error);
                }
            }
        }
        Ok(())
    })();
    if let Err(error) = result {
        tracing::warn!(cidr = %cidr(prefix), ?path, %error, "could not confirm removal of Hypha route");
        return false;
    }
    true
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
