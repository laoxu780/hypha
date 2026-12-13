use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::process::Command;

use hypha_nat::local_lan_overlaps_cidr;
use tokio::sync::watch;

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct DesiredOsRoutes {
    subnets: Vec<(Ipv4Addr, u8)>,
    exit: bool,
    bypass: Vec<Ipv4Addr>,
}

impl DesiredOsRoutes {
    pub(crate) fn new(
        mut subnets: Vec<(Ipv4Addr, u8)>,
        exit: bool,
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

/// Manages OS-level kernel routes pointing accepted remote Subnet Router CIDRs
/// and optional Exit Node split-default (`0.0.0.0/1` + `128.0.0.0/1`) into the local
/// Hypha TUN interface (Linux / macOS / Windows), with automatic local-LAN conflict
/// protection, physical-gateway `/32` bypass pinning, and full cleanup on shutdown.
pub(crate) struct OsRouteInstaller {
    #[allow(dead_code)]
    if_name: Option<String>,
    #[allow(dead_code)]
    if_index: Option<u32>,
    local_virtual_ip: Ipv4Addr,
    installed: HashSet<(Ipv4Addr, u8)>,
    exit_node_installed: bool,
    original_gateway: Option<Ipv4Addr>,
    bypass_hosts: HashSet<Ipv4Addr>,
}

impl OsRouteInstaller {
    pub(crate) async fn run(
        mut self,
        mut desired: watch::Receiver<DesiredOsRoutes>,
        mut shutdown: watch::Receiver<bool>,
    ) -> anyhow::Result<()> {
        let mut retry = tokio::time::interval(std::time::Duration::from_secs(5));
        retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                result = desired.changed() => {
                    if result.is_err() { break; }
                }
                _ = retry.tick() => {}
            }
            let target = desired.borrow_and_update().clone();
            if target == DesiredOsRoutes::default()
                && self.installed.is_empty()
                && !self.exit_node_installed
                && self.bypass_hosts.is_empty()
                && self.original_gateway.is_none()
            {
                continue;
            }
            self = tokio::task::spawn_blocking(move || {
                self.sync(&target.subnets);
                self.sync_exit_node(target.exit, &target.bypass);
                self
            })
            .await?;
        }
        tokio::task::spawn_blocking(move || drop(self)).await?;
        Ok(())
    }

    pub(crate) fn new(
        if_name: Option<String>,
        if_index: Option<u32>,
        local_virtual_ip: Ipv4Addr,
    ) -> Self {
        Self {
            if_name,
            if_index,
            local_virtual_ip,
            installed: HashSet::new(),
            exit_node_installed: false,
            original_gateway: None,
            bypass_hosts: HashSet::new(),
        }
    }

    pub(crate) fn sync(&mut self, desired: &[(Ipv4Addr, u8)]) {
        let mut target: HashSet<(Ipv4Addr, u8)> = HashSet::new();
        for &(net, prefix) in desired {
            if prefix == 0 {
                continue;
            }
            if local_lan_overlaps_cidr(net, prefix, Some(self.local_virtual_ip)) {
                tracing::debug!(
                    cidr = %format!("{net}/{prefix}"),
                    "skipping OS route that overlaps local physical LAN"
                );
                continue;
            }
            target.insert((net, prefix));
        }

        // Remove routes no longer advertised/reachable
        let to_remove: Vec<(Ipv4Addr, u8)> = self.installed.difference(&target).copied().collect();
        for (net, prefix) in to_remove {
            self.delete_route(net, prefix);
            self.installed.remove(&(net, prefix));
        }

        // Install newly discovered remote subnet routes
        let to_add: Vec<(Ipv4Addr, u8)> = target.difference(&self.installed).copied().collect();
        for (net, prefix) in to_add {
            if self.add_route(net, prefix) {
                self.installed.insert((net, prefix));
            }
        }
    }

    /// Installs or tears down Exit Node full-tunnel routing using split-default
    /// (`0.0.0.0/1` + `128.0.0.0/1`) while pinning `/32` bypass routes to the host's
    /// original physical default gateway for all active relay/peer external IPs.
    pub(crate) fn sync_exit_node(&mut self, enabled: bool, bypass_ips: &[Ipv4Addr]) {
        if !enabled {
            self.cleanup_exit_node();
            return;
        }

        // Capture physical default gateway BEFORE installing 0.0.0.0/1 + 128.0.0.0/1
        if self.original_gateway.is_none() {
            self.original_gateway = detect_default_gateway();
        }
        let Some(gw) = self.original_gateway else {
            tracing::warn!("Exit Node enabled but could not detect physical default gateway; skipping OS default routes");
            return;
        };

        // Pin /32 bypass routes via physical gateway for every public relay/peer IP
        let target_bypass: HashSet<Ipv4Addr> = bypass_ips
            .iter()
            .copied()
            .filter(|ip| {
                !ip.is_unspecified()
                    && !ip.is_loopback()
                    && !ip.is_link_local()
                    && *ip != self.local_virtual_ip
                    && *ip != gw
            })
            .collect();

        for ip in target_bypass
            .difference(&self.bypass_hosts)
            .copied()
            .collect::<Vec<_>>()
        {
            if self.add_host_via_gateway(ip, gw) {
                self.bypass_hosts.insert(ip);
            }
        }

        if !self.exit_node_installed {
            let ok1 = self.add_route(Ipv4Addr::new(0, 0, 0, 0), 1);
            let ok2 = self.add_route(Ipv4Addr::new(128, 0, 0, 0), 1);
            if ok1 && ok2 {
                self.exit_node_installed = true;
                tracing::info!(%gw, bypass_count = self.bypass_hosts.len(), "installed Exit Node split-default OS routes");
            } else {
                // Roll back partial install so internet never breaks
                self.delete_route(Ipv4Addr::new(0, 0, 0, 0), 1);
                self.delete_route(Ipv4Addr::new(128, 0, 0, 0), 1);
            }
        }
    }

    fn cleanup_exit_node(&mut self) {
        if self.exit_node_installed {
            self.delete_route(Ipv4Addr::new(0, 0, 0, 0), 1);
            self.delete_route(Ipv4Addr::new(128, 0, 0, 0), 1);
            self.exit_node_installed = false;
            tracing::info!("removed Exit Node split-default OS routes");
        }
        let hosts: Vec<Ipv4Addr> = self.bypass_hosts.drain().collect();
        for ip in hosts {
            self.delete_host_route(ip);
        }
        self.original_gateway = None;
    }

    pub(crate) fn cleanup(&mut self) {
        self.cleanup_exit_node();
        let existing: Vec<(Ipv4Addr, u8)> = self.installed.drain().collect();
        for (net, prefix) in existing {
            self.delete_route(net, prefix);
        }
    }

    #[cfg(target_os = "linux")]
    fn add_route(&self, net: Ipv4Addr, prefix: u8) -> bool {
        let Some(dev) = &self.if_name else {
            return false;
        };
        let cidr = format!("{net}/{prefix}");
        match Command::new("ip")
            .args(["route", "replace", &cidr, "dev", dev])
            .status()
        {
            Ok(s) if s.success() => {
                tracing::info!(%cidr, %dev, "installed OS subnet route");
                true
            }
            Ok(s) => {
                tracing::warn!(%cidr, %dev, code = ?s.code(), "failed to install OS subnet route");
                false
            }
            Err(e) => {
                tracing::warn!(%cidr, error = %e, "failed to invoke `ip route`");
                false
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn delete_route(&self, net: Ipv4Addr, prefix: u8) {
        let Some(dev) = &self.if_name else {
            return;
        };
        let cidr = format!("{net}/{prefix}");
        let _ = Command::new("ip")
            .args(["route", "del", &cidr, "dev", dev])
            .status();
    }

    #[cfg(target_os = "linux")]
    fn add_host_via_gateway(&self, host: Ipv4Addr, gw: Ipv4Addr) -> bool {
        let cidr = format!("{host}/32");
        Command::new("ip")
            .args(["route", "replace", &cidr, "via", &gw.to_string()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    #[cfg(target_os = "linux")]
    fn delete_host_route(&self, host: Ipv4Addr) {
        let _ = Command::new("ip")
            .args(["route", "del", &format!("{host}/32")])
            .output();
    }

    #[cfg(target_os = "macos")]
    fn add_route(&self, net: Ipv4Addr, prefix: u8) -> bool {
        let Some(dev) = &self.if_name else {
            return false;
        };
        let cidr = format!("{net}/{prefix}");
        let _ = Command::new("route")
            .args(["-n", "delete", "-net", &cidr])
            .output();
        match Command::new("route")
            .args(["-n", "add", "-net", &cidr, "-interface", dev])
            .status()
        {
            Ok(s) if s.success() => {
                tracing::info!(%cidr, %dev, "installed macOS subnet route");
                true
            }
            Ok(s) => {
                tracing::warn!(%cidr, %dev, code = ?s.code(), "failed to install macOS subnet route");
                false
            }
            Err(e) => {
                tracing::warn!(%cidr, error = %e, "failed to invoke macOS `route`");
                false
            }
        }
    }

    #[cfg(target_os = "macos")]
    fn delete_route(&self, net: Ipv4Addr, prefix: u8) {
        let cidr = format!("{net}/{prefix}");
        let _ = Command::new("route")
            .args(["-n", "delete", "-net", &cidr])
            .output();
    }

    #[cfg(target_os = "macos")]
    fn add_host_via_gateway(&self, host: Ipv4Addr, gw: Ipv4Addr) -> bool {
        let host_s = host.to_string();
        let gw_s = gw.to_string();
        let _ = Command::new("route")
            .args(["-n", "delete", "-host", &host_s])
            .output();
        Command::new("route")
            .args(["-n", "add", "-host", &host_s, &gw_s])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    #[cfg(target_os = "macos")]
    fn delete_host_route(&self, host: Ipv4Addr) {
        let _ = Command::new("route")
            .args(["-n", "delete", "-host", &host.to_string()])
            .output();
    }

    #[cfg(target_os = "windows")]
    fn add_route(&self, net: Ipv4Addr, prefix: u8) -> bool {
        let Some(idx) = self.if_index else {
            return false;
        };
        let mask = Ipv4Addr::from(if prefix == 0 {
            0u32
        } else {
            !0u32 << (32 - prefix)
        });
        let net_s = net.to_string();
        let mask_s = mask.to_string();
        let idx_s = idx.to_string();
        let _ = Command::new("route")
            .args(["delete", &net_s, "mask", &mask_s])
            .output();
        match Command::new("route")
            .args(["add", &net_s, "mask", &mask_s, "0.0.0.0", "if", &idx_s])
            .status()
        {
            Ok(s) if s.success() => {
                tracing::info!(cidr = %format!("{net}/{prefix}"), if_index = idx, "installed Windows subnet route");
                true
            }
            Ok(s) => {
                tracing::warn!(cidr = %format!("{net}/{prefix}"), code = ?s.code(), "failed to install Windows subnet route");
                false
            }
            Err(e) => {
                tracing::warn!(cidr = %format!("{net}/{prefix}"), error = %e, "failed to invoke Windows `route`");
                false
            }
        }
    }

    #[cfg(target_os = "windows")]
    fn delete_route(&self, net: Ipv4Addr, prefix: u8) {
        let mask = Ipv4Addr::from(if prefix == 0 {
            0u32
        } else {
            !0u32 << (32 - prefix)
        });
        let _ = Command::new("route")
            .args(["delete", &net.to_string(), "mask", &mask.to_string()])
            .output();
    }

    #[cfg(target_os = "windows")]
    fn add_host_via_gateway(&self, host: Ipv4Addr, gw: Ipv4Addr) -> bool {
        let host_s = host.to_string();
        let gw_s = gw.to_string();
        let _ = Command::new("route")
            .args(["delete", &host_s, "mask", "255.255.255.255"])
            .output();
        Command::new("route")
            .args(["add", &host_s, "mask", "255.255.255.255", &gw_s])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    #[cfg(target_os = "windows")]
    fn delete_host_route(&self, host: Ipv4Addr) {
        let _ = Command::new("route")
            .args(["delete", &host.to_string(), "mask", "255.255.255.255"])
            .output();
    }
}

#[cfg(target_os = "linux")]
fn detect_default_gateway() -> Option<Ipv4Addr> {
    let out = Command::new("ip")
        .args(["-4", "route", "show", "default"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut tokens = text.split_whitespace();
    while let Some(tok) = tokens.next() {
        if tok == "via" {
            if let Some(ip_s) = tokens.next() {
                if let Ok(ip) = ip_s.parse::<Ipv4Addr>() {
                    return Some(ip);
                }
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn detect_default_gateway() -> Option<Ipv4Addr> {
    let out = Command::new("route")
        .args(["-n", "get", "default"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("gateway:") {
            if let Ok(ip) = rest.trim().parse::<Ipv4Addr>() {
                return Some(ip);
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn detect_default_gateway() -> Option<Ipv4Addr> {
    let out = Command::new("powershell")
        .args([
            "-NoProfile",
            "-WindowStyle",
            "Hidden",
            "-Command",
            "(Get-NetRoute -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1).NextHop",
        ])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<Ipv4Addr>()
        .ok()
}

impl Drop for OsRouteInstaller {
    fn drop(&mut self) {
        self.cleanup();
    }
}
