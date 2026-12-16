use std::net::Ipv4Addr;

use crate::state::FastRouteEntry;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows", test))]
mod installer;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) use installer::OsRouteInstaller;

type Prefix = (Ipv4Addr, u8);
const SPLIT_DEFAULTS: [Prefix; 2] = [(Ipv4Addr::UNSPECIFIED, 1), (Ipv4Addr::new(128, 0, 0, 0), 1)];

pub(crate) const fn supports_system_routes() -> bool {
    cfg!(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "windows"
    ))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SplitDefaults(u8);

impl SplitDefaults {
    pub(crate) const ALL: Self = Self(0b11);

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows", test))]
    fn from_installed(installed: impl Fn(Prefix) -> bool) -> Self {
        let [lower, upper] = SPLIT_DEFAULTS.map(installed);
        Self(u8::from(lower) | (u8::from(upper) << 1))
    }

    pub(crate) fn contains(self, ip: Ipv4Addr) -> bool {
        self.0 & (1 << (ip.octets()[0] >> 7)) != 0
    }

    pub(crate) fn cidrs(self) -> Vec<String> {
        SPLIT_DEFAULTS
            .into_iter()
            .filter(|&(net, _)| self.contains(net))
            .map(|(net, len)| format!("{net}/{len}"))
            .collect()
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct SystemExitRoutes {
    pub(crate) splits: SplitDefaults,
    pub(crate) fallback: Option<FastRouteEntry>,
    pub(crate) installing: bool,
    pub(crate) ready: bool,
    pub(crate) cleaning: bool,
    pub(crate) error: Option<String>,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct DesiredOsRoutes {
    pub(crate) manual: bool,
    pub(crate) tunnel_exit: Option<FastRouteEntry>,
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
            manual: false,
            tunnel_exit: exit,
            subnets,
            exit,
            bypass,
        }
    }

    pub(crate) fn manual(tunnel_exit: Option<FastRouteEntry>) -> Self {
        Self {
            manual: true,
            tunnel_exit,
            ..Self::default()
        }
    }

    pub(crate) fn same_exit(&self, other: &Self) -> bool {
        self.exit == other.exit && self.bypass == other.bypass
    }
}
