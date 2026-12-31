use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use hypha_config::{normalize_dns_domain, parse_cidr, NodeConfig, ProfileId};
use hypha_protocol::{parse_ipv4_cidr, recover_lock, ControlResponse, ProfileConflictKind};

type Registry = Arc<Mutex<BTreeMap<ProfileId, Resources>>>;

#[derive(Clone)]
pub(crate) struct ProfileRoutes {
    registry: Registry,
    id: ProfileId,
}

#[derive(Debug)]
pub(crate) struct Conflict {
    kind: ProfileConflictKind,
    profile: ProfileId,
    other: ProfileId,
    resource: String,
    existing: String,
}

impl Conflict {
    pub(crate) fn response(self) -> ControlResponse {
        let message = self.to_string();
        ControlResponse::ProfileConflict {
            kind: self.kind,
            profile: self.profile.to_string(),
            conflicting_profile: self.other.to_string(),
            resource: self.resource,
            existing_resource: self.existing,
            message,
        }
    }
}

impl std::fmt::Display for Conflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "profile '{}' conflicts with '{}': ",
            self.profile, self.other
        )?;
        match self.kind {
            ProfileConflictKind::Cidr => {
                write!(f, "CIDR {} overlaps {}", self.resource, self.existing)
            }
            ProfileConflictKind::DnsDomain => {
                write!(f, "MagicDNS suffix '{}' is already in use", self.resource)
            }
            ProfileConflictKind::UdpPort => write!(
                f,
                "UDP listener {} overlaps {}",
                self.resource, self.existing
            ),
            ProfileConflictKind::TcpPort => write!(
                f,
                "TCP listener {} overlaps {}",
                self.resource, self.existing
            ),
            ProfileConflictKind::ExitNode => write!(
                f,
                "turn off the other profile's Exit Node and wait for its routes to be removed"
            ),
        }
    }
}

impl std::error::Error for Conflict {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Span(Ipv4Addr, u8, u32);

impl Span {
    fn parse(value: &str) -> Result<Self> {
        let (ip, prefix, mask) =
            parse_ipv4_cidr(value).with_context(|| format!("invalid IPv4 CIDR '{value}'"))?;
        Ok(Self(ip, prefix, mask))
    }

    fn overlaps(self, other: Self) -> bool {
        let mask = self.2 & other.2;
        u32::from(self.0) & mask == u32::from(other.0) & mask
    }
}

impl std::fmt::Display for Span {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.0, self.1)
    }
}

struct Resources {
    virtual_cidr: Span,
    advertised: Vec<Span>,
    learned: BTreeSet<Span>,
    system_pending: BTreeSet<Span>,
    domain: String,
    udp: Vec<SocketAddr>,
    tcp: Vec<SocketAddr>,
    wants_exit: bool,
    holds_exit: bool,
    underlay: BTreeSet<Ipv4Addr>,
}

impl Resources {
    fn contains_overlap(&self, span: Span) -> Option<Span> {
        std::iter::once(&self.virtual_cidr)
            .chain(&self.advertised)
            .chain(&self.learned)
            .chain(&self.system_pending)
            .copied()
            .find(|other| span.overlaps(*other))
    }
}

fn sockets_overlap(left: SocketAddr, right: SocketAddr) -> bool {
    left.port() != 0
        && left.port() == right.port()
        && match (left.ip(), right.ip()) {
            (IpAddr::V4(a), IpAddr::V4(b)) => a == b || a.is_unspecified() || b.is_unspecified(),
            (IpAddr::V6(a), IpAddr::V6(b)) => a == b || a.is_unspecified() || b.is_unspecified(),
            (IpAddr::V6(v6), IpAddr::V4(v4)) | (IpAddr::V4(v4), IpAddr::V6(v6)) => {
                v6.is_unspecified()
                    || v6
                        .to_ipv4_mapped()
                        .is_some_and(|mapped| mapped == v4 || v4.is_unspecified())
            }
        }
}

impl ProfileRoutes {
    pub(crate) fn new(id: ProfileId, existing: Option<&Self>) -> Self {
        Self {
            registry: existing.map_or_else(Registry::default, |r| r.registry.clone()),
            id,
        }
    }

    fn conflict(
        &self,
        other: &ProfileId,
        kind: ProfileConflictKind,
        resource: impl ToString,
        existing: impl ToString,
    ) -> Conflict {
        Conflict {
            kind,
            profile: self.id.clone(),
            other: other.clone(),
            resource: resource.to_string(),
            existing: existing.to_string(),
        }
    }

    pub(crate) fn reserve(
        &self,
        config: &NodeConfig,
        api: Option<SocketAddr>,
        dns: Option<SocketAddr>,
    ) -> Result<()> {
        let cert = config.cert()?;
        let (network, prefix) = parse_cidr(&config.cidr)?;
        let virtual_cidr = Span::parse(&format!("{network}/{prefix}"))?;
        anyhow::ensure!(
            cert.cidr_prefix == prefix
                && virtual_cidr.overlaps(Span(cert.virtual_ip, 32, u32::MAX)),
            "profile '{}' certificate address/prefix is outside configured CIDR {virtual_cidr}",
            self.id
        );
        let wants_exit = config
            .exit_node
            .as_deref()
            .is_some_and(|target| !target.trim().is_empty());
        let resources = Resources {
            virtual_cidr,
            advertised: Self::parse_advertised(&config.advertise_routes)?,
            learned: BTreeSet::new(),
            system_pending: BTreeSet::new(),
            domain: normalize_dns_domain(&config.dns_domain)?,
            udp: std::iter::once(config.listen_addr).chain(dns).collect(),
            tcp: config.tcp_listen.into_iter().chain(api).collect(),
            wants_exit,
            holds_exit: wants_exit,
            underlay: BTreeSet::new(),
        };
        let mut all = recover_lock(self.registry.lock());
        for (id, other) in all.iter().filter(|(id, _)| *id != &self.id) {
            for &span in std::iter::once(&resources.virtual_cidr).chain(&resources.advertised) {
                if let Some(existing) = other.contains_overlap(span) {
                    return Err(self
                        .conflict(id, ProfileConflictKind::Cidr, span, existing)
                        .into());
                }
            }
            if resources.domain == other.domain {
                return Err(self
                    .conflict(
                        id,
                        ProfileConflictKind::DnsDomain,
                        &resources.domain,
                        &other.domain,
                    )
                    .into());
            }
            for (kind, mine, theirs) in [
                (ProfileConflictKind::UdpPort, &resources.udp, &other.udp),
                (ProfileConflictKind::TcpPort, &resources.tcp, &other.tcp),
            ] {
                for &address in mine {
                    if let Some(other) = theirs
                        .iter()
                        .find(|&&other| sockets_overlap(address, other))
                    {
                        return Err(self.conflict(id, kind, address, other).into());
                    }
                }
            }
            if wants_exit && other.holds_exit {
                return Err(self
                    .conflict(
                        id,
                        ProfileConflictKind::ExitNode,
                        "default route",
                        "default route",
                    )
                    .into());
            }
        }
        all.insert(self.id.clone(), resources);
        Ok(())
    }

    pub(crate) fn update_bound(
        &self,
        udp: impl IntoIterator<Item = SocketAddr>,
        tcp: impl IntoIterator<Item = SocketAddr>,
    ) {
        if let Some(resources) = recover_lock(self.registry.lock()).get_mut(&self.id) {
            resources.udp.extend(udp);
            resources.tcp.extend(tcp);
        }
    }

    fn parse_advertised(routes: &[String]) -> Result<Vec<Span>> {
        let mut parsed = Vec::new();
        for route in routes {
            let span = Span::parse(route)?;
            if span.1 != 0 {
                parsed.push(span);
            }
        }
        Ok(parsed)
    }

    pub(crate) fn update_advertised(
        &self,
        routes: Vec<String>,
        persist: impl FnOnce(Vec<String>) -> Result<()>,
    ) -> Result<()> {
        let advertised = Self::parse_advertised(&routes)?;
        let mut all = recover_lock(self.registry.lock());
        for &span in &advertised {
            if let Some((id, other)) = all
                .iter()
                .filter(|(id, _)| *id != &self.id)
                .find_map(|(id, res)| Some((id, res.contains_overlap(span)?)))
            {
                return Err(self
                    .conflict(id, ProfileConflictKind::Cidr, span, other)
                    .into());
            }
        }
        persist(routes)?;
        if let Some(resources) = all.get_mut(&self.id) {
            resources.advertised = advertised;
        }
        Ok(())
    }

    pub(crate) fn update_exit(
        &self,
        enabled: bool,
        persist: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let mut all = recover_lock(self.registry.lock());
        if enabled {
            if let Some((id, _)) = all
                .iter()
                .find(|(id, res)| *id != &self.id && res.holds_exit)
            {
                return Err(self
                    .conflict(
                        id,
                        ProfileConflictKind::ExitNode,
                        "default route",
                        "default route",
                    )
                    .into());
            }
        }
        persist()?;
        if let Some(resources) = all.get_mut(&self.id) {
            resources.wants_exit = enabled;
            resources.holds_exit |= enabled;
        }
        Ok(())
    }

    pub(crate) fn exit_cleaned(&self) {
        if let Some(resources) = recover_lock(self.registry.lock()).get_mut(&self.id) {
            resources.holds_exit = resources.wants_exit;
        }
    }

    pub(crate) fn check_remote(&self, ip: Ipv4Addr, prefix: u8, mask: u32) -> Result<()> {
        match self.conflicting_subnet(Span(ip, prefix, mask)) {
            Some(conflict) => Err(conflict.into()),
            None => Ok(()),
        }
    }

    pub(crate) fn remote_conflict(&self, ip: Ipv4Addr, prefix: u8, mask: u32) -> Option<String> {
        self.conflicting_subnet(Span(ip, prefix, mask))
            .map(|conflict| conflict.other.to_string())
    }

    fn conflicting_subnet(&self, span: Span) -> Option<Conflict> {
        recover_lock(self.registry.lock())
            .iter()
            .filter(|(id, _)| *id != &self.id)
            .find_map(|(id, res)| {
                res.contains_overlap(span)
                    .map(|other| self.conflict(id, ProfileConflictKind::Cidr, span, other))
            })
    }

    pub(crate) fn publish_remote(
        &self,
        routes: impl Iterator<Item = (Ipv4Addr, u8, u32)>,
        manages_system: bool,
    ) -> BTreeSet<(Ipv4Addr, u8)> {
        let mut all = recover_lock(self.registry.lock());
        let accepted: BTreeSet<_> = routes
            .map(|(ip, len, mask)| Span(ip, len, mask))
            .filter(|&span| {
                all.iter()
                    .all(|(id, res)| id == &self.id || res.contains_overlap(span).is_none())
            })
            .collect();
        let result = accepted.iter().map(|span| (span.0, span.1)).collect();
        if let Some(resources) = all.get_mut(&self.id) {
            if manages_system {
                resources.system_pending.extend(accepted.iter().copied());
            }
            resources.learned = accepted;
        }
        result
    }

    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    pub(crate) fn reconciled_subnets(&self, installed: impl Iterator<Item = (Ipv4Addr, u8)>) {
        if let Some(resources) = recover_lock(self.registry.lock()).get_mut(&self.id) {
            resources.system_pending = resources.learned.clone();
            resources
                .system_pending
                .extend(installed.map(|(ip, len)| Span(ip, len, u32::MAX << (32 - len))));
        }
    }

    pub(crate) fn contains_virtual_ip(&self, ip: Ipv4Addr) -> bool {
        let host = Span(ip, 32, u32::MAX);
        recover_lock(self.registry.lock())
            .values()
            .any(|resources| resources.virtual_cidr.overlaps(host))
    }

    pub(crate) fn publish_underlay(
        &self,
        addresses: BTreeSet<Ipv4Addr>,
        exit: bool,
    ) -> Vec<Ipv4Addr> {
        let mut all = recover_lock(self.registry.lock());
        if let Some(ours) = all.get_mut(&self.id) {
            ours.underlay = addresses;
        }
        if exit {
            all.values()
                .flat_map(|res| res.underlay.iter().copied())
                .collect()
        } else {
            Vec::new()
        }
    }

    pub(crate) fn release(&self) {
        recover_lock(self.registry.lock()).remove(&self.id);
    }
}
