use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;

use hypha_protocol::{now_unix_ms, NodeId};

use crate::{ComputedRoute, MeshRouter};

/// Active remote CIDR subnet reachable through a mesh gateway node (Subnet Router).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubnetRouteEntry {
    pub cidr: String,
    pub network: Ipv4Addr,
    pub prefix: u8,
    pub mask: u32,
    pub gateway_id: NodeId,
    pub gateway_cost_ms: u32,
}

/// Parses an IPv4 CIDR string like `"192.168.16.0/24"` or `"0.0.0.0/0"` (Exit Node)
/// into `(canonical_network, prefix, mask)`.
pub use hypha_protocol::parse_ipv4_cidr;

impl MeshRouter {
    /// Returns verified `(network_u32, mask)` pairs for all subnets advertised by `peer_id`
    /// (excluding `0.0.0.0/0` exit node). Used by the ACL Anti-Spoofing check.
    pub fn peer_advertised_cidrs(&self, peer_id: NodeId) -> Vec<(u32, u32)> {
        let Some(sub) = self.peer_subnets.get(&peer_id) else {
            return Vec::new();
        };
        sub.routes
            .iter()
            .filter_map(|r| parse_ipv4_cidr(r))
            .filter(|&(_, prefix, _)| prefix > 0)
            .map(|(net, _, mask)| (u32::from(net), mask))
            .collect()
    }

    /// Configures the local LAN CIDR subnets this node advertises to the mesh (Subnet Router).
    pub fn set_local_advertised_routes(&mut self, routes: Vec<String>) {
        let mut canonical = Vec::new();
        for r in routes {
            if let Some((net, prefix, _)) = parse_ipv4_cidr(&r) {
                let s = format!("{net}/{prefix}");
                if !canonical.contains(&s) {
                    canonical.push(s);
                }
            } else {
                tracing::warn!(cidr = %r, "ignoring invalid advertise_routes CIDR");
            }
        }
        if self.local_subnet_published && canonical == self.local_advertised_routes {
            return;
        }
        self.local_advertisement = None;
        self.local_advertised_routes = canonical;
        self.local_subnet_seq = self.local_subnet_seq.saturating_add(1).max(now_unix_ms());
        self.local_subnet_published = true;
    }

    pub fn local_advertised_routes(&self) -> &[String] {
        &self.local_advertised_routes
    }

    pub fn peer_advertised_routes(&self, id: NodeId) -> Vec<String> {
        if id == self.local_cert.node_id {
            return self.local_advertised_routes.clone();
        }
        self.peer_subnets
            .get(&id)
            .map(|s| s.routes.clone())
            .unwrap_or_default()
    }

    pub fn subnet_routes(&self) -> &[SubnetRouteEntry] {
        &self.active_subnet_routes
    }

    /// Returns `true` if `id` is advertising itself as an Exit Node (`0.0.0.0/0`).
    pub fn is_exit_node(&self, id: NodeId) -> bool {
        self.peer_advertised_routes(id)
            .iter()
            .any(|r| r == "0.0.0.0/0")
    }

    /// Returns all reachable remote peers advertising Exit Node (`0.0.0.0/0`), sorted by cost.
    pub fn exit_nodes(&self) -> Vec<NodeId> {
        let mut list: Vec<(u32, NodeId)> = self
            .peer_subnets
            .iter()
            .filter_map(|(&peer_id, sub)| {
                if self.revoked_ids.contains(&peer_id) {
                    return None;
                }
                if !sub.routes.iter().any(|r| r == "0.0.0.0/0") {
                    return None;
                }
                let route = self.routes.get(&peer_id)?;
                Some((route.cost_ms, peer_id))
            })
            .collect();
        list.sort_by_key(|&(cost, id)| (cost, id));
        list.into_iter().map(|(_, id)| id).collect()
    }

    /// Enforces single-identity-per-virtual-IP: if `incoming` is older than our own cert or an
    /// already-known peer sharing the same `virtual_ip`, returns `false` (reject stale ghost).
    /// Otherwise evicts any older superseded peer(s) sharing `incoming.virtual_ip` and returns `true`.
    /// Builds the longest-prefix-match table using the lowest-cost reachable gateway.
    pub(crate) fn recompute_subnet_routes(&mut self) {
        let mut best_by_cidr: HashMap<(Ipv4Addr, u8), SubnetRouteEntry> = HashMap::new();
        for (&peer_id, sub) in &self.peer_subnets {
            if self.revoked_ids.contains(&peer_id) {
                continue;
            }
            let Some(route) = self.routes.get(&peer_id) else {
                continue;
            };
            for cidr_str in &sub.routes {
                let Some((network, prefix, mask)) = parse_ipv4_cidr(cidr_str) else {
                    continue;
                };
                // Exit Node (`0.0.0.0/0`) is selected explicitly via `--exit-node`, never auto-installed by `--accept-routes`.
                if prefix == 0 {
                    continue;
                }
                // Skip if this node itself advertises the same subnet locally
                let canonical = format!("{network}/{prefix}");
                if self.local_advertised_routes.contains(&canonical) {
                    continue;
                }
                let entry = SubnetRouteEntry {
                    cidr: canonical,
                    network,
                    prefix,
                    mask,
                    gateway_id: peer_id,
                    gateway_cost_ms: route.cost_ms,
                };
                match best_by_cidr.get(&(network, prefix)) {
                    Some(prev) if prev.gateway_cost_ms <= entry.gateway_cost_ms => {}
                    _ => {
                        best_by_cidr.insert((network, prefix), entry);
                    }
                }
            }
        }
        let mut list: Vec<SubnetRouteEntry> = best_by_cidr.into_values().collect();
        // Sort longest prefix first for LPM, then by network address for determinism
        list.sort_by(|a, b| {
            b.prefix
                .cmp(&a.prefix)
                .then_with(|| a.network.cmp(&b.network))
        });
        self.active_subnet_routes = list;
    }

    /// Resolves any destination IPv4 (mesh virtual IP first, then LPM remote subnet) to a `ComputedRoute`.
    pub fn lookup_route_for_ip(&self, ip: Ipv4Addr) -> Option<&ComputedRoute> {
        if let Some(r) = self.lookup_route_by_ip(ip) {
            return Some(r);
        }
        let ip_u32 = u32::from(ip);
        for sub in &self.active_subnet_routes {
            if (ip_u32 & sub.mask) == u32::from(sub.network) {
                return self.routes.get(&sub.gateway_id);
            }
        }
        None
    }

    /// Allocates the next unused host IPv4 address within the network CIDR.
    pub fn allocate_next_ip(&self, network: Ipv4Addr, prefix: u8) -> Option<Ipv4Addr> {
        self.allocate_unreserved_ip(network, prefix, &HashSet::new())
    }

    pub fn allocate_unreserved_ip(
        &self,
        network: Ipv4Addr,
        prefix: u8,
        reserved: &HashSet<Ipv4Addr>,
    ) -> Option<Ipv4Addr> {
        let mask = if prefix == 0 {
            0
        } else {
            !0u32 << (32 - prefix)
        };
        let base = u32::from(network) & mask;
        let broadcast = base | !mask;
        for host in (base + 1)..broadcast {
            let candidate = Ipv4Addr::from(host);
            if !self.ip_to_node.contains_key(&candidate) && !reserved.contains(&candidate) {
                return Some(candidate);
            }
        }
        None
    }
}
