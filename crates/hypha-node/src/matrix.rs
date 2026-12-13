use std::collections::{HashMap, HashSet};

use anyhow::Result;
use hypha_router::parse_ipv4_cidr;
use std::net::Ipv4Addr;
use std::sync::Arc;

use hypha_protocol::NodeId;
use hypha_router::{MeshRouter, MeshTopology};
use serde::Serialize;

use crate::api::{
    diagnose_pair_reason, infer_capabilities, push_edge_dedup, MatrixCell, MeshEdgeView,
    MeshNodeView, MeshRouteView, MeshSnapshot, MeshSubnetRouteView,
};
use crate::engine::HyphaNodeHandle;

#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct MatrixNode {
    pub id: NodeId,
    pub name: String,
    pub virtual_ip: Ipv4Addr,
    #[serde(skip)]
    capabilities: Vec<String>,
}

#[derive(Serialize)]
pub struct MatrixSnapshot {
    pub nodes: Vec<MatrixNode>,
    pub matrix: Vec<MatrixCell>,
}

#[derive(PartialEq, Eq)]
pub(crate) struct MatrixInput {
    topology: MeshTopology,
    nodes: Vec<MatrixNode>,
}

pub(crate) struct MatrixCache {
    pub(crate) input: MatrixInput,
    pub(crate) snapshot: Arc<MatrixSnapshot>,
    pub(crate) json: Arc<[u8]>,
}

impl MatrixCache {
    pub(crate) fn capture(router: &MeshRouter) -> MatrixInput {
        let local = router.local_cert();
        let mut nodes = vec![MatrixNode {
            id: local.node_id,
            name: local.name.clone(),
            virtual_ip: local.virtual_ip,
            capabilities: infer_capabilities(local.is_relay, router.local_endpoints()),
        }];
        nodes.extend(router.peers().values().map(|peer| MatrixNode {
            id: peer.cert.node_id,
            name: peer.cert.name.clone(),
            virtual_ip: peer.cert.virtual_ip,
            capabilities: infer_capabilities(
                peer.cert.is_relay,
                &router.peer_endpoints(peer.cert.node_id),
            ),
        }));
        nodes.sort_unstable_by_key(|node| (node.virtual_ip, node.id));
        MatrixInput {
            topology: router.topology(),
            nodes,
        }
    }

    pub(crate) fn build(input: MatrixInput) -> serde_json::Result<Self> {
        let names: HashMap<_, _> = input
            .nodes
            .iter()
            .map(|n| (n.id, n.name.as_str()))
            .collect();
        let len = input.nodes.len();
        let mut matrix = Vec::with_capacity(len.saturating_mul(len.saturating_sub(1)));
        for from in &input.nodes {
            let routes = input.topology.routes_from(from.id);
            for to in input.nodes.iter().filter(|to| to.id != from.id) {
                let route = routes.get(&to.id);
                let online = route.is_some();
                let direct = route.is_some_and(|route| route.direct);
                let path: Vec<_> = route
                    .into_iter()
                    .flat_map(|route| &route.path)
                    .map(|id| {
                        names
                            .get(id)
                            .map_or_else(|| format!("node-{id:08x}"), |name| (*name).to_owned())
                    })
                    .collect();
                let reason = diagnose_pair_reason(
                    online,
                    direct,
                    &path,
                    &from.capabilities,
                    &to.capabilities,
                );
                matrix.push(MatrixCell {
                    from_id: from.id,
                    to_id: to.id,
                    from_name: from.name.clone(),
                    to_name: to.name.clone(),
                    online,
                    direct,
                    rtt_ms: route.map(|route| route.estimated_rtt_ms),
                    path,
                    reason,
                });
            }
        }
        let snapshot = Arc::new(MatrixSnapshot {
            nodes: input.nodes.clone(),
            matrix,
        });
        let json = serde_json::to_vec(&*snapshot)?.into();
        Ok(Self {
            input,
            snapshot,
            json,
        })
    }
}

impl HyphaNodeHandle {
    pub async fn mesh_snapshot(&self, perspective: Option<&str>) -> MeshSnapshot {
        let (mut summary, input) = self.build_mesh_summary(perspective, true).await;
        match self.cached_matrix(input).await {
            Ok(matrix) => summary.matrix = matrix.snapshot.matrix.clone(),
            Err(error) => tracing::warn!(%error, "unable to compute mesh matrix"),
        }
        summary
    }

    pub async fn mesh_matrix(&self) -> Result<Arc<MatrixSnapshot>> {
        Ok(self.cached_matrix(None).await?.snapshot.clone())
    }

    pub(crate) async fn mesh_matrix_json(&self) -> Result<Arc<[u8]>> {
        Ok(self.cached_matrix(None).await?.json.clone())
    }

    async fn cached_matrix(&self, input: Option<MatrixInput>) -> Result<Arc<MatrixCache>> {
        // Coalesce concurrent requests and reuse results while topology and node metadata match.
        let mut cache = self.matrix.lock().await;
        let input = match input {
            Some(input) => input,
            None => {
                let control = self.shared.control.read().await;
                MatrixCache::capture(&control.router)
            }
        };
        if let Some(cached) = &*cache {
            if cached.input == input {
                return Ok(cached.clone());
            }
        }
        let cached =
            Arc::new(tokio::task::spawn_blocking(move || MatrixCache::build(input)).await??);
        *cache = Some(cached.clone());
        Ok(cached)
    }

    pub async fn mesh_summary(&self, perspective: Option<&str>) -> MeshSnapshot {
        self.build_mesh_summary(perspective, false).await.0
    }

    async fn build_mesh_summary(
        &self,
        perspective: Option<&str>,
        include_matrix: bool,
    ) -> (MeshSnapshot, Option<MatrixInput>) {
        // Snapshot lock-free atomic traffic counters & ACL status first (zero data lock!)
        let (total_rx_bytes, total_tx_bytes, peer_stats_snap) = self.shared.traffic.snapshot();
        let acl_snap = self.shared.acl.status_snapshot();
        let ctrl = self.shared.control.read().await;
        let (active_exit_node, exit_node_status) = self.shared.exit_status(&ctrl).await;
        let local_cert = ctrl.router.local_cert();
        let local_id = local_cert.node_id;

        let view_id = perspective
            .and_then(|p| ctrl.resolve_target(p))
            .unwrap_or(local_id);
        let view_cert = ctrl.router.lookup_peer_cert(view_id).unwrap_or(local_cert);
        let view_routes = ctrl.router.compute_routes_from(view_id);

        let mut all_ids: Vec<NodeId> = Vec::with_capacity(ctrl.router.peers().len() + 1);
        all_ids.push(local_id);
        all_ids.extend(ctrl.router.peers().keys().copied());

        let mut nodes = Vec::with_capacity(all_ids.len());

        for &node_id in &all_ids {
            let Some(cert) = ctrl.router.lookup_peer_cert(node_id) else {
                continue;
            };
            let is_self = node_id == local_id;
            let is_view = node_id == view_id;

            let (online, direct, rtt_ms, path) = if is_view {
                (true, true, Some(0), vec![cert.name.clone()])
            } else if let Some(r) = view_routes.get(&node_id) {
                let p: Vec<String> = r.path.iter().map(|&id| ctrl.router.peer_name(id)).collect();
                (true, r.direct, Some(r.estimated_rtt_ms), p)
            } else {
                (false, false, None, Vec::new())
            };

            let direct_addr = if is_self {
                Some(self.transport.local_addr())
            } else {
                ctrl.router.direct_link(node_id).map(|d| d.addr)
            };
            let endpoints = if is_self {
                ctrl.router.local_endpoints().to_vec()
            } else {
                ctrl.router.peer_endpoints(node_id)
            };
            let capabilities = infer_capabilities(cert.is_relay, &endpoints);
            let is_exit_node = ctrl.router.is_exit_node(node_id);
            let advertised_routes: Vec<String> = ctrl
                .router
                .peer_advertised_routes(node_id)
                .into_iter()
                .filter(|r| r != "0.0.0.0/0")
                .collect();
            let (rx_bytes, tx_bytes, rx_bps, tx_bps) = if is_self {
                let last = ctrl.traffic_history.back();
                (
                    total_rx_bytes,
                    total_tx_bytes,
                    last.map(|s| s.rx_bps).unwrap_or(0),
                    last.map(|s| s.tx_bps).unwrap_or(0),
                )
            } else {
                let st = peer_stats_snap.get(&node_id).copied().unwrap_or_default();
                let (rb, tb) = ctrl.peer_rates_bps.get(&node_id).copied().unwrap_or((0, 0));
                (st.rx_bytes, st.tx_bytes, rb, tb)
            };

            let last_seen_secs_ago = if is_self {
                0
            } else {
                ctrl.router
                    .peer_last_heard(node_id)
                    .map(|t| t.elapsed().as_secs())
                    .unwrap_or(u64::MAX)
            };

            nodes.push(MeshNodeView {
                id: node_id,
                id_hex: format!("{node_id:08x}"),
                name: cert.name.clone(),
                virtual_ip: cert.virtual_ip,
                is_view,
                is_relay: cert.is_relay,
                is_exit_node,
                online,
                direct,
                direct_addr,
                endpoints,
                capabilities,
                advertised_routes,
                rtt_ms,
                path,
                last_seen_secs_ago,
                rx_bytes,
                tx_bytes,
                rx_bps,
                tx_bps,
            });
        }
        nodes.sort_by(|a, b| a.virtual_ip.cmp(&b.virtual_ip));

        let mut edges: Vec<MeshEdgeView> = Vec::new();
        let mut seen = HashSet::new();

        for (&peer_id, link) in ctrl.router.direct_links() {
            push_edge_dedup(
                &mut edges,
                &mut seen,
                local_id,
                peer_id,
                local_cert.name.clone(),
                ctrl.router.peer_name(peer_id),
                link.rtt_ms,
                true,
            );
        }
        for (&peer_id, adv) in ctrl.router.peers() {
            for nb in &adv.neighbors {
                push_edge_dedup(
                    &mut edges,
                    &mut seen,
                    peer_id,
                    nb.peer_id,
                    adv.cert.name.clone(),
                    ctrl.router.peer_name(nb.peer_id),
                    nb.rtt_ms,
                    nb.direct,
                );
            }
        }

        let mut routes: Vec<MeshRouteView> = Vec::new();
        for (&dst_id, r) in &view_routes {
            let Some(cert) = ctrl.router.lookup_peer_cert(dst_id) else {
                continue;
            };
            routes.push(MeshRouteView {
                dst_name: cert.name.clone(),
                dst_ip: cert.virtual_ip,
                next_hop_name: ctrl.router.peer_name(r.next_hop_id),
                direct: r.direct,
                rtt_ms: r.estimated_rtt_ms,
                cost_ms: r.cost_ms,
                path: r.path.iter().map(|&id| ctrl.router.peer_name(id)).collect(),
            });
        }
        routes.sort_by(|a, b| a.dst_ip.cmp(&b.dst_ip));

        // Compute active Subnet Router routes from `view_id`'s perspective (HA lowest-cost per CIDR)
        let mut best_subnets: HashMap<(Ipv4Addr, u8), (u32, NodeId, MeshSubnetRouteView)> =
            HashMap::new();
        for &gw_id in &all_ids {
            let adv_cidrs = ctrl.router.peer_advertised_routes(gw_id);
            if adv_cidrs.is_empty() {
                continue;
            }
            let Some(gw_cert) = ctrl.router.lookup_peer_cert(gw_id) else {
                continue;
            };
            let (direct, rtt_ms, cost_ms, path) = if gw_id == view_id {
                (true, 0, 0, vec![gw_cert.name.clone()])
            } else if let Some(r) = view_routes.get(&gw_id) {
                let p = r.path.iter().map(|&id| ctrl.router.peer_name(id)).collect();
                (r.direct, r.estimated_rtt_ms, r.cost_ms, p)
            } else {
                continue;
            };

            for cidr in adv_cidrs {
                let Some((net, prefix, _)) = parse_ipv4_cidr(&cidr) else {
                    continue;
                };
                if prefix == 0 {
                    continue;
                }
                let key = (net, prefix);
                let replace = match best_subnets.get(&key) {
                    None => true,
                    Some((prev_cost, prev_gw, _)) => {
                        cost_ms < *prev_cost || (cost_ms == *prev_cost && gw_id < *prev_gw)
                    }
                };
                if replace {
                    best_subnets.insert(
                        key,
                        (
                            cost_ms,
                            gw_id,
                            MeshSubnetRouteView {
                                cidr: format!("{net}/{prefix}"),
                                gateway_name: gw_cert.name.clone(),
                                gateway_ip: gw_cert.virtual_ip,
                                direct,
                                rtt_ms,
                                cost_ms,
                                path: path.clone(),
                            },
                        ),
                    );
                }
            }
        }
        let mut subnet_entries: Vec<((Ipv4Addr, u8), MeshSubnetRouteView)> = best_subnets
            .into_iter()
            .map(|(k, (_, _, v))| (k, v))
            .collect();
        subnet_entries.sort_by(|((net_a, pref_a), _), ((net_b, pref_b), _)| {
            pref_b.cmp(pref_a).then_with(|| net_a.cmp(net_b))
        });
        let subnet_routes: Vec<MeshSubnetRouteView> =
            subnet_entries.into_iter().map(|(_, v)| v).collect();

        let last_sample = ctrl.traffic_history.back();
        let summary = MeshSnapshot {
            network_name: ctrl.config.network_name.clone(),
            cidr: ctrl.config.cidr.clone(),
            dns_domain: ctrl.config.dns_domain.clone(),
            access_point_name: local_cert.name.clone(),
            access_point_ip: local_cert.virtual_ip,
            view_id,
            view_name: view_cert.name.clone(),
            view_ip: view_cert.virtual_ip,
            can_invite: ctrl.ca_secret.is_some(),
            listen_addr: self.transport.local_addr(),
            listen_v6_addr: self.transport.local_v6_addr(),
            external_addr: ctrl.puncher.external_addr(),
            uptime_secs: ctrl.started_at.elapsed().as_secs(),
            active_exit_node,
            requested_exit_node: ctrl.exit_node.clone(),
            exit_node_status,
            total_rx_bytes,
            total_tx_bytes,
            total_rx_bps: last_sample.map(|s| s.rx_bps).unwrap_or(0),
            total_tx_bps: last_sample.map(|s| s.tx_bps).unwrap_or(0),
            traffic_history: ctrl.traffic_history.iter().cloned().collect(),
            nodes,
            edges,
            routes,
            subnet_routes,
            matrix: Vec::new(),
            acl: acl_snap,
        };
        let matrix = include_matrix.then(|| MatrixCache::capture(&ctrl.router));
        (summary, matrix)
    }
}
