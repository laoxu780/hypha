use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};

use hypha_protocol::NodeId;

use crate::{ComputedRoute, MeshRouter, NextHop};

/// Penalty added per relay hop so direct P2P paths are strongly preferred over multi-hop.
pub(crate) const RELAY_HOP_PENALTY_MS: u32 = 15;
/// Higher penalty when forwarding through a non-dedicated relay node (still allowed as fallback).
pub(crate) const NON_RELAY_HOP_PENALTY_MS: u32 = 60;
/// Route hysteresis: require a new alternative next-hop to be at least 20% faster (and >= 5ms faster)
/// across 3 consecutive route recomputations before switching, preventing SSH/TCP path flapping.
const HYSTERESIS_IMPROVEMENT_PCT: u64 = 80;
const HYSTERESIS_MIN_DIFF_MS: u32 = 5;
const HYSTERESIS_REQUIRED_STREAK: u8 = 3;

#[derive(Eq, PartialEq)]
pub(crate) struct DijkstraState {
    pub(crate) cost: u32,
    pub(crate) node: NodeId,
}

impl Ord for DijkstraState {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .cost
            .cmp(&self.cost)
            .then_with(|| self.node.cmp(&other.node))
    }
}

impl PartialOrd for DijkstraState {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl MeshRouter {
    /// Runs Dijkstra's shortest-path algorithm over the live link-state graph.
    pub fn recompute_routes(&mut self) {
        let local_id = self.local_cert.node_id;

        // Build adjacency list: node -> Vec<(neighbor, weight_ms)>
        let mut adj: HashMap<NodeId, Vec<(NodeId, u32)>> = HashMap::new();

        // Direct edges from local node
        for (&peer_id, link) in &self.direct_links {
            adj.entry(local_id)
                .or_default()
                .push((peer_id, link.rtt_ms.max(1)));
        }

        // Edges advertised by remote peers (undirected symmetry helps convergence)
        for (&peer_id, adv) in &self.peers {
            let hop_penalty = if adv.cert.is_relay {
                RELAY_HOP_PENALTY_MS
            } else {
                NON_RELAY_HOP_PENALTY_MS
            };
            for link in &adv.neighbors {
                if link.peer_id == local_id {
                    continue;
                }
                let weight = link.rtt_ms.max(1).saturating_add(hop_penalty);
                adj.entry(peer_id).or_default().push((link.peer_id, weight));
            }
        }

        let mut dist: HashMap<NodeId, u32> = HashMap::new();
        let mut prev: HashMap<NodeId, NodeId> = HashMap::new();
        let mut heap = BinaryHeap::new();

        dist.insert(local_id, 0);
        heap.push(DijkstraState {
            cost: 0,
            node: local_id,
        });

        while let Some(DijkstraState { cost, node }) = heap.pop() {
            if cost > *dist.get(&node).unwrap_or(&u32::MAX) {
                continue;
            }
            if let Some(edges) = adj.get(&node) {
                for &(next, weight) in edges {
                    let next_cost = cost.saturating_add(weight);
                    if next_cost < *dist.get(&next).unwrap_or(&u32::MAX) {
                        dist.insert(next, next_cost);
                        prev.insert(next, node);
                        heap.push(DijkstraState {
                            cost: next_cost,
                            node: next,
                        });
                    }
                }
            }
        }

        let mut new_routes = HashMap::new();
        for (&dst_id, &cost_ms) in &dist {
            if dst_id == local_id || !self.peers.contains_key(&dst_id) {
                continue;
            }
            // Reconstruct path from local_id -> ... -> dst_id
            let mut path = vec![dst_id];
            let mut cur = dst_id;
            let mut guard = 0usize;
            while let Some(&p) = prev.get(&cur) {
                path.push(p);
                cur = p;
                guard += 1;
                if cur == local_id || guard > 64 {
                    break;
                }
            }
            if cur != local_id || path.len() < 2 {
                continue;
            }
            path.reverse();
            let first_hop = path[1];
            let Some(link) = self.direct_links.get(&first_hop) else {
                continue;
            };
            let next_hop = if first_hop == dst_id {
                NextHop::Direct {
                    peer_id: dst_id,
                    addr: link.addr,
                }
            } else {
                NextHop::Relay {
                    via_peer_id: first_hop,
                    via_addr: link.addr,
                }
            };
            let candidate = ComputedRoute {
                dst_id,
                next_hop,
                cost_ms,
                path,
            };

            // Route Hysteresis (anti-flap): if we already have a working route through a different
            // first_hop, keep the current route unless:
            //   1. We are upgrading Relay -> Direct (always immediate!)
            //   2. The old route's path is broken/unreachable (immediate failover!)
            //   3. The new candidate is >= 20% AND >= 5ms faster for 3 consecutive recomputations.
            let chosen = if let Some(prev_route) = self.routes.get(&dst_id) {
                let prev_first_hop = prev_route.next_hop.next_peer_id();
                if prev_first_hop == first_hop
                    || (!prev_route.next_hop.is_direct() && candidate.next_hop.is_direct())
                {
                    self.route_switch_streaks.remove(&dst_id);
                    candidate
                } else if let Some(refreshed_prev) = self.evaluate_existing_path(&adj, prev_route) {
                    let significantly_better = (candidate.cost_ms as u64) * 100
                        <= (refreshed_prev.cost_ms as u64) * HYSTERESIS_IMPROVEMENT_PCT
                        && refreshed_prev.cost_ms.saturating_sub(candidate.cost_ms)
                            >= HYSTERESIS_MIN_DIFF_MS;
                    if significantly_better {
                        let streak = match self.route_switch_streaks.get(&dst_id).copied() {
                            Some((cand_hop, count)) if cand_hop == first_hop => {
                                count.saturating_add(1)
                            }
                            _ => 1,
                        };
                        if streak >= HYSTERESIS_REQUIRED_STREAK {
                            self.route_switch_streaks.remove(&dst_id);
                            candidate
                        } else {
                            self.route_switch_streaks
                                .insert(dst_id, (first_hop, streak));
                            refreshed_prev
                        }
                    } else {
                        self.route_switch_streaks.remove(&dst_id);
                        refreshed_prev
                    }
                } else {
                    // Old path is no longer valid -> instant failover!
                    self.route_switch_streaks.remove(&dst_id);
                    candidate
                }
            } else {
                self.route_switch_streaks.remove(&dst_id);
                candidate
            };

            new_routes.insert(dst_id, chosen);
        }

        self.route_switch_streaks
            .retain(|dst_id, _| new_routes.contains_key(dst_id));
        self.routes = new_routes;
        self.recompute_subnet_routes();
    }

    /// Re-evaluates the current cost and validity of an existing route's exact path against the
    /// latest link-state adjacency graph. Returns `None` if any hop along the path disappeared.
    fn evaluate_existing_path(
        &self,
        adj: &HashMap<NodeId, Vec<(NodeId, u32)>>,
        prev: &ComputedRoute,
    ) -> Option<ComputedRoute> {
        if prev.path.len() < 2 {
            return None;
        }
        let first_hop = prev.path[1];
        let link = self.direct_links.get(&first_hop)?;
        let mut total_cost = 0u32;
        for w in prev.path.windows(2) {
            let edge_cost = adj
                .get(&w[0])?
                .iter()
                .filter(|&&(n, _)| n == w[1])
                .map(|&(_, c)| c)
                .min()?;
            total_cost = total_cost.saturating_add(edge_cost);
        }
        let next_hop = if first_hop == prev.dst_id {
            NextHop::Direct {
                peer_id: prev.dst_id,
                addr: link.addr,
            }
        } else {
            NextHop::Relay {
                via_peer_id: first_hop,
                via_addr: link.addr,
            }
        };
        Some(ComputedRoute {
            dst_id: prev.dst_id,
            next_hop,
            cost_ms: total_cost,
            path: prev.path.clone(),
        })
    }
}
