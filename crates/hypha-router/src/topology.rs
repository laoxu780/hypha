use std::collections::{BinaryHeap, HashMap, HashSet};

use hypha_protocol::NodeId;

use crate::dijkstra::{DijkstraState, NON_RELAY_HOP_PENALTY_MS, RELAY_HOP_PENALTY_MS};
use crate::MeshRouter;

/// Shortest-path route computed from an arbitrary source node's perspective using Gossip link states.
#[derive(Debug, Clone)]
pub struct PerspectiveRoute {
    pub dst_id: NodeId,
    pub next_hop_id: NodeId,
    pub direct: bool,
    pub cost_ms: u32,
    pub estimated_rtt_ms: u32,
    pub path: Vec<NodeId>,
}

impl MeshRouter {
    /// Computes shortest-path routes from any node `source_id` in the mesh using the
    /// complete Gossip link-state graph (`local direct_links` + every peer's `neighbors`).
    /// This lets a central dashboard (e.g. on `ecs`) inspect connectivity, Direct vs Relay
    /// status, and estimated RTT from any other node's perspective (e.g. `win` or `mac`).
    pub fn compute_routes_from(&self, source_id: NodeId) -> HashMap<NodeId, PerspectiveRoute> {
        self.topology().routes_from(source_id)
    }

    pub fn topology(&self) -> MeshTopology {
        let local_id = self.local_cert.node_id;
        let mut known_nodes: HashSet<_> = self.peers.keys().copied().collect();
        known_nodes.insert(local_id);
        let mut edges: HashMap<NodeId, Vec<_>> = HashMap::new();
        let mut add = |from, to, rtt: u32, relay| {
            let penalty = if relay {
                RELAY_HOP_PENALTY_MS
            } else {
                NON_RELAY_HOP_PENALTY_MS
            };
            edges
                .entry(from)
                .or_default()
                .push((to, rtt.max(1), penalty));
        };
        for (&peer, link) in &self.direct_links {
            add(local_id, peer, link.rtt_ms, self.local_cert.is_relay);
        }
        for (&peer, adv) in &self.peers {
            for neighbor in &adv.neighbors {
                add(peer, neighbor.peer_id, neighbor.rtt_ms, adv.cert.is_relay);
            }
        }
        for neighbors in edges.values_mut() {
            neighbors.sort_unstable();
        }
        MeshTopology { known_nodes, edges }
    }
}

/// Immutable adjacency snapshot used to evaluate multiple node perspectives.
#[derive(PartialEq, Eq)]
pub struct MeshTopology {
    known_nodes: HashSet<NodeId>,
    edges: HashMap<NodeId, Vec<(NodeId, u32, u32)>>,
}

impl MeshTopology {
    pub fn routes_from(&self, source_id: NodeId) -> HashMap<NodeId, PerspectiveRoute> {
        if !self.known_nodes.contains(&source_id) {
            return HashMap::new();
        }
        let mut dist: HashMap<NodeId, u32> = HashMap::new();
        let mut raw_rtt: HashMap<NodeId, u32> = HashMap::new();
        let mut prev: HashMap<NodeId, NodeId> = HashMap::new();
        let mut heap = BinaryHeap::new();

        dist.insert(source_id, 0);
        raw_rtt.insert(source_id, 0);
        heap.push(DijkstraState {
            cost: 0,
            node: source_id,
        });

        while let Some(DijkstraState { cost, node }) = heap.pop() {
            if cost > *dist.get(&node).unwrap_or(&u32::MAX) {
                continue;
            }
            let cur_raw = *raw_rtt.get(&node).unwrap_or(&0);
            if let Some(edges) = self.edges.get(&node) {
                for &(next, link_raw, penalty) in edges {
                    let weight = if node == source_id {
                        link_raw
                    } else {
                        link_raw.saturating_add(penalty)
                    };
                    let next_cost = cost.saturating_add(weight);
                    if next_cost < *dist.get(&next).unwrap_or(&u32::MAX) {
                        dist.insert(next, next_cost);
                        raw_rtt.insert(next, cur_raw.saturating_add(link_raw));
                        prev.insert(next, node);
                        heap.push(DijkstraState {
                            cost: next_cost,
                            node: next,
                        });
                    }
                }
            }
        }

        let mut out = HashMap::new();
        for (&dst_id, &cost_ms) in &dist {
            if dst_id == source_id || !self.known_nodes.contains(&dst_id) {
                continue;
            }
            let mut path = vec![dst_id];
            let mut cur = dst_id;
            let mut guard = 0usize;
            while let Some(&p) = prev.get(&cur) {
                path.push(p);
                cur = p;
                guard += 1;
                if cur == source_id || guard > 64 {
                    break;
                }
            }
            if cur != source_id || path.len() < 2 {
                continue;
            }
            path.reverse();
            let next_hop_id = path[1];
            out.insert(
                dst_id,
                PerspectiveRoute {
                    dst_id,
                    next_hop_id,
                    direct: next_hop_id == dst_id,
                    cost_ms,
                    estimated_rtt_ms: *raw_rtt.get(&dst_id).unwrap_or(&cost_ms),
                    path,
                },
            );
        }
        out
    }
}
