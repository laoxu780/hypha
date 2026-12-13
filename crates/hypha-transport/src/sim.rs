use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::{mpsc, Mutex};

use crate::{Transport, TransportError};

/// Simulated NAT / firewall behavior for deterministic testing of hole punching and relays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatBehavior {
    /// Publicly reachable node: accepts inbound UDP packets from any source.
    Public,
    /// Address-Restricted Cone NAT / stateful firewall:
    /// drops inbound UDP packets from `remote` unless this node previously sent
    /// an outbound packet to `remote` (opening a pinhole).
    AddressRestrictedNat,
}

struct SimEndpoint {
    tx: mpsc::UnboundedSender<(SocketAddr, Vec<u8>)>,
    nat: NatBehavior,
    pinholes: HashSet<SocketAddr>,
    offline: bool,
}

#[derive(Default)]
struct SimInner {
    endpoints: HashMap<SocketAddr, SimEndpoint>,
    latencies: HashMap<(SocketAddr, SocketAddr), Duration>,
    blocked_links: HashSet<(SocketAddr, SocketAddr)>,
}

/// In-memory simulated UDP internet with configurable NATs, link latencies, partitions, and node crashes.
#[derive(Clone, Default)]
pub struct SimNetwork {
    inner: Arc<RwLock<SimInner>>,
}

impl SimNetwork {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_node(&self, addr: SocketAddr, nat: NatBehavior) -> Arc<SimTransport> {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut inner = self.inner.write().unwrap();
        inner.endpoints.insert(
            addr,
            SimEndpoint {
                tx,
                nat,
                pinholes: HashSet::new(),
                offline: false,
            },
        );
        Arc::new(SimTransport {
            local_addr: addr,
            rx: Mutex::new(rx),
            net: self.clone(),
        })
    }

    /// Sets symmetric one-way latency between two simulated endpoints.
    pub fn set_link_latency(&self, a: SocketAddr, b: SocketAddr, latency: Duration) {
        let mut inner = self.inner.write().unwrap();
        inner.latencies.insert((a, b), latency);
        inner.latencies.insert((b, a), latency);
    }

    /// Blocks or unblocks direct UDP traffic between two endpoints (both directions).
    pub fn set_link_blocked(&self, a: SocketAddr, b: SocketAddr, blocked: bool) {
        let mut inner = self.inner.write().unwrap();
        if blocked {
            inner.blocked_links.insert((a, b));
            inner.blocked_links.insert((b, a));
        } else {
            inner.blocked_links.remove(&(a, b));
            inner.blocked_links.remove(&(b, a));
        }
    }

    /// Blocks or unblocks direct UDP traffic in a single direction (`from -> to`),
    /// simulating asymmetric / symmetric NAT where one direction slips through while replies drop.
    pub fn set_one_way_blocked(&self, from: SocketAddr, to: SocketAddr, blocked: bool) {
        let mut inner = self.inner.write().unwrap();
        if blocked {
            inner.blocked_links.insert((from, to));
        } else {
            inner.blocked_links.remove(&(from, to));
        }
    }

    /// Simulates a node going completely offline / crashing or coming back online.
    pub fn set_node_offline(&self, addr: SocketAddr, offline: bool) {
        let mut inner = self.inner.write().unwrap();
        if let Some(ep) = inner.endpoints.get_mut(&addr) {
            ep.offline = offline;
        }
    }

    fn deliver(&self, from: SocketAddr, to: SocketAddr, payload: Vec<u8>) {
        let delivery = {
            let mut inner = self.inner.write().unwrap();

            // Check sender is online and open NAT pinhole from -> to
            let sender_offline = inner
                .endpoints
                .get(&from)
                .map(|ep| ep.offline)
                .unwrap_or(true);
            if sender_offline {
                return;
            }
            if let Some(sender_ep) = inner.endpoints.get_mut(&from) {
                sender_ep.pinholes.insert(to);
            }

            if inner.blocked_links.contains(&(from, to)) {
                return;
            }

            let latency = inner
                .latencies
                .get(&(from, to))
                .copied()
                .unwrap_or(Duration::from_millis(1));

            let Some(dst) = inner.endpoints.get(&to) else {
                return;
            };
            if dst.offline {
                return;
            }

            // Enforce NAT pinhole check on destination
            if dst.nat == NatBehavior::AddressRestrictedNat && !dst.pinholes.contains(&from) {
                tracing::trace!(%from, %to, "SimNetwork NAT dropped unsolicited inbound packet");
                return;
            }

            Some((dst.tx.clone(), latency))
        };

        if let Some((tx, latency)) = delivery {
            if latency.is_zero() {
                let _ = tx.send((from, payload));
            } else {
                tokio::spawn(async move {
                    tokio::time::sleep(latency).await;
                    let _ = tx.send((from, payload));
                });
            }
        }
    }
}

pub struct SimTransport {
    local_addr: SocketAddr,
    rx: Mutex<mpsc::UnboundedReceiver<(SocketAddr, Vec<u8>)>>,
    net: SimNetwork,
}

#[async_trait]
impl Transport for SimTransport {
    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> Result<usize, TransportError> {
        let len = buf.len();
        self.net.deliver(self.local_addr, target, buf.to_vec());
        Ok(len)
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr), TransportError> {
        let mut rx = self.rx.lock().await;
        match rx.recv().await {
            Some((from, data)) => {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok((n, from))
            }
            None => Err(TransportError::Closed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn nat_blocks_unsolicited_until_hole_punched() {
        let net = SimNetwork::new();
        let a_addr: SocketAddr = "198.51.100.1:40001".parse().unwrap();
        let b_addr: SocketAddr = "198.51.100.2:40002".parse().unwrap();

        let a = net.add_node(a_addr, NatBehavior::AddressRestrictedNat);
        let b = net.add_node(b_addr, NatBehavior::AddressRestrictedNat);

        // Unsolicited A -> B is dropped by B's NAT, BUT opens A's pinhole for B!
        a.send_to(b"punch1", b_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;

        // Now B -> A succeeds because A already opened its pinhole, AND opens B's pinhole for A!
        b.send_to(b"punch2", a_addr).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, from) = tokio::time::timeout(Duration::from_millis(200), a.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, b_addr);
        assert_eq!(&buf[..n], b"punch2");

        // Now A -> B also succeeds!
        a.send_to(b"connected", b_addr).await.unwrap();
        let (n, from) = tokio::time::timeout(Duration::from_millis(200), b.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, a_addr);
        assert_eq!(&buf[..n], b"connected");
    }
}
