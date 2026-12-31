use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use hypha_node::{
    build_test_ipv4_packet, BootstrapPeerConfig, HyphaNode, HyphaNodeHandle, MockTunDevice,
    MockTunHandle, NodeConfig, NodeOptions, SignedPeerParams,
};
use hypha_protocol::{MsgType, PacketHeader};
use hypha_transport::{NatBehavior, SimNetwork, SimTransport, Transport, TransportError};

struct MeasuredTransport {
    inner: Arc<SimTransport>,
    control_bytes: Arc<[AtomicU64; 5]>,
    relayed_data: Arc<AtomicU64>,
}

#[async_trait]
impl Transport for MeasuredTransport {
    fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr()
    }

    async fn send_to(&self, buf: &[u8], to: SocketAddr) -> Result<usize, TransportError> {
        if let Ok(header) = PacketHeader::decode(buf) {
            let index = match header.msg_type {
                MsgType::Data if header.is_relayed() => {
                    self.relayed_data.fetch_add(1, Relaxed);
                    None
                }
                MsgType::Gossip => Some(0),
                MsgType::GossipDigest => Some(1),
                MsgType::GossipFetch => Some(2),
                MsgType::NodeInfo => Some(3),
                MsgType::NatReport => Some(4),
                _ => None,
            };
            if let Some(index) = index {
                self.control_bytes[index].fetch_add(buf.len() as u64, Relaxed);
            }
        }
        self.inner.send_to(buf, to).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr), TransportError> {
        self.inner.recv_from(buf).await
    }
}

struct Mesh {
    nodes: Vec<HyphaNodeHandle>,
    tuns: Vec<MockTunHandle>,
    control_bytes: Arc<[AtomicU64; 5]>,
    relayed_data: Arc<AtomicU64>,
}

fn address(id: u8) -> SocketAddr {
    (Ipv4Addr::new(203, 0, 113, id), 51820).into()
}

fn virtual_ip(id: u8) -> Ipv4Addr {
    Ipv4Addr::new(10, 66, 0, id)
}

impl Mesh {
    async fn new(count: u8, relay: bool, tun_enabled: bool) -> Self {
        let network = "benchmark";
        let cidr = "10.66.0.0/24";
        let seed = NodeConfig::init_network(
            network.into(),
            "seed".into(),
            cidr.into(),
            address(1),
            vec![address(1)],
            true,
            None,
        )
        .unwrap();
        let ca_secret = seed.ca_secret().unwrap().unwrap();
        let ca_pub = seed.ca_pub().unwrap();
        let configs: Vec<_> = (1..=count)
            .map(|id| {
                NodeConfig::create_signed_peer(SignedPeerParams {
                    network_name: network.into(),
                    cidr: cidr.into(),
                    ca_secret: &ca_secret,
                    ca_pub: &ca_pub,
                    node_name: format!("node-{id}"),
                    virtual_ip: virtual_ip(id),
                    listen_addr: address(id),
                    public_endpoints: vec![address(id)],
                    is_relay: id == 1,
                    bootstrap_peers: vec![],
                })
                .unwrap()
            })
            .collect();
        let net = SimNetwork::new();
        for a in 1..=count {
            for b in (a + 1)..=count {
                net.set_link_latency(address(a), address(b), Duration::ZERO);
                if relay && a != 1 {
                    net.set_link_blocked(address(a), address(b), true);
                }
            }
        }
        let control_bytes = Arc::new(std::array::from_fn(|_| AtomicU64::new(0)));
        let relayed_data = Arc::new(AtomicU64::new(0));
        let mut nodes = Vec::new();
        let mut tuns = Vec::new();
        for (index, config) in configs.iter().enumerate() {
            let id = index as u8 + 1;
            let mut config = config.clone();
            config.manage_system_routes = false;
            config.bootstrap_peers = configs
                .iter()
                .enumerate()
                .filter_map(|(other, peer)| {
                    let other = other as u8 + 1;
                    (other != id && (!relay || id == 1 || other == 1)).then(|| {
                        BootstrapPeerConfig {
                            cert_b64: peer.cert_b64.clone(),
                            endpoints: vec![address(other)],
                        }
                    })
                })
                .collect();
            let tun = tun_enabled.then(|| {
                let (tun, handle) = MockTunDevice::pair(1380);
                tuns.push(handle);
                tun as Arc<dyn hypha_node::TunDevice>
            });
            let transport = Arc::new(MeasuredTransport {
                inner: net.add_node(address(id), NatBehavior::Public),
                control_bytes: control_bytes.clone(),
                relayed_data: relayed_data.clone(),
            });
            let mut options = NodeOptions {
                discover_local_interfaces: false,
                enable_stun: false,
                // Links in this fixture are static, including intentionally blocked paths.
                punch_cooldown: Duration::from_secs(3600),
                stale_link_timeout: Duration::from_secs(60),
                ..NodeOptions::default()
            };
            if tun_enabled {
                options.gossip_interval = Duration::from_millis(150);
                options.ping_interval = Duration::from_millis(150);
            }
            nodes.push(
                HyphaNode::new(config, transport, tun, options)
                    .unwrap()
                    .spawn()
                    .await
                    .unwrap(),
            );
        }
        Self {
            nodes,
            tuns,
            control_bytes,
            relayed_data,
        }
    }

    async fn stop(self) {
        for node in &self.nodes {
            node.shutdown();
        }
        for node in self.nodes {
            node.wait_stopped().await.unwrap();
        }
    }
}

async fn measure_tun(relay: bool) {
    const PACKETS: usize = 150_000;
    let mut mesh = Mesh::new(if relay { 3 } else { 2 }, relay, true).await;
    let receiver = mesh.tuns.pop().unwrap();
    let sender = &mesh.tuns[usize::from(relay)];
    let pkt = build_test_ipv4_packet(
        virtual_ip(if relay { 2 } else { 1 }),
        virtual_ip(if relay { 3 } else { 2 }),
        &[0x7b; 1260],
    );
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            sender.inject_outbound_ip(pkt.clone());
            if let Ok(Some(received)) =
                tokio::time::timeout(Duration::from_millis(150), receiver.recv_delivered_ip()).await
            {
                assert_eq!(received, pkt);
                break;
            }
        }
    })
    .await
    .expect("mesh did not warm up");
    let before = mesh.relayed_data.load(Relaxed);
    let start = Instant::now();
    tokio::time::timeout(Duration::from_secs(30), async {
        for offset in (0..PACKETS).step_by(64) {
            let batch = (PACKETS - offset).min(64);
            for _ in 0..batch {
                sender.inject_outbound_ip(pkt.clone());
            }
            for _ in 0..batch {
                assert_eq!(
                    receiver.recv_delivered_ip().await.as_deref(),
                    Some(pkt.as_slice())
                );
            }
        }
    })
    .await
    .expect("packet loss in steady-state transfer");
    let seconds = start.elapsed().as_secs_f64();
    let forwarded = mesh.relayed_data.load(Relaxed) - before;
    assert_eq!(forwarded, if relay { PACKETS as u64 } else { 0 });
    let label = if relay {
        "MockTUN through one relay"
    } else {
        "MockTUN direct"
    };
    println!(
        "{label}: {:.2} Gbit/s, {:.0} delivered packets/s, {:.0} relay packets/s",
        (PACKETS * pkt.len() * 8) as f64 / seconds / 1e9,
        PACKETS as f64 / seconds,
        forwarded as f64 / seconds
    );
    mesh.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "run with --release --ignored --nocapture"]
async fn mock_tun_throughput() {
    measure_tun(false).await;
    measure_tun(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "run with --release --ignored --nocapture"]
async fn steady_state_gossip_50_nodes() {
    let mesh = Mesh::new(50, true, false).await;
    let duration = Duration::from_secs(60);
    tokio::time::sleep(Duration::from_secs(30)).await;
    for node in &mesh.nodes {
        assert_eq!(node.mesh_summary(None).await.nodes.len(), 50);
    }
    let before = mesh
        .control_bytes
        .each_ref()
        .map(|counter| counter.load(Relaxed));
    tokio::time::sleep(duration).await;
    let after = mesh
        .control_bytes
        .each_ref()
        .map(|counter| counter.load(Relaxed));
    let deltas = std::array::from_fn::<_, 5, _>(|i| after[i] - before[i]);
    let bytes = deltas.iter().sum::<u64>();
    println!(
        "50-node star: {bytes} control wire bytes / {}s ({:.0} bytes/s)",
        duration.as_secs(),
        bytes as f64 / duration.as_secs_f64()
    );
    println!("bytes by type [Gossip, Digest, Fetch, NodeInfo, NatReport]: {deltas:?}");
    mesh.stop().await;
}
