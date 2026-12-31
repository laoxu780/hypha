use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hypha_client::send_control_request;
use hypha_node::{
    build_test_ipv4_packet, encode_cert_b64, perform_join, BootstrapPeerConfig, HyphaNode,
    MockTunDevice, NodeConfig, NodeOptions, TunDevice, DEFAULT_CIDR,
};
use hypha_protocol::{ControlRequest, ControlResponse, ExitNodeState, InviteToken, NatType};
use hypha_transport::{NatBehavior, SimNetwork, Transport};
use tokio::net::UdpSocket;

async fn wait_until<F, Fut>(timeout: Duration, mut cond: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if cond().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    false
}

async fn await_ip_delivery(
    outgoing: &hypha_node::MockTunHandle,
    incoming: &hypha_node::MockTunHandle,
    packet: &[u8],
) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            // A newly learned control-plane route may precede the data-plane snapshot.
            outgoing.inject_outbound_ip(packet.to_vec());
            if let Ok(received) =
                tokio::time::timeout(Duration::from_millis(300), incoming.recv_delivered_ip()).await
            {
                let received = received.expect("destination mock TUN closed");
                if received == packet {
                    return received;
                }
            }
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "timed out waiting for the expected packet: {}",
            String::from_utf8_lossy(packet.get(20..).unwrap_or_default())
        )
    })
}

fn relay_test_options() -> NodeOptions {
    NodeOptions {
        // Leave time for signed gossip and Noise on slower debug builds.
        gossip_interval: Duration::from_millis(500),
        ping_interval: Duration::from_millis(300),
        stale_link_timeout: Duration::from_secs(4),
        // These topologies deliberately block direct connectivity.
        punch_cooldown: NodeOptions::default().punch_cooldown,
        ..NodeOptions::fast_for_tests()
    }
}

fn init_test_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
}

#[tokio::test]
async fn local_mesh_address_is_delivered_without_a_peer_route() {
    let network = SimNetwork::new();
    let address = "203.0.113.20:51820".parse().unwrap();
    let transport = network.add_node(address, NatBehavior::Public);
    let config = NodeConfig::init_network(
        "testmesh".into(),
        "desktop".into(),
        "10.66.0.0/24".into(),
        address,
        Vec::new(),
        false,
        None,
    )
    .unwrap();
    let local_ip = config.cert().unwrap().virtual_ip;
    let (tun, os) = MockTunDevice::pair(1380);
    let node = HyphaNode::new(config, transport, Some(tun), NodeOptions::fast_for_tests())
        .unwrap()
        .spawn()
        .await
        .unwrap();

    let packet = build_test_ipv4_packet(local_ip, local_ip, b"local TUN delivery");
    for paused in [false, true] {
        node.set_paused(paused).await;
        os.inject_outbound_ip(packet.clone());
        let delivered = tokio::time::timeout(Duration::from_secs(1), os.recv_delivered_ip())
            .await
            .unwrap();
        assert_eq!(delivered.as_deref(), Some(packet.as_slice()));
    }
    let results = node.ping_peer("desktop.hypha", 2).await.unwrap();
    assert_eq!(results.len(), 2);
    for result in results {
        assert_eq!(result.target_ip, local_ip);
        assert_eq!(result.rtt_ms, Some(0.));
        assert_eq!(result.path, ["desktop"]);
        assert!(!result.via_relay);
    }
    assert_eq!(
        node.ping_peer(&local_ip.to_string(), 1)
            .await
            .unwrap()
            .len(),
        1
    );

    node.shutdown();
    node.wait_stopped().await.unwrap();
}

#[tokio::test]
async fn gossip_acl_survives_switch_and_legacy_migration_between_independent_cas() {
    use hypha_protocol::{AclAction, AclMode, AclPolicy, SignedAclPolicy};

    let scratch = tempfile::tempdir().unwrap();
    let path = scratch.path().join("node.toml");
    let legacy = scratch.path().join("acl.bin");
    let socket = scratch.path().join("hypha.sock");
    let network = SimNetwork::new();
    let old_addr = "203.0.113.111:51820".parse().unwrap();
    let new_addr = "203.0.113.112:51820".parse().unwrap();
    let old_device = "198.51.100.111:51820".parse().unwrap();
    let new_device = "198.51.100.112:51820".parse().unwrap();
    let device = |address| network.add_node(address, NatBehavior::Public);
    let options = || NodeOptions {
        config_path: Some(path.clone()),
        ..NodeOptions::fast_for_tests()
    };
    let config = |name: &str, addr| {
        NodeConfig::init_network(
            name.into(),
            "seed".into(),
            DEFAULT_CIDR.into(),
            addr,
            vec![addr],
            true,
            None,
        )
        .unwrap()
    };
    let sign = |cfg: &NodeConfig, seq| {
        let mut signed = SignedAclPolicy {
            seq,
            issued_at: 0,
            mode: AclMode::Enforce,
            policy: AclPolicy {
                default_action: AclAction::Deny,
                groups: Default::default(),
                rules: vec![],
            },
            ca_signature: vec![],
        };
        hypha_crypto::sign_acl_policy(&cfg.ca_secret().unwrap().unwrap(), &mut signed);
        signed
    };
    let old_transport = device(old_addr);
    let new_transport = device(new_addr);
    let old = config("old", old_addr);
    let new = config("new", new_addr);
    let old_path = scratch
        .path()
        .join(format!("acl.{}.bin", hex::encode(old.ca_pub().unwrap())));
    let new_path = scratch
        .path()
        .join(format!("acl.{}.bin", hex::encode(new.ca_pub().unwrap())));
    let old_policy = sign(&old, 7);
    std::fs::write(&legacy, bincode::serialize(&old_policy).unwrap()).unwrap();
    let old_seed = HyphaNode::new(
        old.clone(),
        old_transport,
        None,
        NodeOptions::fast_for_tests(),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let new_seed = HyphaNode::new(
        new.clone(),
        new_transport,
        None,
        NodeOptions::fast_for_tests(),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let (old_invite, _) = old_seed
        .create_invite("desktop".into(), None, false, 600)
        .await
        .unwrap();
    let (new_invite, _) = new_seed
        .create_invite("desktop".into(), None, false, 600)
        .await
        .unwrap();
    let mut old_config = perform_join(&old_invite, old_device, device(old_device), None)
        .await
        .unwrap();
    let mut new_config = perform_join(&new_invite, new_device, device(new_device), None)
        .await
        .unwrap();
    old_config.control_socket = Some(socket.clone());
    new_config.control_socket = Some(socket.clone());

    // The candidate starts first and cannot claim the legacy file signed by the old CA.
    new_config.save(&path).unwrap();
    let node = HyphaNode::new(new_config.clone(), device(new_device), None, options())
        .unwrap()
        .spawn()
        .await
        .unwrap();
    assert_eq!(node.acl_status().seq, None);
    assert!(!new_path.exists());
    node.shutdown();
    node.wait_stopped().await.unwrap();

    old_config.save(&path).unwrap();
    let node = HyphaNode::new(old_config.clone(), device(old_device), None, options())
        .unwrap()
        .spawn()
        .await
        .unwrap();
    assert_eq!(node.acl_status().seq, Some(7));
    assert!(old_path.is_file());
    assert_eq!(
        std::fs::read(&legacy).unwrap(),
        bincode::serialize(&old_policy).unwrap()
    );
    old_seed.apply_acl_policy(sign(&old, 19)).await.unwrap();
    assert!(
        wait_until(Duration::from_secs(5), || async {
            node.acl_status().seq == Some(19)
        })
        .await
    );
    node.shutdown();
    node.wait_stopped().await.unwrap();

    for seq in [3, 44] {
        new_config.save(&path).unwrap();
        let node = HyphaNode::new(new_config.clone(), device(new_device), None, options())
            .unwrap()
            .spawn()
            .await
            .unwrap();
        let seed_id = new_seed.local_id().await;
        assert!(
            wait_until(Duration::from_secs(10), || async {
                node.route_to(seed_id)
                    .await
                    .is_some_and(|route| route.next_hop.is_direct())
            })
            .await,
            "the joined node should reconnect to its relay before updating ACL"
        );
        new_seed.apply_acl_policy(sign(&new, seq)).await.unwrap();
        assert!(
            wait_until(Duration::from_secs(10), || async {
                node.acl_status().seq == Some(seq)
            })
            .await
        );
        assert!(new_path.is_file());
        node.shutdown();
        node.wait_stopped().await.unwrap();

        old_config.save(&path).unwrap();
        let node = HyphaNode::new(old_config.clone(), device(old_device), None, options())
            .unwrap()
            .spawn()
            .await
            .unwrap();
        let response = send_control_request(&socket, &ControlRequest::AclStatus)
            .await
            .unwrap();
        assert!(
            matches!(response, ControlResponse::AclStatus { seq: Some(19), mode: Some(ref mode), .. } if mode == "enforce")
        );
        node.shutdown();
        node.wait_stopped().await.unwrap();
    }
    for seed in [old_seed, new_seed] {
        seed.shutdown();
        seed.wait_stopped().await.unwrap();
    }
}

/// Tests full zero-config onboarding (`init` -> `invite` -> `join`), Gossip discovery,
/// and end-to-end Noise-encrypted multi-hop IPv4 tunneling when direct connectivity is blocked.
#[tokio::test]
async fn test_invite_join_and_e2ee_multihop_tunnel() {
    init_test_tracing();
    let net = SimNetwork::new();
    let relay_addr: SocketAddr = "203.0.113.10:51820".parse().unwrap();
    let alice_addr: SocketAddr = "198.51.100.11:40001".parse().unwrap();
    let bob_addr: SocketAddr = "198.51.100.12:40002".parse().unwrap();

    // Two simulated public STUN servers reflect the same translated address for Alice.
    let stun_servers = ["1.1.1.1:3478", "8.8.8.8:3478"];
    let stun_tasks = stun_servers.map(|addr| {
        let stun = net.add_node(addr.parse().unwrap(), NatBehavior::Public);
        tokio::spawn(async move {
            let mut request = [0; 20];
            let (_, from) = stun.recv_from(&mut request).await.unwrap();
            assert_eq!(from, alice_addr);
            let mut response = request.to_vec();
            response[0..4].copy_from_slice(&[1, 1, 0, 12]);
            response.extend_from_slice(&[0, 1, 0, 8, 0, 1, 0x9c, 0x41, 9, 9, 9, 9]);
            stun.send_to(&response, from).await.unwrap();
        })
    });

    // Direct link between Alice and Bob is completely blocked -> MUST relay via `relay`
    net.set_link_blocked(alice_addr, bob_addr, true);

    let relay_tr: Arc<dyn Transport> = net.add_node(relay_addr, NatBehavior::Public);
    let control = tempfile::tempdir().unwrap();
    let socket = control.path().join("hypha.sock");
    let relay_cfg = NodeConfig::init_network(
        "testmesh".into(),
        "relay".into(),
        DEFAULT_CIDR.into(),
        relay_addr,
        vec![relay_addr],
        true,
        Some(socket.clone()),
    )
    .unwrap();
    let ca_secret = relay_cfg.ca_secret().unwrap().unwrap();
    let relay_node = HyphaNode::new(relay_cfg, relay_tr, None, NodeOptions::fast_for_tests())
        .unwrap()
        .spawn()
        .await
        .unwrap();

    // 1. Invite Alice and onboard via encrypted JoinRequest/JoinResponse
    let (alice_tok, alice_ip) = relay_node
        .create_invite("alice".into(), None, false, 600)
        .await
        .unwrap();
    let alice_tok_str = alice_tok.to_token_string().unwrap();
    let parsed_alice_tok = InviteToken::from_token_string(&alice_tok_str).unwrap();

    let alice_tr: Arc<dyn Transport> = net.add_node(alice_addr, NatBehavior::AddressRestrictedNat);
    let mut alice_cfg = perform_join(&parsed_alice_tok, alice_addr, alice_tr.clone(), None)
        .await
        .unwrap();
    assert_eq!(alice_cfg.cert().unwrap().virtual_ip, alice_ip);
    alice_cfg.stun_servers = stun_servers.map(str::to_owned).into();

    let (alice_tun, alice_tun_handle) = MockTunDevice::pair(1380);
    let alice_node = HyphaNode::new(
        alice_cfg,
        alice_tr,
        Some(alice_tun as Arc<dyn TunDevice>),
        NodeOptions {
            enable_stun: true,
            ..NodeOptions::fast_for_tests()
        },
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();

    // 2. Invite Bob and onboard via Join handshake
    let (bob_tok, bob_ip) = relay_node
        .create_invite("bob".into(), None, false, 600)
        .await
        .unwrap();
    let bob_tr: Arc<dyn Transport> = net.add_node(bob_addr, NatBehavior::AddressRestrictedNat);
    let bob_cfg = perform_join(&bob_tok, bob_addr, bob_tr.clone(), None)
        .await
        .unwrap();
    assert_eq!(bob_cfg.cert().unwrap().virtual_ip, bob_ip);
    assert_ne!(alice_ip, bob_ip);

    let (bob_tun, bob_tun_handle) = MockTunDevice::pair(1380);
    let bob_node = HyphaNode::new(
        bob_cfg.clone(),
        bob_tr,
        Some(bob_tun as Arc<dyn TunDevice>),
        NodeOptions::fast_for_tests(),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();

    let alice_id = alice_node.local_id().await;
    let bob_id = bob_node.local_id().await;
    let relay_id = relay_node.local_id().await;

    assert!(
        wait_until(Duration::from_secs(3), || async {
            let snap = bob_node.mesh_summary(None).await;
            snap.nodes
                .iter()
                .any(|node| node.id == alice_id && node.nat_type == NatType::EndpointIndependent)
        })
        .await,
        "Bob should learn Alice's measured NAT type via the relay"
    );
    let expected = env!("CARGO_PKG_VERSION");
    for node in [&alice_node, &relay_node, &bob_node] {
        assert!(
            wait_until(Duration::from_secs(4), || async {
                let ControlResponse::Status {
                    peers,
                    software_version,
                    platform,
                    ..
                } = node.status().await
                else {
                    return false;
                };
                let mesh = node.mesh_summary(None).await;
                software_version.as_deref() == Some(expected)
                    && platform.is_some()
                    && peers.len() == 2
                    && peers.iter().all(|p| {
                        p.software_version.as_deref() == Some(expected) && p.platform.is_some()
                    })
                    && mesh.nodes.len() == 3
                    && mesh.nodes.iter().all(|n| {
                        n.software_version.as_deref() == Some(expected) && n.platform.is_some()
                    })
            })
            .await,
            "all peers must learn signed metadata, including over relayed paths"
        );
    }
    for task in stun_tasks {
        task.await.unwrap();
    }

    // Wait for Gossip + Dijkstra to compute Alice -> Relay -> Bob route
    let converged = wait_until(Duration::from_secs(3), || async {
        let r_ab = alice_node.route_to(bob_id).await;
        let r_ba = bob_node.route_to(alice_id).await;
        matches!((r_ab, r_ba), (Some(ab), Some(ba)) if !ab.next_hop.is_direct() && !ba.next_hop.is_direct())
    })
    .await;
    assert!(
        converged,
        "Alice and Bob should converge to multi-hop routes via relay"
    );

    let route_ab = alice_node.route_to(bob_id).await.unwrap();
    assert_eq!(route_ab.path, vec![alice_id, relay_id, bob_id]);

    // 3. Inject an IPv4 packet on Alice's TUN destined for Bob -> Noise IK handshake + E2EE relay!
    let msg_ab = build_test_ipv4_packet(alice_ip, bob_ip, b"hello bob over hypha mesh!");
    alice_tun_handle.inject_outbound_ip(msg_ab.clone());

    let received_at_bob =
        tokio::time::timeout(Duration::from_secs(2), bob_tun_handle.recv_delivered_ip())
            .await
            .expect("timed out waiting for packet at bob")
            .expect("bob tun closed");
    assert_eq!(received_at_bob, msg_ab);

    // 4. Send reply from Bob back to Alice
    let msg_ba = build_test_ipv4_packet(bob_ip, alice_ip, b"loud and clear alice!");
    bob_tun_handle.inject_outbound_ip(msg_ba.clone());

    let received_at_alice =
        tokio::time::timeout(Duration::from_secs(2), alice_tun_handle.recv_delivered_ip())
            .await
            .expect("timed out waiting for reply at alice")
            .expect("alice tun closed");
    assert_eq!(received_at_alice, msg_ba);

    let alice_snapshot = alice_node.mesh_summary(None).await;
    let bob_from_alice = alice_snapshot
        .nodes
        .iter()
        .find(|node| node.id == bob_id)
        .unwrap();
    assert_eq!(bob_from_alice.rx_bytes, msg_ba.len() as u64);
    assert_eq!(bob_from_alice.tx_bytes, msg_ab.len() as u64);

    // Ask the relay over local IPC to execute a real ping from Alice to Bob.
    let ControlResponse::RemotePing {
        from,
        to,
        results: remote_res,
    } = send_control_request(
        &socket,
        &ControlRequest::RemotePing {
            from: "alice".into(),
            to: bob_ip.to_string(),
            count: 2,
        },
    )
    .await
    .expect("remote ping alice -> bob should succeed")
    else {
        panic!("expected RemotePing")
    };
    assert_eq!(from, "alice");
    assert_eq!(to, bob_ip.to_string());
    assert_eq!(remote_res.len(), 2);
    assert!(remote_res[0].rtt_ms.is_some());
    assert!(remote_res[0].via_relay);
    assert_eq!(remote_res[0].path, vec!["alice", "relay", "bob"]);

    let ControlResponse::MeshSnapshot(snap) = send_control_request(
        &socket,
        &ControlRequest::MeshSnapshot {
            from: Some(alice_ip.to_string()),
        },
    )
    .await
    .unwrap() else {
        panic!("expected MeshSnapshot")
    };
    assert_eq!(snap.view_name, "alice");
    assert_eq!(snap.local_name, "relay");
    assert!(snap.can_invite);
    assert!(snap.matrix.is_empty());
    assert_eq!(snap.nodes.len(), 3);
    assert_eq!((snap.total_rx_bytes, snap.total_tx_bytes), (0, 0));
    assert!(snap
        .nodes
        .iter()
        .any(|node| node.is_relay && node.capabilities.iter().any(|tag| tag == "Relay")));
    assert!(snap
        .edges
        .iter()
        .any(|edge| edge.direct && [edge.from_id, edge.to_id].contains(&alice_id)));
    let route = snap
        .routes
        .iter()
        .find(|route| route.dst_ip == bob_ip)
        .unwrap();
    assert_eq!(route.path, vec!["alice", "relay", "bob"]);
    assert!(matches!(
        send_control_request(
            &socket,
            &ControlRequest::MeshSnapshot {
                from: Some("missing".into())
            }
        )
        .await
        .unwrap(),
        ControlResponse::Error { .. }
    ));

    let ControlResponse::MeshMatrix(matrix) =
        send_control_request(&socket, &ControlRequest::MeshMatrix)
            .await
            .unwrap()
    else {
        panic!("expected MeshMatrix")
    };
    assert_eq!(matrix.nodes.len(), 3);
    assert!(matrix
        .nodes
        .iter()
        .any(|node| { node.id == alice_id && node.nat_type == NatType::EndpointIndependent }));
    assert_eq!(matrix.matrix.len(), 9);
    assert_eq!(
        matrix
            .matrix
            .iter()
            .filter(|cell| cell.from_id == cell.to_id && cell.rtt_ms == Some(0))
            .count(),
        3
    );
    let cell_ab = matrix
        .matrix
        .iter()
        .find(|c| c.from_name == "alice" && c.to_name == "bob")
        .expect("alice->bob cell");
    assert!(cell_ab.online && !cell_ab.direct);
    assert_eq!(cell_ab.path, vec!["alice", "relay", "bob"]);

    // Bob restarts while Alice still sends using the old session.
    bob_node.shutdown();
    bob_node.wait_stopped().await.unwrap();
    let (bob_tun, bob_tun_handle) = MockTunDevice::pair(1380);
    let bob_node = HyphaNode::new(
        bob_cfg,
        net.add_node(bob_addr, NatBehavior::AddressRestrictedNat),
        Some(bob_tun),
        NodeOptions::fast_for_tests(),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    assert!(
        wait_until(Duration::from_secs(3), || async {
            bob_node.route_to(alice_id).await.is_some()
        })
        .await
    );
    assert!(
        wait_until(Duration::from_secs(3), || async {
            alice_tun_handle.inject_outbound_ip(msg_ab.clone());
            tokio::time::timeout(
                Duration::from_millis(100),
                bob_tun_handle.recv_delivered_ip(),
            )
            .await
            .ok()
            .flatten()
            .as_ref()
                == Some(&msg_ab)
        })
        .await,
        "the restarted peer should recover the existing data route"
    );
    bob_tun_handle.inject_outbound_ip(msg_ba.clone());
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), alice_tun_handle.recv_delivered_ip())
            .await
            .unwrap(),
        Some(msg_ba)
    );

    // Verify CA-signed CRL eviction propagates across Gossip and kicks Bob out of Alice's mesh.
    let mut crl = hypha_protocol::RevocationList {
        seq: 1,
        revoked_ids: vec![bob_id],
        updated_at: 1_700_000_000,
        ca_signature: Vec::new(),
    };
    hypha_crypto::sign_crl(&ca_secret, &mut crl);
    assert!(relay_node.apply_crl(crl).await);

    let bob_evicted = wait_until(Duration::from_secs(2), || async {
        relay_node.route_to(bob_id).await.is_none() && alice_node.route_to(bob_id).await.is_none()
    })
    .await;
    assert!(
        bob_evicted,
        "CA-signed CRL should propagate via Gossip and evict Bob from Alice and Relay"
    );

    alice_node.shutdown();
    bob_node.shutdown();
    relay_node.shutdown();
}

/// Tests Tailscale-style "Relay-first, Upgrade-to-Direct" across two NAT firewalls:
/// Alice and Bob are both behind Address-Restricted NATs (unsolicited packets dropped).
/// They connect via a public relay, exchange candidates via PunchCoord, punch UDP holes,
/// upgrade to Direct P2P, and continue communicating even after the relay crashes!
#[tokio::test]
async fn test_nat_hole_punching_upgrade_from_relay_to_direct() {
    let net = SimNetwork::new();
    let relay_addr: SocketAddr = "203.0.113.20:51820".parse().unwrap();
    let alice_addr: SocketAddr = "198.51.100.21:41001".parse().unwrap();
    let bob_addr: SocketAddr = "198.51.100.22:41002".parse().unwrap();

    let relay_tr: Arc<dyn Transport> = net.add_node(relay_addr, NatBehavior::Public);
    let relay_cfg = NodeConfig::init_network(
        "natmesh".into(),
        "relay".into(),
        DEFAULT_CIDR.into(),
        relay_addr,
        vec![relay_addr],
        true,
        None,
    )
    .unwrap();
    let relay_node = HyphaNode::new(relay_cfg, relay_tr, None, NodeOptions::fast_for_tests())
        .unwrap()
        .spawn()
        .await
        .unwrap();

    let (alice_tok, alice_ip) = relay_node
        .create_invite("alice".into(), None, false, 600)
        .await
        .unwrap();
    let alice_tr: Arc<dyn Transport> = net.add_node(alice_addr, NatBehavior::AddressRestrictedNat);
    let alice_cfg = perform_join(&alice_tok, alice_addr, alice_tr.clone(), None)
        .await
        .unwrap();
    let (alice_tun, alice_tun_handle) = MockTunDevice::pair(1380);
    let alice_node = HyphaNode::new(
        alice_cfg,
        alice_tr,
        Some(alice_tun as Arc<dyn TunDevice>),
        NodeOptions::fast_for_tests(),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();

    let (bob_tok, bob_ip) = relay_node
        .create_invite("bob".into(), None, false, 600)
        .await
        .unwrap();
    let bob_tr: Arc<dyn Transport> = net.add_node(bob_addr, NatBehavior::AddressRestrictedNat);
    let bob_cfg = perform_join(&bob_tok, bob_addr, bob_tr.clone(), None)
        .await
        .unwrap();
    let (bob_tun, bob_tun_handle) = MockTunDevice::pair(1380);
    let bob_node = HyphaNode::new(
        bob_cfg,
        bob_tr,
        Some(bob_tun as Arc<dyn TunDevice>),
        NodeOptions::fast_for_tests(),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();

    let alice_id = alice_node.local_id().await;
    let bob_id = bob_node.local_id().await;

    // Wait for automatic background hole-punching to upgrade BOTH sides to Direct P2P!
    let punched_direct = wait_until(Duration::from_secs(4), || async {
        let ab = alice_node.route_to(bob_id).await;
        let ba = bob_node.route_to(alice_id).await;
        matches!((ab, ba), (Some(r1), Some(r2)) if r1.next_hop.is_direct() && r2.next_hop.is_direct())
    })
    .await;
    assert!(
        punched_direct,
        "NATed peers should automatically punch UDP holes and upgrade from Relay to Direct P2P"
    );

    // Crash the relay node completely — Alice and Bob must still exchange E2EE IP packets directly!
    net.set_node_offline(relay_addr, true);

    let direct_pkt = build_test_ipv4_packet(alice_ip, bob_ip, b"direct p2p after relay crash!");
    assert_eq!(
        await_ip_delivery(&alice_tun_handle, &bob_tun_handle, &direct_pkt).await,
        direct_pkt
    );

    alice_node.shutdown();
    bob_node.shutdown();
    relay_node.shutdown();
}

/// Tests tinc-style self-healing mesh failover:
/// Diamond topology `alice <-> relay1 (5ms) <-> bob` and `alice <-> relay2 (25ms) <-> bob`.
/// When `relay1` crashes, Dijkstra automatically reroutes traffic through `relay2`.
#[tokio::test]
async fn test_self_healing_failover_when_primary_relay_dies() {
    let net = SimNetwork::new();
    let r1_addr: SocketAddr = "203.0.113.31:51820".parse().unwrap();
    let r2_addr: SocketAddr = "203.0.113.32:51820".parse().unwrap();
    let alice_addr: SocketAddr = "198.51.100.33:42001".parse().unwrap();
    let bob_addr: SocketAddr = "198.51.100.34:42002".parse().unwrap();

    // Keep the topology a diamond so each relay reaches the endpoints directly.
    net.set_link_blocked(alice_addr, bob_addr, true);
    net.set_link_blocked(r1_addr, r2_addr, true);
    net.set_link_latency(alice_addr, r1_addr, Duration::from_millis(3));
    net.set_link_latency(bob_addr, r1_addr, Duration::from_millis(3));
    net.set_link_latency(alice_addr, r2_addr, Duration::from_millis(25));
    net.set_link_latency(bob_addr, r2_addr, Duration::from_millis(25));

    let r1_cfg = NodeConfig::init_network(
        "failover".into(),
        "relay1".into(),
        DEFAULT_CIDR.into(),
        r1_addr,
        vec![r1_addr],
        true,
        None,
    )
    .unwrap();
    let ca_sec = r1_cfg.ca_secret().unwrap().unwrap();
    let ca_pub = r1_cfg.ca_pub().unwrap();
    let r1_cert = r1_cfg.cert().unwrap();
    let r1_bp = BootstrapPeerConfig {
        cert_b64: encode_cert_b64(&r1_cert).unwrap(),
        endpoints: vec![r1_addr],
    };

    let r2_cfg = NodeConfig::create_signed_peer(hypha_config::SignedPeerParams {
        network_name: "failover".into(),
        cidr: DEFAULT_CIDR.into(),
        ca_secret: &ca_sec,
        ca_pub: &ca_pub,
        node_name: "relay2".into(),
        virtual_ip: "100.64.0.2".parse().unwrap(),
        listen_addr: r2_addr,
        public_endpoints: vec![r2_addr],
        is_relay: true,
        bootstrap_peers: vec![r1_bp.clone()],
    })
    .unwrap();
    let r2_cert = r2_cfg.cert().unwrap();
    let r2_bp = BootstrapPeerConfig {
        cert_b64: encode_cert_b64(&r2_cert).unwrap(),
        endpoints: vec![r2_addr],
    };

    let alice_ip = "100.64.0.3".parse().unwrap();
    let bob_ip = "100.64.0.4".parse().unwrap();

    let alice_cfg = NodeConfig::create_signed_peer(hypha_config::SignedPeerParams {
        network_name: "failover".into(),
        cidr: DEFAULT_CIDR.into(),
        ca_secret: &ca_sec,
        ca_pub: &ca_pub,
        node_name: "alice".into(),
        virtual_ip: alice_ip,
        listen_addr: alice_addr,
        public_endpoints: vec![],
        is_relay: false,
        bootstrap_peers: vec![r1_bp.clone(), r2_bp.clone()],
    })
    .unwrap();

    let bob_cfg = NodeConfig::create_signed_peer(hypha_config::SignedPeerParams {
        network_name: "failover".into(),
        cidr: DEFAULT_CIDR.into(),
        ca_secret: &ca_sec,
        ca_pub: &ca_pub,
        node_name: "bob".into(),
        virtual_ip: bob_ip,
        listen_addr: bob_addr,
        public_endpoints: vec![],
        is_relay: false,
        bootstrap_peers: vec![r1_bp, r2_bp],
    })
    .unwrap();

    let r1_node = HyphaNode::new(
        r1_cfg,
        net.add_node(r1_addr, NatBehavior::Public),
        None,
        relay_test_options(),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let r2_node = HyphaNode::new(
        r2_cfg,
        net.add_node(r2_addr, NatBehavior::Public),
        None,
        relay_test_options(),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();

    let (alice_tun, alice_tun_handle) = MockTunDevice::pair(1380);
    let alice_node = HyphaNode::new(
        alice_cfg,
        net.add_node(alice_addr, NatBehavior::AddressRestrictedNat),
        Some(alice_tun as Arc<dyn TunDevice>),
        relay_test_options(),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();

    let (bob_tun, bob_tun_handle) = MockTunDevice::pair(1380);
    let bob_node = HyphaNode::new(
        bob_cfg,
        net.add_node(bob_addr, NatBehavior::AddressRestrictedNat),
        Some(bob_tun as Arc<dyn TunDevice>),
        relay_test_options(),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();

    let r1_id = r1_node.local_id().await;
    let r2_id = r2_node.local_id().await;
    let bob_id = bob_node.local_id().await;

    assert!(
        wait_until(Duration::from_secs(10), || async {
            r2_node
                .route_to(bob_id)
                .await
                .is_some_and(|route| route.next_hop.is_direct())
        })
        .await,
        "the backup relay should establish its direct path before the primary relay is stopped"
    );

    // Wait for Alice to select the faster relay1 path
    let using_r1 = wait_until(Duration::from_secs(8), || async {
        matches!(
            alice_node.route_to(bob_id).await,
            Some(r) if r.next_hop.next_peer_id() == r1_id
        )
    })
    .await;
    assert!(using_r1, "Alice should pick faster relay1 initially");

    // Verify packet delivery after the route is published to the TUN data plane.
    let pkt1 = build_test_ipv4_packet(alice_ip, bob_ip, b"via relay1");
    assert_eq!(
        await_ip_delivery(&alice_tun_handle, &bob_tun_handle, &pkt1).await,
        pkt1
    );

    // Now kill relay1!
    net.set_node_offline(r1_addr, true);

    // Wait for stale-link pruning + Dijkstra automatic failover on both Alice and Relay2
    let failed_over = wait_until(Duration::from_secs(10), || async {
        let alice_via_r2 = matches!(
            alice_node.route_to(bob_id).await,
            Some(r) if r.next_hop.next_peer_id() == r2_id
        );
        let r2_direct_bob = matches!(
            r2_node.route_to(bob_id).await,
            Some(r) if r.next_hop.is_direct()
        );
        alice_via_r2 && r2_direct_bob
    })
    .await;
    assert!(
        failed_over,
        "Alice should automatically fail over to relay2 when relay1 dies"
    );

    // Verify E2EE packet delivery continues over relay2 after the route changes.
    let pkt2 = build_test_ipv4_packet(alice_ip, bob_ip, b"seamlessly healed via relay2!");
    assert_eq!(
        await_ip_delivery(&alice_tun_handle, &bob_tun_handle, &pkt2).await,
        pkt2
    );

    alice_node.shutdown();
    bob_node.shutdown();
    r1_node.shutdown();
    r2_node.shutdown();
}

/// Tests built-in MagicDNS (`<node>.hypha`) resolution over live UDP DNS queries.
#[tokio::test]
async fn test_magic_dns_resolution() {
    let net = SimNetwork::new();
    let alpha_addr: SocketAddr = "203.0.113.50:51820".parse().unwrap();
    let alpha_tr: Arc<dyn Transport> = net.add_node(alpha_addr, NatBehavior::Public);

    let mut alpha_cfg = NodeConfig::init_network(
        "dnsmesh".into(),
        "alpha".into(),
        DEFAULT_CIDR.into(),
        alpha_addr,
        vec![alpha_addr],
        true,
        None,
    )
    .unwrap();
    alpha_cfg.dns_domain = "home.lan".into();
    alpha_cfg
        .dns_records
        .insert("router".into(), "192.168.16.1".parse().unwrap());
    let expected_ip = alpha_cfg.cert().unwrap().virtual_ip;

    // Reserve a free localhost UDP port for MagicDNS
    let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_addr = probe.local_addr().unwrap();
    drop(probe);

    let mut opts = NodeOptions::fast_for_tests();
    opts.dns_listen = Some(dns_addr);

    let alpha_node = HyphaNode::new(alpha_cfg, alpha_tr, None, opts)
        .unwrap()
        .spawn()
        .await
        .unwrap();

    // Give DNS listener a moment to bind
    tokio::time::sleep(Duration::from_millis(50)).await;

    let build_query = |labels: &[&[u8]], qtype: u16| {
        let mut q = vec![
            0xAB, 0xCD, // ID
            0x01, 0x00, // Standard query
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for lbl in labels {
            q.push(lbl.len() as u8);
            q.extend_from_slice(lbl);
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        q
    };

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut resp = [0u8; 512];

    // 1. Custom domain mesh node lookup: `alpha.home.lan` (A)
    let q1 = build_query(&[b"alpha", b"home", b"lan"], 1);
    client.send_to(&q1, dns_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut resp))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&resp[0..2], &[0xAB, 0xCD]);
    assert_eq!(resp[3] & 0x0F, 0); // NOERROR
    assert_eq!(&resp[n - 4..n], &expected_ip.octets());

    // 2. Custom static LAN record lookup: `router.home.lan` -> 192.168.16.1
    let q2 = build_query(&[b"router", b"home", b"lan"], 1);
    client.send_to(&q2, dns_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut resp))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp[3] & 0x0F, 0);
    assert_eq!(&resp[n - 4..n], &[192, 168, 16, 1]);

    // 3. AAAA query for existing node must return NOERROR + 0 answers (RFC 4074)
    let q3 = build_query(&[b"alpha", b"home", b"lan"], 28);
    client.send_to(&q3, dns_addr).await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut resp))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp[3] & 0x0F, 0); // NOERROR (NOT NXDOMAIN!)
    assert_eq!(&resp[6..8], &[0, 0]); // ANCOUNT=0

    alpha_node.shutdown();
}

/// Regression test for asymmetric / symmetric NAT:
/// `win -> mac` direct UDP passes one-way, while `mac -> win` direct UDP is dropped.
/// Neither peer must falsely promote the broken one-way path to `Direct`; both must
/// stay on the `relay` path and exchange end-to-end encrypted IPv4 packets reliably.
#[tokio::test]
async fn test_asymmetric_one_way_nat_stays_on_relay() {
    let net = SimNetwork::new();
    let relay_addr: SocketAddr = "203.0.113.60:51820".parse().unwrap();
    let mac_addr: SocketAddr = "198.51.100.61:45001".parse().unwrap();
    let win_addr: SocketAddr = "198.51.100.62:45002".parse().unwrap();

    // Asymmetric NAT: win -> mac passes directly, mac -> win is dropped!
    net.set_one_way_blocked(mac_addr, win_addr, true);

    let relay_cfg = NodeConfig::init_network(
        "asym".into(),
        "relay".into(),
        DEFAULT_CIDR.into(),
        relay_addr,
        vec![relay_addr],
        true,
        None,
    )
    .unwrap();
    let relay_node = HyphaNode::new(
        relay_cfg,
        net.add_node(relay_addr, NatBehavior::Public),
        None,
        NodeOptions::fast_for_tests(),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();

    let (mac_tok, mac_ip) = relay_node
        .create_invite("mac".into(), None, false, 600)
        .await
        .unwrap();
    let mac_tr: Arc<dyn Transport> = net.add_node(mac_addr, NatBehavior::Public);
    let mac_cfg = perform_join(&mac_tok, mac_addr, mac_tr.clone(), None)
        .await
        .unwrap();
    let (mac_tun, mac_tun_handle) = MockTunDevice::pair(1380);
    let mac_node = HyphaNode::new(
        mac_cfg,
        mac_tr,
        Some(mac_tun as Arc<dyn TunDevice>),
        NodeOptions::fast_for_tests(),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();

    let (win_tok, win_ip) = relay_node
        .create_invite("win".into(), None, false, 600)
        .await
        .unwrap();
    let win_tr: Arc<dyn Transport> = net.add_node(win_addr, NatBehavior::AddressRestrictedNat);
    let win_cfg = perform_join(&win_tok, win_addr, win_tr.clone(), None)
        .await
        .unwrap();
    let (win_tun, win_tun_handle) = MockTunDevice::pair(1380);
    let win_node = HyphaNode::new(
        win_cfg,
        win_tr,
        Some(win_tun as Arc<dyn TunDevice>),
        NodeOptions::fast_for_tests(),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();

    let mac_id = mac_node.local_id().await;
    let win_id = win_node.local_id().await;

    // Wait for Gossip convergence + several PunchCoord cycles to execute
    let converged = wait_until(Duration::from_secs(3), || async {
        mac_node.route_to(win_id).await.is_some() && win_node.route_to(mac_id).await.is_some()
    })
    .await;
    assert!(converged);
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Neither side may promote the one-way link to Direct!
    assert!(!mac_node
        .route_to(win_id)
        .await
        .unwrap()
        .next_hop
        .is_direct());
    assert!(!win_node
        .route_to(mac_id)
        .await
        .unwrap()
        .next_hop
        .is_direct());

    // Bidirectional E2EE IPv4 traffic MUST succeed via relay!
    let p1 = build_test_ipv4_packet(win_ip, mac_ip, b"win to mac over relay!");
    win_tun_handle.inject_outbound_ip(p1.clone());
    let r1 = tokio::time::timeout(Duration::from_secs(2), mac_tun_handle.recv_delivered_ip())
        .await
        .expect("timed out waiting for win->mac")
        .unwrap();
    assert_eq!(r1, p1);

    let p2 = build_test_ipv4_packet(mac_ip, win_ip, b"mac to win over relay!");
    mac_tun_handle.inject_outbound_ip(p2.clone());
    let r2 = tokio::time::timeout(Duration::from_secs(2), win_tun_handle.recv_delivered_ip())
        .await
        .expect("timed out waiting for mac->win")
        .unwrap();
    assert_eq!(r2, p2);

    mac_node.shutdown();
    win_node.shutdown();
    relay_node.shutdown();
}

/// Tests end-to-end Subnet Router functionality:
/// 1. Signed Gossip propagation of `advertise_routes` (`192.168.16.0/24` & `192.168.16.64/26`).
/// 2. Longest Prefix Match (LPM): `192.168.16.88` routes to `gw_lab` (`/26`) while
///    `192.168.16.10` routes to `gw_home` (`/24`), with bidirectional E2EE Noise tunneling.
/// 3. Automatic HA failover: when `gw_lab` goes offline, `192.168.16.88` seamlessly fails over
///    to `gw_home`'s broader `/24` advertisement.
#[tokio::test]
async fn test_subnet_router_lpm_and_ha_failover() {
    init_test_tracing();
    let net = SimNetwork::new();
    let relay_addr: SocketAddr = "203.0.113.70:51820".parse().unwrap();
    let gw_home_addr: SocketAddr = "198.51.100.71:46001".parse().unwrap();
    let gw_lab_addr: SocketAddr = "198.51.100.72:46002".parse().unwrap();
    let client_addr: SocketAddr = "198.51.100.73:46003".parse().unwrap();

    // Force traffic via relay so we also test multi-hop subnet forwarding + clean offline pruning
    net.set_link_blocked(client_addr, gw_home_addr, true);
    net.set_link_blocked(client_addr, gw_lab_addr, true);
    net.set_link_blocked(gw_home_addr, gw_lab_addr, true);

    let relay_cfg = NodeConfig::init_network(
        "subnet-mesh".into(),
        "relay".into(),
        DEFAULT_CIDR.into(),
        relay_addr,
        vec![relay_addr],
        true,
        None,
    )
    .unwrap();
    let relay_node = HyphaNode::new(
        relay_cfg,
        net.add_node(relay_addr, NatBehavior::Public),
        None,
        relay_test_options(),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();

    // Gateway 1: advertises 192.168.16.0/24
    let (gw_home_tok, _gw_home_ip) = relay_node
        .create_invite("gw-home".into(), None, false, 600)
        .await
        .unwrap();
    let gw_home_tr: Arc<dyn Transport> = net.add_node(gw_home_addr, NatBehavior::Public);
    let mut gw_home_cfg = perform_join(&gw_home_tok, gw_home_addr, gw_home_tr.clone(), None)
        .await
        .unwrap();
    gw_home_cfg.advertise_routes = vec!["192.168.16.0/24".into()];
    let (gw_home_tun, gw_home_tun_handle) = MockTunDevice::pair(1380);
    let gw_home_node = HyphaNode::new(
        gw_home_cfg,
        gw_home_tr,
        Some(gw_home_tun as Arc<dyn TunDevice>),
        relay_test_options(),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();

    // Gateway 2: advertises more specific 192.168.16.64/26
    let (gw_lab_tok, _gw_lab_ip) = relay_node
        .create_invite("gw-lab".into(), None, false, 600)
        .await
        .unwrap();
    let gw_lab_tr: Arc<dyn Transport> = net.add_node(gw_lab_addr, NatBehavior::Public);
    let mut gw_lab_cfg = perform_join(&gw_lab_tok, gw_lab_addr, gw_lab_tr.clone(), None)
        .await
        .unwrap();
    gw_lab_cfg.advertise_routes = vec!["192.168.16.64/26".into()];
    let (gw_lab_tun, gw_lab_tun_handle) = MockTunDevice::pair(1380);
    let gw_lab_node = HyphaNode::new(
        gw_lab_cfg,
        gw_lab_tr,
        Some(gw_lab_tun as Arc<dyn TunDevice>),
        relay_test_options(),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();

    // Client: accepts remote subnet routes
    let (client_tok, client_ip) = relay_node
        .create_invite("client".into(), None, false, 600)
        .await
        .unwrap();
    let client_tr: Arc<dyn Transport> = net.add_node(client_addr, NatBehavior::Public);
    let mut client_cfg = perform_join(&client_tok, client_addr, client_tr.clone(), None)
        .await
        .unwrap();
    client_cfg.accept_routes = true;
    let (client_tun, client_tun_handle) = MockTunDevice::pair(1380);
    let client_node = HyphaNode::new(
        client_cfg,
        client_tr,
        Some(client_tun as Arc<dyn TunDevice>),
        relay_test_options(),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();

    // Wait for client to learn both subnet routes via signed Gossip
    let learned_both = wait_until(Duration::from_secs(10), || async {
        let snap = client_node.mesh_snapshot(None).await;
        snap.subnet_routes.len() == 2
            && snap.subnet_routes[0].cidr == "192.168.16.64/26"
            && snap.subnet_routes[0].gateway_name == "gw-lab"
            && snap.subnet_routes[1].cidr == "192.168.16.0/24"
            && snap.subnet_routes[1].gateway_name == "gw-home"
    })
    .await;
    assert!(
        learned_both,
        "client should learn both /26 and /24 subnet routes in LPM order"
    );

    // 1. Packet to 192.168.16.10 -> matches /24 -> gw-home, and return path works!
    let lan_host_home: Ipv4Addr = "192.168.16.10".parse().unwrap();
    let req_home = build_test_ipv4_packet(client_ip, lan_host_home, b"hello home nas");
    assert_eq!(
        await_ip_delivery(&client_tun_handle, &gw_home_tun_handle, &req_home).await,
        req_home
    );

    let reply_home = build_test_ipv4_packet(lan_host_home, client_ip, b"reply from home nas");
    assert_eq!(
        await_ip_delivery(&gw_home_tun_handle, &client_tun_handle, &reply_home).await,
        reply_home
    );

    // A /26 advertisement takes priority over the /24 covering the same IP.
    let lan_host_lab: Ipv4Addr = "192.168.16.88".parse().unwrap();
    let req_lab = build_test_ipv4_packet(client_ip, lan_host_lab, b"hello lab server");
    assert_eq!(
        await_ip_delivery(&client_tun_handle, &gw_lab_tun_handle, &req_lab).await,
        req_lab
    );

    // 3. Take gw-lab offline -> stale link pruned -> 192.168.16.88 seamlessly fails over to gw-home (/24)!
    net.set_node_offline(gw_lab_addr, true);
    let lab_pruned = wait_until(Duration::from_secs(12), || async {
        let snapshot = client_node.mesh_snapshot(None).await;
        snapshot.subnet_routes.len() == 1 && snapshot.subnet_routes[0].gateway_name == "gw-home"
    })
    .await;
    assert!(lab_pruned, "offline gw-lab subnet route should be pruned");

    let request = build_test_ipv4_packet(client_ip, lan_host_lab, b"failover to gw-home");
    assert_eq!(
        await_ip_delivery(&client_tun_handle, &gw_home_tun_handle, &request).await,
        request
    );

    client_node.shutdown();
    gw_home_node.shutdown();
    gw_lab_node.shutdown();
    relay_node.shutdown();
}

/// Tests Exit Node (`0.0.0.0/0`) full-tunnel routing + traffic byte counters:
/// 1. `exit_gw` advertises `advertise_exit_node = true`, while `client` initially has `exit_node = None`.
/// 2. Even with `accept_routes = true`, `client` does NOT accidentally hijack internet traffic (`1.1.1.1`)
///    until the client requests `exit-gw` over IPC.
/// 3. Once selected, packets to `1.1.1.1` tunnel encrypted to `exit_gw` and increment `tx_bytes`/`rx_bytes`.
#[tokio::test]
async fn test_exit_node_selection_and_traffic_counters() {
    let net = SimNetwork::new();
    let exit_addr: SocketAddr = "203.0.113.80:51820".parse().unwrap();
    let client_addr: SocketAddr = "198.51.100.81:47001".parse().unwrap();

    let mut exit_cfg = NodeConfig::init_network(
        "exit-mesh".into(),
        "exit-gw".into(),
        DEFAULT_CIDR.into(),
        exit_addr,
        vec![exit_addr],
        true,
        None,
    )
    .unwrap();
    exit_cfg.advertise_exit_node = true;
    let (exit_tun, exit_tun_handle) = MockTunDevice::pair(1380);
    let exit_node = HyphaNode::new(
        exit_cfg,
        net.add_node(exit_addr, NatBehavior::Public),
        Some(exit_tun as Arc<dyn TunDevice>),
        NodeOptions::fast_for_tests(),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();

    let (tok, client_ip) = exit_node
        .create_invite("client".into(), None, false, 600)
        .await
        .unwrap();
    let client_tr: Arc<dyn Transport> = net.add_node(client_addr, NatBehavior::Public);
    let mut client_cfg = perform_join(&tok, client_addr, client_tr.clone(), None)
        .await
        .unwrap();
    client_cfg.accept_routes = true;
    let scratch = tempfile::tempdir().unwrap();
    let socket = scratch.path().join("hypha.sock");
    client_cfg.control_socket = Some(socket.clone());
    let (client_tun, client_tun_handle) = MockTunDevice::pair(1380);
    let client_node = HyphaNode::new(
        client_cfg,
        client_tr,
        Some(client_tun as Arc<dyn TunDevice>),
        NodeOptions::fast_for_tests(),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();

    // Wait for client to discover exit-gw's Exit Node advertisement
    let saw_exit = wait_until(Duration::from_secs(3), || async {
        let snap = client_node.mesh_snapshot(None).await;
        snap.nodes
            .iter()
            .any(|n| n.name == "exit-gw" && n.is_exit_node)
            && snap.subnet_routes.is_empty()
    })
    .await;
    assert!(
        saw_exit,
        "client should see exit-gw as Exit Node without polluting LAN subnet_routes"
    );

    let reply = send_control_request(
        &socket,
        &ControlRequest::SetExitNode {
            target: Some("exit-gw".into()),
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(reply, ControlResponse::Ok { message } if message.starts_with("requested Exit Node"))
    );
    let status = send_control_request(&socket, &ControlRequest::Status)
        .await
        .unwrap();
    let ControlResponse::Status {
        requested_exit_node,
        active_exit_node,
        exit_node_status,
        ..
    } = status
    else {
        panic!("expected status response");
    };
    assert_eq!(requested_exit_node.as_deref(), Some("exit-gw"));
    assert_eq!(active_exit_node.as_deref(), Some("exit-gw"));
    assert_eq!(exit_node_status.state, ExitNodeState::TunnelOnly);

    // Send a public internet packet (1.1.1.1) -> must arrive decrypted at exit-gw!
    let internet_dst: Ipv4Addr = "1.1.1.1".parse().unwrap();
    let pkt = build_test_ipv4_packet(client_ip, internet_dst, b"via hypha exit node!");
    client_tun_handle.inject_outbound_ip(pkt.clone());
    let delivered =
        tokio::time::timeout(Duration::from_secs(2), exit_tun_handle.recv_delivered_ip())
            .await
            .expect("timed out waiting for Exit Node packet")
            .unwrap();
    assert_eq!(delivered, pkt);

    // Verify traffic byte counters incremented on both client (tx) and exit-gw (rx)
    let client_snap = client_node.mesh_snapshot(None).await;
    assert_eq!(client_snap.requested_exit_node, requested_exit_node);
    assert_eq!(client_snap.active_exit_node, active_exit_node);
    assert_eq!(
        client_snap.exit_node_status.state,
        ExitNodeState::TunnelOnly
    );
    let exit_snap = exit_node.mesh_snapshot(None).await;
    assert!(client_snap.total_tx_bytes >= pkt.len() as u64);
    assert!(exit_snap.total_rx_bytes >= pkt.len() as u64);

    let reply = send_control_request(&socket, &ControlRequest::SetExitNode { target: None })
        .await
        .unwrap();
    assert!(
        matches!(reply, ControlResponse::Ok { message } if message.starts_with("requested Exit Node shutdown"))
    );
    let disabled = client_node.mesh_snapshot(None).await;
    assert!(disabled.requested_exit_node.is_none());
    assert!(disabled.active_exit_node.is_none());
    assert_eq!(disabled.exit_node_status.state, ExitNodeState::Off);
    client_tun_handle.inject_outbound_ip(pkt);
    assert!(tokio::time::timeout(
        Duration::from_millis(200),
        exit_tun_handle.recv_delivered_ip()
    )
    .await
    .is_err());

    client_node.shutdown();
    exit_node.shutdown();
}

/// End-to-end decentralized ACL + Stateful Conntrack + Gossip/AclSync propagation test:
/// 1. Three nodes (`relay`, `admin-mac`, `guest-pc`) connect via Noise IK tunnels.
/// 2. CA signs a default-deny ACL allowing `admin-mac -> *:*` and `guest-pc -> relay:8096` only.
/// 3. Policy is applied ONLY on `relay` -> propagates via `AclSync`/`GossipDigest` to all peers!
/// 4. Verifies:
///    - `guest-pc -> relay:8096` DELIVERED
///    - `guest-pc -> relay:22` DROPPED by ACL
///    - `admin-mac -> guest-pc:22` DELIVERED AND return packet `guest-pc:22 -> admin-mac:50000`
///      DELIVERED via Stateful Conntrack even though `guest-pc -> admin-mac:*` is denied!
#[tokio::test]
async fn test_decentralized_acl_propagation_and_enforcement() {
    use hypha_crypto::sign_acl_policy;
    use hypha_protocol::{AclAction, AclMode, AclPolicy, AclRule, SignedAclPolicy};
    use std::collections::BTreeMap;

    let build_tcp_pkt = |src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16, tag: &[u8]| {
        let total_len = (40 + tag.len()) as u16;
        let mut pkt = vec![0u8; total_len as usize];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[32] = 0x50; // data offset 20 bytes
        pkt[33] = 0x10; // ACK (not SYN so MSS clamping leaves bytes identical)
        pkt[40..].copy_from_slice(tag);
        pkt
    };

    let net = SimNetwork::new();
    let relay_addr: SocketAddr = "203.0.113.90:51820".parse().unwrap();
    let admin_addr: SocketAddr = "198.51.100.91:41001".parse().unwrap();
    let guest_addr: SocketAddr = "198.51.100.92:41002".parse().unwrap();

    let relay_cfg = NodeConfig::init_network(
        "aclmesh".into(),
        "relay".into(),
        DEFAULT_CIDR.into(),
        relay_addr,
        vec![relay_addr],
        true,
        None,
    )
    .unwrap();
    let ca_secret = relay_cfg.ca_secret().unwrap().unwrap();
    let relay_ip = relay_cfg.cert().unwrap().virtual_ip;

    let (relay_tun, relay_tun_handle) = MockTunDevice::pair(1380);
    let relay_node = HyphaNode::new(
        relay_cfg,
        net.add_node(relay_addr, NatBehavior::Public),
        Some(relay_tun as Arc<dyn TunDevice>),
        NodeOptions::fast_for_tests(),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();

    let (admin_tok, admin_ip) = relay_node
        .create_invite(
            "admin-mac".into(),
            Some("100.64.0.2".parse().unwrap()),
            false,
            3600,
        )
        .await
        .unwrap();
    let (guest_tok, guest_ip) = relay_node
        .create_invite(
            "guest-pc".into(),
            Some("100.64.0.3".parse().unwrap()),
            false,
            3600,
        )
        .await
        .unwrap();

    let admin_tr: Arc<dyn Transport> = net.add_node(admin_addr, NatBehavior::Public);
    let admin_cfg = perform_join(&admin_tok, admin_addr, admin_tr.clone(), None)
        .await
        .unwrap();
    let (admin_tun, admin_tun_handle) = MockTunDevice::pair(1380);
    let admin_node = HyphaNode::new(
        admin_cfg,
        admin_tr,
        Some(admin_tun as Arc<dyn TunDevice>),
        NodeOptions::fast_for_tests(),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();

    let guest_tr: Arc<dyn Transport> = net.add_node(guest_addr, NatBehavior::Public);
    let guest_cfg = perform_join(&guest_tok, guest_addr, guest_tr.clone(), None)
        .await
        .unwrap();
    let (guest_tun, guest_tun_handle) = MockTunDevice::pair(1380);
    let guest_node = HyphaNode::new(
        guest_cfg,
        guest_tr,
        Some(guest_tun as Arc<dyn TunDevice>),
        NodeOptions::fast_for_tests(),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();

    // Wait for full mesh route convergence
    let converged = wait_until(Duration::from_secs(4), || async {
        let s1 = admin_node.mesh_snapshot(None).await;
        let s2 = guest_node.mesh_snapshot(None).await;
        s1.routes.len() >= 2 && s2.routes.len() >= 2
    })
    .await;
    assert!(converged, "3-node mesh should converge");

    // Sign a strict default-deny ACL policy and apply ONLY on `relay`
    let mut groups = BTreeMap::new();
    groups.insert("admin".into(), vec!["admin-mac".into()]);
    groups.insert("guest".into(), vec!["guest-pc".into()]);
    let mut signed_acl = SignedAclPolicy {
        seq: 1,
        issued_at: 1_700_000_000,
        mode: AclMode::Enforce,
        policy: AclPolicy {
            default_action: AclAction::Deny,
            groups,
            rules: vec![
                AclRule {
                    action: AclAction::Allow,
                    src: vec!["group:admin".into()],
                    dst: vec!["*:*".into()],
                },
                AclRule {
                    action: AclAction::Allow,
                    src: vec!["group:guest".into()],
                    dst: vec!["relay:8096".into()],
                },
            ],
        },
        ca_signature: vec![],
    };
    sign_acl_policy(&ca_secret, &mut signed_acl);
    assert!(relay_node.apply_acl_policy(signed_acl).await.unwrap());

    // Wait for decentralized ACL propagation to BOTH `admin-mac` and `guest-pc`!
    let acl_synced = wait_until(Duration::from_secs(3), || async {
        admin_node.acl_status().seq == Some(1) && guest_node.acl_status().seq == Some(1)
    })
    .await;
    assert!(
        acl_synced,
        "CA-signed ACL must propagate across all mesh nodes"
    );

    // 1. guest-pc -> relay:8096 MUST be ALLOWED and delivered
    let allowed_guest = build_tcp_pkt(guest_ip, 45000, relay_ip, 8096, b"jellyfin-ok");
    guest_tun_handle.inject_outbound_ip(allowed_guest.clone());
    let rx_relay =
        tokio::time::timeout(Duration::from_secs(2), relay_tun_handle.recv_delivered_ip())
            .await
            .expect("guest -> relay:8096 should be allowed")
            .unwrap();
    assert_eq!(rx_relay, allowed_guest);

    // 2. guest-pc -> relay:22 MUST be DENIED (never reaches relay TUN)
    let denied_guest = build_tcp_pkt(guest_ip, 45001, relay_ip, 22, b"ssh-blocked");
    guest_tun_handle.inject_outbound_ip(denied_guest);
    let blocked_res = tokio::time::timeout(
        Duration::from_millis(250),
        relay_tun_handle.recv_delivered_ip(),
    )
    .await;
    assert!(
        blocked_res.is_err(),
        "guest -> relay:22 must be dropped by ACL"
    );
    assert!(guest_node.acl_status().denied_packets >= 1);

    // A packet that passes admin egress but spoofs the guest is dropped before TUN delivery.
    let spoofed = build_tcp_pkt(guest_ip, 45002, relay_ip, 8096, b"spoofed-guest");
    admin_tun_handle.inject_outbound_ip(spoofed);
    assert!(
        wait_until(Duration::from_secs(2), || async {
            relay_node.acl_status().spoof_dropped >= 1
        })
        .await
    );
    let stats = relay_node.mesh_summary(None).await;
    assert_eq!(stats.total_rx_bytes, allowed_guest.len() as u64);

    // 3. admin-mac -> guest-pc:22 MUST be ALLOWED, and reverse return traffic
    //    guest-pc:22 -> admin-mac:50000 MUST pass via Stateful Conntrack!
    let admin_to_guest = build_tcp_pkt(admin_ip, 50000, guest_ip, 22, b"admin-ssh-req");
    admin_tun_handle.inject_outbound_ip(admin_to_guest.clone());
    let rx_guest =
        tokio::time::timeout(Duration::from_secs(2), guest_tun_handle.recv_delivered_ip())
            .await
            .expect("admin -> guest:22 should be allowed")
            .unwrap();
    assert_eq!(rx_guest, admin_to_guest);

    let guest_return = build_tcp_pkt(guest_ip, 22, admin_ip, 50000, b"guest-ssh-ack");
    guest_tun_handle.inject_outbound_ip(guest_return.clone());
    let rx_admin =
        tokio::time::timeout(Duration::from_secs(2), admin_tun_handle.recv_delivered_ip())
            .await
            .expect("stateful return traffic guest:22 -> admin:50000 must be allowed by Conntrack")
            .unwrap();
    assert_eq!(rx_admin, guest_return);

    admin_node.shutdown();
    guest_node.shutdown();
    relay_node.shutdown();
}
