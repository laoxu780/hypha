use std::io::Cursor;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use hypha_client::join_network;
use hypha_crypto::verify_invite_token;
use hypha_node::{
    encode_cert_b64, now_unix_secs, perform_join, send_control_request, BootstrapPeerConfig,
    HyphaNode, NodeConfig, NodeOptions,
};
use hypha_protocol::{ControlRequest, ControlResponse, InviteToken};
use hypha_transport::{NatBehavior, SimNetwork, TcpFallbackTransport, Transport};

fn config(listen: std::net::SocketAddr) -> NodeConfig {
    let mut config = NodeConfig::init_network(
        "test".into(),
        "seed".into(),
        "10.66.0.0/29".into(),
        listen,
        vec![listen],
        true,
        None,
    )
    .unwrap();
    config.dns_domain = "home.lan".into();
    config
}

#[tokio::test]
async fn reserves_outstanding_invites_and_requires_explicit_replacement() {
    let net = SimNetwork::new();
    let listen = "10.0.1.1:51820".parse().unwrap();
    let relay = net.add_node(listen, NatBehavior::Public);
    let node = HyphaNode::new(config(listen), relay, None, NodeOptions::fast_for_tests())
        .unwrap()
        .spawn()
        .await
        .unwrap();
    let (first, first_ip) = node
        .create_invite("first".into(), None, false, 600)
        .await
        .unwrap();
    let (second, second_ip) = node
        .create_invite("second".into(), None, false, 600)
        .await
        .unwrap();
    assert_ne!(first_ip, second_ip);
    assert!(node
        .create_invite("reserved".into(), Some(first_ip), false, 600)
        .await
        .is_err());
    assert!(node
        .create_invite(
            "outside".into(),
            Some(Ipv4Addr::new(10, 66, 0, 8)),
            false,
            600
        )
        .await
        .is_err());
    let mut old_wire = Cursor::new(bincode::serialize(&first).unwrap());
    let legacy: InviteToken = bincode::deserialize_from(&mut old_wire).unwrap();
    assert!(legacy.tcp_bootstrap_addrs.is_empty());
    assert!(first.to_token_string().unwrap().starts_with("hypha1_"));
    verify_invite_token(
        &InviteToken::from_token_string(&first.to_token_string().unwrap()).unwrap(),
        now_unix_secs(),
    )
    .unwrap();
    let joiner = |ip| {
        net.add_node(
            std::net::SocketAddr::from(([10, 0, 1, ip], 51820)),
            NatBehavior::Public,
        )
    };
    let client = joiner(2);
    let config = perform_join(&first, client.local_addr(), client, None)
        .await
        .unwrap();
    assert_eq!(config.dns_domain, "home.lan");
    let duplicate = joiner(5);
    let rejected = perform_join(&first, duplicate.local_addr(), duplicate, None)
        .await
        .unwrap_err();
    assert!(rejected.to_string().contains("already redeemed"));
    let client = joiner(3);
    perform_join(&second, client.local_addr(), client, None)
        .await
        .unwrap();
    assert!(node
        .create_invite("duplicate".into(), Some(first_ip), false, 600)
        .await
        .is_err());
    let before = node.mesh_matrix().await.unwrap();
    assert!(Arc::ptr_eq(&before, &node.mesh_matrix().await.unwrap()));
    assert_eq!(before.matrix.len(), 6);
    assert!(node.mesh_summary(None).await.matrix.is_empty());
    assert_eq!(
        node.mesh_summary(Some("second.home.lan.")).await.view_name,
        "second"
    );

    let (replacement, _) = node
        .create_invite_with_replacement("new-first".into(), Some(first_ip), false, 600, true)
        .await
        .unwrap();
    let client = joiner(4);
    perform_join(&replacement, client.local_addr(), client, None)
        .await
        .unwrap();
    assert!(!Arc::ptr_eq(&before, &node.mesh_matrix().await.unwrap()));
    let ControlResponse::Status { peers, .. } = node.status().await else {
        panic!("expected status")
    };
    assert_eq!(
        peers
            .iter()
            .map(|peer| peer.name.as_str())
            .collect::<Vec<_>>(),
        ["new-first", "second"]
    );
    node.shutdown();
    node.wait_stopped().await.unwrap();
}

#[tokio::test]
async fn joins_over_tcp_when_the_udp_endpoint_is_unreachable() {
    let unused_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp = unused_udp.local_addr().unwrap();
    let relay = Arc::new(
        TcpFallbackTransport::bind(
            "127.0.0.1:0".parse().unwrap(),
            Some("127.0.0.1:0".parse().unwrap()),
            Vec::new(),
        )
        .await
        .unwrap(),
    );
    let tcp = relay.tcp_listen_addr().unwrap();
    let config = config(udp);
    let ca_secret = config.ca_secret().unwrap().unwrap();
    let node = HyphaNode::new(config, relay, None, NodeOptions::fast_for_tests())
        .unwrap()
        .spawn()
        .await
        .unwrap();
    let (mut invite, _) = node
        .create_invite("tcp-client".into(), None, false, 600)
        .await
        .unwrap();
    // The daemon normally advertises its bound UDP address. Use a bound socket that
    // never answers so the test exercises the fallback with no UDP response.
    invite.bootstrap_addrs = vec![udp];
    hypha_crypto::sign_invite_token(&ca_secret, &mut invite);
    let token = invite.to_token_string().unwrap();
    assert!(token.starts_with("hypha2_"));
    let token = InviteToken::from_token_string(&token).unwrap();
    let joined = join_network(&token, "127.0.0.1:0".parse().unwrap(), None, Vec::new())
        .await
        .unwrap();
    assert_eq!(joined.tcp_fallback, vec![tcp]);
    assert!(joined.bootstrap_peers[0].endpoints.contains(&tcp));
    assert_eq!(joined.dns_domain, "home.lan");
    assert_eq!(joined.stun_servers, hypha_node::default_stun_servers());
    let client_transport = Arc::new(
        TcpFallbackTransport::bind(joined.listen_addr, None, joined.tcp_fallback.clone())
            .await
            .unwrap(),
    );
    let client = HyphaNode::new(
        joined,
        client_transport,
        None,
        NodeOptions::fast_for_tests(),
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if client
                .ping_peer("seed.home.lan", 1)
                .await
                .unwrap()
                .iter()
                .any(|ping| ping.rtt_ms.is_some())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    client.shutdown();
    client.wait_stopped().await.unwrap();
    node.shutdown();
    node.wait_stopped().await.unwrap();
    let _rebound = tokio::net::TcpListener::bind(tcp).await.unwrap();
}

#[tokio::test]
async fn relay_recovers_over_udp_after_automatic_tcp_fallback() {
    let relay_transport = Arc::new(
        TcpFallbackTransport::bind("127.0.0.1:0".parse().unwrap(), None, Vec::new())
            .await
            .unwrap(),
    );
    let relay_addr = relay_transport.local_addr();
    let relay_config = config(relay_addr);
    let relay_cert = relay_config.cert().unwrap();
    let client_transport = Arc::new(
        TcpFallbackTransport::bind("127.0.0.1:0".parse().unwrap(), None, Vec::new())
            .await
            .unwrap(),
    );
    let client_config = NodeConfig::create_signed_peer(hypha_config::SignedPeerParams {
        network_name: relay_config.network_name.clone(),
        cidr: relay_config.cidr.clone(),
        ca_secret: &relay_config.ca_secret().unwrap().unwrap(),
        ca_pub: &relay_config.ca_pub().unwrap(),
        node_name: "client".into(),
        virtual_ip: "10.66.0.2".parse().unwrap(),
        listen_addr: client_transport.local_addr(),
        public_endpoints: Vec::new(),
        is_relay: false,
        bootstrap_peers: vec![BootstrapPeerConfig {
            cert_b64: encode_cert_b64(&relay_cert).unwrap(),
            endpoints: vec![relay_addr],
        }],
    })
    .unwrap();
    let options = NodeOptions {
        stale_link_timeout: Duration::from_millis(300),
        ..NodeOptions::fast_for_tests()
    };
    let relay = HyphaNode::new(relay_config, relay_transport, None, options.clone())
        .unwrap()
        .spawn()
        .await
        .unwrap();
    let client = HyphaNode::new(client_config, client_transport.clone(), None, options)
        .unwrap()
        .spawn()
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(3), async {
        while client.route_to(relay_cert.node_id).await.is_none() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the client should establish a UDP route before the outage");

    // Simulate a silent relay long enough to lose the UDP route and attempt TCP.
    relay.set_paused(true).await;
    tokio::time::timeout(Duration::from_secs(3), async {
        while !client_transport.is_tcp_fallback(relay_addr) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the UDP outage should trigger automatic TCP fallback");

    relay.set_paused(false).await;
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if !client_transport.is_tcp_fallback(relay_addr)
                && client.route_to(relay_cert.node_id).await.is_some()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the same client should recover without restarting");
    let pings = client
        .ping_peer(&relay_cert.virtual_ip.to_string(), 1)
        .await
        .unwrap();
    assert!(pings.iter().any(|ping| ping.rtt_ms.is_some()));

    client.shutdown();
    relay.shutdown();
    client.wait_stopped().await.unwrap();
    relay.wait_stopped().await.unwrap();
}

#[tokio::test]
async fn readiness_reports_dns_failure_and_shutdown_removes_ipc() {
    let scratch = tempfile::tempdir().unwrap();
    let socket = scratch.path().join("hypha.sock");
    let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let listen = "10.0.1.1:51820".parse().unwrap();
    let mut config = config(listen);
    config.control_socket = Some(socket.clone());
    let config_path = scratch.path().join("node.toml");
    config.upnp_enabled = true;
    config.save(&config_path).unwrap();
    // A running node may carry startup overrides. A hot update must not persist them.
    config.upnp_enabled = false;
    let node = HyphaNode::new(
        config,
        SimNetwork::new().add_node(listen, NatBehavior::Public),
        None,
        NodeOptions {
            dns_listen: Some(dns.local_addr().unwrap()),
            config_path: Some(config_path.clone()),
            ..NodeOptions::fast_for_tests()
        },
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let response = send_control_request(&socket, &ControlRequest::Status)
        .await
        .unwrap();
    let ControlResponse::Status {
        readiness: Some(state),
        ..
    } = response
    else {
        panic!("expected readiness")
    };
    assert!(!state.tunnel_ready);
    assert!(state.dns_addr.is_none());
    assert!(state.dns_error.unwrap().contains("failed to bind MagicDNS"));
    node.set_accept_routes(true).await.unwrap();
    node.set_accept_routes(false).await.unwrap();
    let saved = NodeConfig::load(&config_path).unwrap();
    assert!(!saved.accept_routes);
    assert!(saved.upnp_enabled);
    node.shutdown();
    tokio::time::timeout(Duration::from_secs(2), node.wait_stopped())
        .await
        .unwrap()
        .unwrap();
    assert!(!socket.exists());
}
