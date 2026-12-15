use base64::{engine::general_purpose::STANDARD, Engine};
use hypha_node::{HyphaNode, NodeConfig, NodeOptions, DEFAULT_CIDR};
use hypha_protocol::{ControlRequest, ControlResponse, RevocationList};
use hypha_transport::{NatBehavior, SimNetwork};

#[tokio::test]
async fn local_management_applies_signed_crl_and_persists_valid_advertisements() {
    let temporary = tempfile::tempdir().unwrap();
    let config_path = temporary.path().join("node.toml");
    let socket_path = temporary.path().join("hypha.sock");
    let address = "127.0.0.1:51820".parse().unwrap();
    let mut config = NodeConfig::init_network(
        "mesh".into(),
        "seed".into(),
        DEFAULT_CIDR.into(),
        address,
        vec![],
        false,
        Some(socket_path.clone()),
    )
    .unwrap();
    config.advertise_routes = vec!["192.168.1.0/24".into()];
    config.save(&config_path).unwrap();
    let network = SimNetwork::new();
    let transport = network.add_node(address, NatBehavior::Public);
    let node = HyphaNode::new(
        config.clone(),
        transport,
        None,
        NodeOptions {
            config_path: Some(config_path.clone()),
            ..NodeOptions::fast_for_tests()
        },
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    let request = |request| {
        let socket_path = socket_path.clone();
        async move {
            hypha_client::send_control_request(&socket_path, &request)
                .await
                .unwrap()
        }
    };

    let before = std::fs::read(&config_path).unwrap();
    let reply = request(ControlRequest::SetAdvertiseRoutes {
        routes: vec!["10.0.0.1/24".into(), "2001:db8::/64".into()],
    })
    .await;
    assert!(
        matches!(reply, ControlResponse::Error { message } if message.contains("invalid IPv4 CIDR"))
    );
    assert_eq!(std::fs::read(&config_path).unwrap(), before);
    assert!(
        matches!(request(ControlRequest::Status).await, ControlResponse::Status { advertised_routes, advertise_exit_node: false, .. } if advertised_routes == ["192.168.1.0/24"])
    );
    for enabled in [true, false] {
        assert!(matches!(
            request(ControlRequest::SetAdvertiseExitNode { enabled }).await,
            ControlResponse::Ok { .. }
        ));
        assert!(
            matches!(request(ControlRequest::Status).await, ControlResponse::Status { advertise_exit_node, advertised_routes, .. }
            if advertise_exit_node == enabled && advertised_routes.iter().any(|route| route == "0.0.0.0/0") == enabled)
        );
        let saved = NodeConfig::load(&config_path).unwrap();
        assert_eq!(saved.advertise_exit_node, enabled);
        assert_eq!(saved.advertise_routes, ["192.168.1.0/24"]);
    }

    assert!(
        matches!(request(ControlRequest::CrlStatus).await, ControlResponse::CrlStatus { seq: 0, revoked_ids } if revoked_ids.is_empty())
    );
    for (payload, expected) in [
        (":::", "invalid CRL base64"),
        ("YQ==", "invalid serialized CRL"),
    ] {
        assert!(
            matches!(request(ControlRequest::ApplyCrl { crl_b64: payload.into() }).await, ControlResponse::Error { message } if message.contains(expected))
        );
    }
    let mut crl = RevocationList {
        seq: 42,
        updated_at: 0,
        revoked_ids: vec![0xa1, 0xb2],
        ca_signature: Vec::new(),
    };
    let apply = |crl: &RevocationList| {
        request(ControlRequest::ApplyCrl {
            crl_b64: STANDARD.encode(bincode::serialize(crl).unwrap()),
        })
    };
    assert!(
        matches!(apply(&crl).await, ControlResponse::Error { message } if message.contains("signature verification failed"))
    );
    hypha_crypto::sign_crl(&config.ca_secret().unwrap().unwrap(), &mut crl);
    assert!(matches!(apply(&crl).await, ControlResponse::Ok { .. }));
    assert!(
        matches!(apply(&crl).await, ControlResponse::Error { message } if message.contains("stale CRL sequence"))
    );
    assert!(
        matches!(request(ControlRequest::CrlStatus).await, ControlResponse::CrlStatus { seq: 42, revoked_ids } if revoked_ids == ["000000a1", "000000b2"])
    );

    node.shutdown();
    node.wait_stopped().await.unwrap();
}
