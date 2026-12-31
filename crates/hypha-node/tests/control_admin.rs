use hypha_node::{HyphaNode, NodeConfig, NodeOptions, DEFAULT_CIDR};
use hypha_protocol::{
    AclAction, AclMode, AclPolicy, AclRule, ControlRequest, ControlResponse, RevocationList,
    SignedAclPolicy,
};
use hypha_transport::{NatBehavior, SimNetwork};

#[tokio::test]
async fn local_management_round_trips_acl_and_persists_crl_and_advertisements() {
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
    config.api_token = Some("secret-unused-by-local-ipc".into());
    config.save(&config_path).unwrap();
    let identity_bytes = std::fs::read(&config_path).unwrap();
    let identity_mtime = std::fs::metadata(&config_path).unwrap().modified().unwrap();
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

    assert!(matches!(request(ControlRequest::AclDetail).await,
        ControlResponse::AclDetail { seq: None, mode: None, policy: None, stats } if stats.rule_count == 0));
    let mut signed = SignedAclPolicy {
        seq: 7,
        issued_at: 0,
        mode: AclMode::Audit,
        policy: AclPolicy {
            default_action: AclAction::Deny,
            groups: [("admin".into(), vec!["seed".into()])].into(),
            rules: vec![AclRule {
                action: AclAction::Allow,
                src: vec!["group:admin".into()],
                dst: vec!["*:*".into()],
            }],
        },
        ca_signature: Vec::new(),
    };
    hypha_crypto::sign_acl_policy(&config.ca_secret().unwrap().unwrap(), &mut signed);
    assert!(matches!(
        request(ControlRequest::ApplyAcl {
            policy_b64: signed.encode_b64().unwrap()
        })
        .await,
        ControlResponse::Ok { .. }
    ));
    assert!(matches!(request(ControlRequest::AclDetail).await,
        ControlResponse::AclDetail { seq: Some(7), mode: Some(AclMode::Audit), policy: Some(policy), stats }
        if policy == signed.policy && stats.seq == Some(7) && stats.rule_count == 1));

    assert!(matches!(
        request(ControlRequest::SetManageSystemRoutes { enabled: false }).await,
        ControlResponse::Ok { .. }
    ));
    assert!(matches!(
        request(ControlRequest::SetSubnetRouteEnabled {
            cidr: "10.20.30.40/24".into(),
            enabled: false
        })
        .await,
        ControlResponse::Ok { .. }
    ));
    let ControlResponse::RedactedConfig { toml } = request(ControlRequest::ShowConfig).await else {
        panic!("expected effective config");
    };
    let safe = NodeConfig::from_toml(&toml).unwrap();
    assert!(!safe.manage_system_routes);
    assert_eq!(safe.api_token.as_deref(), Some("<redacted>"));
    assert!(!toml.contains(&config.x25519_secret_hex));
    assert!(!toml.contains("secret-unused-by-local-ipc"));
    assert_eq!(std::fs::read(&config_path).unwrap(), identity_bytes);
    assert_eq!(
        std::fs::metadata(&config_path).unwrap().modified().unwrap(),
        identity_mtime
    );
    let saved = NodeConfig::load(&config_path).unwrap();
    assert!(!saved.manage_system_routes);
    assert_eq!(saved.disabled_subnet_routes, ["10.20.30.0/24"]);
    assert!(matches!(
        request(ControlRequest::Status).await,
        ControlResponse::Status {
            manage_system_routes: false,
            ..
        }
    ));
    assert!(matches!(
        request(ControlRequest::SetSubnetRouteEnabled {
            cidr: "10.20.30.0/24".into(),
            enabled: true
        })
        .await,
        ControlResponse::Ok { .. }
    ));
    assert!(NodeConfig::load(&config_path)
        .unwrap()
        .disabled_subnet_routes
        .is_empty());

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
            crl_b64: crl.encode_b64().unwrap(),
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

    let mut incomplete = crl.clone();
    incomplete.seq += 1;
    incomplete.revoked_ids = vec![0xc3];
    hypha_crypto::sign_crl(&config.ca_secret().unwrap().unwrap(), &mut incomplete);
    assert!(
        matches!(apply(&incomplete).await, ControlResponse::Error { message } if message.contains("previously revoked node IDs"))
    );

    crl.seq += 1;
    crl.revoked_ids.push(0xc3);
    hypha_crypto::sign_crl(&config.ca_secret().unwrap().unwrap(), &mut crl);
    assert!(matches!(apply(&crl).await, ControlResponse::Ok { .. }));

    node.shutdown();
    node.wait_stopped().await.unwrap();
    let network = SimNetwork::new();
    let restarted = HyphaNode::new(
        NodeConfig::load(&config_path).unwrap(),
        network.add_node(address, NatBehavior::Public),
        None,
        NodeOptions {
            config_path: Some(config_path),
            ..NodeOptions::fast_for_tests()
        },
    )
    .unwrap()
    .spawn()
    .await
    .unwrap();
    assert!(
        matches!(request(ControlRequest::CrlStatus).await, ControlResponse::CrlStatus { seq: 43, revoked_ids } if revoked_ids == ["000000a1", "000000b2", "000000c3"])
    );
    restarted.shutdown();
    restarted.wait_stopped().await.unwrap();
}
