mod diagnostics;
mod paths;
mod preferences;
pub(crate) mod security;
mod setup;
mod status;
mod updater;

pub use diagnostics::{diagnostic, forget_network, logs};
pub use paths::Paths;
pub use preferences::{CopyPreference, Preferences};
pub use setup::{
    build_identity, discard_pending, preview, setup_service, validate_name, CreateNetwork,
    SetupInput,
};
pub use status::{
    display_time, matches_exit_target, query, query_profile, remove_profile, request,
    verify_system_dns, State, Status,
};
pub use updater::{
    check_for_updates_blocking, last_check_time, localize_update_error, UpdateState,
};

#[cfg(test)]
mod tests {
    use super::setup::stage_identity;
    use super::*;
    use hypha_config::{now_unix_secs, ActivationPaths, NodeConfig};
    use hypha_protocol::{ControlResponse, ExitNodeState, InviteToken};
    use serde_json::json;

    #[tokio::test]
    async fn pending_identity_can_be_replaced_or_discarded_after_recovery() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths {
            config: root.path().join("node.toml"),
            explicit_socket: None,
        };
        let activation = ActivationPaths(&paths.config);
        let make_config = |name: &str| {
            NodeConfig::init_network(
                name.into(),
                "desktop".into(),
                hypha_config::DEFAULT_CIDR.into(),
                "127.0.0.1:0".parse().unwrap(),
                vec![],
                true,
                None,
            )
            .unwrap()
        };
        let old = make_config("running");
        let mut pending = make_config("expired");
        let replacement = make_config("replacement");
        let mut cert = pending.cert().unwrap();
        cert.expires_at = now_unix_secs() - 1;
        hypha_crypto::sign_node_cert(&pending.ca_secret().unwrap().unwrap(), &mut cert);
        pending.cert_b64 = hypha_config::encode_cert_b64(&cert).unwrap();
        old.save(&paths.config).unwrap();
        std::fs::write(activation.backup(), b"original backup").unwrap();
        pending.save(&activation.pending()).unwrap();
        let mut state = State::default();
        state.read_activation(&paths);
        assert!(state
            .pending_error
            .as_deref()
            .unwrap()
            .contains("证书已过期"));

        let input = |toml| SetupInput {
            input: None,
            name: None,
            create: None,
            config_toml: Some(toml),
            use_saved: false,
            switching: false,
            recover: false,
        };
        let socket = root.path().join("hypha.sock");
        std::fs::write(activation.journal(), b"recovery record").unwrap();
        assert!(discard_pending(&paths).is_err());
        assert!(stage_identity(
            &activation,
            input(toml::to_string(&replacement).unwrap()),
            &socket
        )
        .await
        .is_err());
        assert_eq!(
            NodeConfig::load(&activation.pending()).unwrap().cert_b64,
            pending.cert_b64
        );
        assert_eq!(
            std::fs::read(activation.journal()).unwrap(),
            b"recovery record"
        );
        std::fs::remove_file(activation.journal()).unwrap();

        let mut broken = replacement.clone();
        broken.x25519_secret_hex = old.x25519_secret_hex;
        assert!(stage_identity(
            &activation,
            input(toml::to_string(&broken).unwrap()),
            &socket
        )
        .await
        .is_err());
        assert_eq!(
            NodeConfig::load(&activation.pending()).unwrap().cert_b64,
            pending.cert_b64
        );
        stage_identity(
            &activation,
            input(toml::to_string(&replacement).unwrap()),
            &socket,
        )
        .await
        .unwrap();
        state.read_activation(&paths);
        assert!(state.has_pending && state.pending_error.is_none());
        assert_eq!(
            NodeConfig::load(&activation.pending()).unwrap().cert_b64,
            replacement.cert_b64
        );
        discard_pending(&paths).unwrap();
        assert!(!activation.pending().exists());
        assert_eq!(
            NodeConfig::load(&paths.config).unwrap().cert_b64,
            old.cert_b64
        );
        assert_eq!(
            std::fs::read(activation.backup()).unwrap(),
            b"original backup"
        );
    }

    #[test]
    fn exit_selection_resolves_names_case_insensitively_and_legacy_ip_targets() {
        let response: ControlResponse = serde_json::from_value(json!({"Status": {
            "network_name": "test", "self_id": 1, "self_name": "admin", "self_ip": "100.64.0.1",
            "listen_addr": "127.0.0.1:51820", "external_addr": null, "is_relay": false, "dns_domain": "hypha",
            "peers": [{"node_id": 2, "name": "gateway", "virtual_ip": "100.64.0.2", "is_relay": false,
                "direct_addr": null, "next_hop": null, "path": [], "rtt_ms": null, "session_established": false, "last_seen_secs_ago": 0}]
        }})).unwrap();
        let status = Status::try_from(response).unwrap();
        assert!(status.exit_target_matches("GATEWAY", "gateway"));
        assert!(status.exit_target_matches("100.64.0.2", "Gateway"));
        assert!(!status.exit_target_matches("100.64.0.7", "gateway"));
        assert_eq!(status.exit_target_name("100.64.0.2"), "gateway");
        assert_eq!(status.exit_target_name("GATEWAY"), "gateway");
    }

    #[test]
    fn exit_description_distinguishes_requested_and_effective_routes() {
        let response: ControlResponse = serde_json::from_value(json!({"Status": {
            "network_name": "mesh", "self_id": 1, "self_name": "local", "self_ip": "100.64.0.1",
            "listen_addr": "127.0.0.1:51820", "is_relay": false, "dns_domain": "hypha", "peers": [],
            "active_exit_node": "old", "requested_exit_node": "new",
            "exit_node_status": {"state": "cleaning", "remaining_split_routes": ["0.0.0.0/1"], "error": null}
        }})).unwrap();
        let mut status = Status::try_from(response).unwrap();
        assert_eq!(status.requested_exit(), Some("new"));
        assert_eq!(
            status.exit_description().as_deref(),
            Some("正在清理出口路由 · 剩余 0.0.0.0/1 · 剩余流量经 old 转发")
        );
        assert!(!status.exit_off());
        assert!(status.can_close_exit());

        status.active_exit_node = None;
        status.exit_node_status.remaining_split_routes.clear();
        status.exit_node_status.state = ExitNodeState::Failed;
        status.exit_node_status.error = Some("系统路由不可用".into());
        assert_eq!(status.requested_exit(), Some("new"));
        assert_eq!(
            status.exit_description().as_deref(),
            Some("已选出口 · new · 接管失败 · 系统路由不可用")
        );

        status.exit_node_status.state = ExitNodeState::Waiting;
        assert_eq!(
            status.exit_description().as_deref(),
            Some("等待出口接管 · new")
        );
        status.exit_node_status.state = ExitNodeState::Unknown;
        assert!(status.exit_description().unwrap().contains("生效状态未知"));

        status.requested_exit_node = None;
        status.exit_node_status.state = ExitNodeState::Off;
        assert_eq!(status.requested_exit(), None);
        assert_eq!(status.exit_description(), None);
        assert!(status.exit_off());
        assert!(!status.can_close_exit());
    }

    #[test]
    fn previews_signed_invites_and_blocks_expired_tokens() {
        let config = NodeConfig::init_network(
            "test network".into(),
            "relay".into(),
            hypha_config::DEFAULT_CIDR.into(),
            "127.0.0.1:51820".parse().unwrap(),
            vec![],
            true,
            None,
        )
        .unwrap();
        let cert = config.cert().unwrap();
        let addr = config.listen_addr;
        let mut invite = InviteToken {
            network_name: config.network_name.clone(),
            cidr: config.cidr.clone(),
            invite_id: 1,
            bootstrap_addrs: vec![addr],
            inviter_id: cert.node_id,
            inviter_cert: cert,
            assigned_ip: "100.64.0.2".parse().unwrap(),
            cidr_prefix: 10,
            node_name: "laptop".into(),
            is_relay: false,
            shared_secret: [33; 32],
            ca_pub: config.ca_pub().unwrap(),
            expires_at: now_unix_secs() + 600,
            signature: vec![],
            tcp_bootstrap_addrs: vec![],
        };
        let ca = config.ca_secret().unwrap().unwrap();
        hypha_crypto::sign_invite_token(&ca, &mut invite);
        let metadata = preview(&invite.to_token_string().unwrap()).unwrap();
        assert_eq!(metadata["network"], "test network");
        assert_eq!(metadata["ip"], "100.64.0.2");
        assert_eq!(metadata["tcp"], false);

        invite.tcp_bootstrap_addrs.push(addr);
        invite.expires_at = now_unix_secs() - 1;
        hypha_crypto::sign_invite_token(&ca, &mut invite);
        let token = invite.to_token_string().unwrap();
        for cli in ["hyphactl", "hyphactl.exe", "hypha", "hypha.exe"] {
            let metadata = preview(&format!("{cli} join '{token}' --name laptop")).unwrap();
            assert_eq!(metadata["expired"], true);
            assert_eq!(metadata["tcp"], true);
            assert!(metadata.get("shared_secret").is_none());
        }

        invite.node_name = "tampered".into();
        assert!(preview(&invite.to_token_string().unwrap()).is_err());
    }
}
