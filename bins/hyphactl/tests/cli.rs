use std::process::{Command, Output};

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_hyphactl"))
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn init_and_join_require_force_before_overwriting_existing_identity() {
    let temp = tempfile::tempdir().unwrap();
    let config = temp.path().join("node.toml");
    std::fs::write(&config, b"original identity").unwrap();
    for args in [
        ["init", "--name", "node"].as_slice(),
        ["join", "invalid-token"].as_slice(),
    ] {
        let output = cli()
            .arg("--config")
            .arg(&config)
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(
            stderr(&output).contains("back up node.toml, then pass --force"),
            "{}",
            stderr(&output)
        );
        assert_eq!(std::fs::read(&config).unwrap(), b"original identity");
    }
    let output = cli()
        .arg("--config")
        .arg(&config)
        .args(["init", "--name", "node", "--force"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        hypha_config::NodeConfig::load(&config)
            .unwrap()
            .cert()
            .unwrap()
            .name,
        "node"
    );
}

#[test]
fn set_requires_an_option_and_ping_rejects_zero_count() {
    for (args, diagnostic) in [
        (["set"].as_slice(), "Usage:"),
        (["ping", "peer", "-c", "0"].as_slice(), "invalid value '0'"),
    ] {
        let output = cli().args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
        assert!(stderr(&output).contains(diagnostic), "{}", stderr(&output));
    }
}

#[cfg(unix)]
fn with_stub_response(args: &[&str], request: &str, response: &str) -> Output {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;

    let temp = tempfile::tempdir().unwrap();
    let socket = temp.path().join("hypha.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = std::thread::spawn({
        let request = request.to_owned();
        let response = response.to_owned();
        move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&mut stream).read_line(&mut line).unwrap();
            assert!(line.contains(&request), "{line}");
            writeln!(stream, "{response}").unwrap();
        }
    });
    let output = cli()
        .env("RUST_LOG", "trace")
        .arg("--config")
        .arg(temp.path().join("node.toml"))
        .arg("--socket")
        .arg(socket)
        .args(args)
        .output()
        .unwrap();
    server.join().unwrap();
    output
}

#[cfg(unix)]
#[test]
fn status_json_preserves_error_payload_and_returns_failure() {
    let response = r#"{"Error":{"message":"daemon refused"}}"#;
    let output = with_stub_response(&["status", "--json"], "Status", response);
    assert!(!output.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
        serde_json::from_str::<serde_json::Value>(response).unwrap()
    );
    assert!(stderr(&output).contains("daemon refused"));
}

#[cfg(unix)]
#[test]
fn status_displays_node_versions_platforms_and_legacy_values() {
    let peer = |id, name, ip: &str| {
        serde_json::json!({
            "node_id": id, "name": name, "virtual_ip": ip, "is_relay": false,
            "direct_addr": null, "next_hop": null, "path": [], "rtt_ms": null,
            "session_established": false, "last_seen_secs_ago": 3
        })
    };
    let mut older = peer(2, "router", "10.66.0.2");
    older["software_version"] = "0.2.1".into();
    older["platform"] = "RouterOS · amd64".into();
    let response = serde_json::json!({ "Status": {
        "network_name": "mesh", "self_id": 1, "self_name": "local", "self_ip": "10.66.0.1",
        "listen_addr": "127.0.0.1:51820", "external_addr": null, "is_relay": false,
        "dns_domain": "hypha", "software_version": "0.2.2", "platform": "macOS · arm64",
        "peers": [older, peer(3, "legacy", "10.66.0.3")], "advertised_routes": [],
        "subnet_routes": [], "exit_nodes": []
    }})
    .to_string();
    let output = with_stub_response(&["status"], "Status", &response);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = String::from_utf8(output.stdout).unwrap();
    for name in [
        "VERSION",
        "PLATFORM",
        "0.2.2",
        "macOS · arm64",
        "0.2.1*",
        "RouterOS · amd64",
    ] {
        assert!(text.contains(name), "{text}");
    }
    let legacy = text
        .lines()
        .find(|line| line.starts_with("legacy"))
        .unwrap();
    assert!(
        legacy
            .split_whitespace()
            .rev()
            .take(2)
            .all(|column| column == "-"),
        "{legacy}"
    );
    let output = with_stub_response(&["status", "--json"], "Status", &response);
    assert!(output.status.success(), "{}", stderr(&output));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["Status"]["software_version"], "0.2.2");
    assert_eq!(json["Status"]["peers"][0]["platform"], "RouterOS · amd64");
    assert!(json["Status"]["peers"][1]["software_version"].is_null());
}

#[cfg(unix)]
#[test]
fn ping_requires_at_least_one_reply() {
    for (rtt, success) in [("null", false), ("1.25", true)] {
        let response = format!(
            r#"{{"Ping":{{"results":[{{"target_name":"peer","target_ip":"100.64.0.2","seq":1,"rtt_ms":{rtt},"via_relay":false,"path":[]}}]}}}}"#
        );
        let output = with_stub_response(&["ping", "peer", "-c", "1"], "Ping", &response);
        assert_eq!(output.status.success(), success, "{}", stderr(&output));
    }
}

#[test]
fn config_environment_and_completions_work_through_cli() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("mesh.toml");
    let init = cli()
        .env("HYPHA_CONFIG", &path)
        .args(["init", "--name", "env-device"])
        .output()
        .unwrap();
    assert!(init.status.success(), "{}", stderr(&init));
    let who = cli()
        .env("HYPHA_CONFIG", &path)
        .args(["whoami", "--json"])
        .output()
        .unwrap();
    assert!(who.status.success(), "{}", stderr(&who));
    let value: serde_json::Value = serde_json::from_slice(&who.stdout).unwrap();
    assert_eq!(value["name"], "env-device");
    assert!(value.get("ca_secret_hex").is_none());
    let completions = cli().args(["completions", "bash"]).output().unwrap();
    assert!(completions.status.success(), "{}", stderr(&completions));
    assert!(String::from_utf8_lossy(&completions.stdout).contains("hyphactl"));
}

#[cfg(unix)]
#[test]
fn remote_ping_json_and_crl_status_use_local_ipc() {
    let response = r#"{"RemotePing":{"from":"node-a","to":"peer","results":[{"target_name":"peer","target_ip":"100.64.0.2","seq":1,"rtt_ms":1.25,"via_relay":true,"path":["node-a","peer"]}]}}"#;
    let output = with_stub_response(
        &["ping", "peer", "-c", "1", "--from", "node-a", "--json"],
        "RemotePing",
        response,
    );
    assert!(output.status.success(), "{}", stderr(&output));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["summary"]["received"], 1);
    let response = r#"{"CrlStatus":{"seq":11,"revoked_ids":["0000000a"]}}"#;
    let output = with_stub_response(&["crl", "status", "--json"], "CrlStatus", response);
    assert!(output.status.success(), "{}", stderr(&output));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["CrlStatus"]["revoked_ids"][0], "0000000a");
}

#[test]
fn named_profiles_preserve_default_identity_and_support_offline_dns() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("node.toml");
    let socket = dir.path().join("hypha.sock");
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_hyphactl"))
            .arg("--config")
            .arg(&config)
            .arg("--socket")
            .arg(&socket)
            .args(args)
            .output()
            .unwrap()
    };
    let expect = |args: &[&str]| {
        let output = run(args);
        assert!(output.status.success(), "{args:?}: {}", stderr(&output));
        String::from_utf8(output.stdout).unwrap()
    };
    expect(&["init", "--name", "home"]);
    let original = std::fs::read(&config).unwrap();
    expect(&[
        "--profile",
        "lab",
        "init",
        "--name",
        "lab",
        "--cidr",
        "10.66.0.0/16",
        "--domain",
        "lab.test",
    ]);
    expect(&[
        "--profile",
        "lab",
        "dns",
        "add",
        "printer.lab.test",
        "192.0.2.55",
    ]);
    assert!(expect(&["--profile", "lab", "dns", "list"]).contains("192.0.2.55"));
    assert!(expect(&["profile", "list"]).contains("lab.test"));
    expect(&["--profile", "lab", "dns", "domain", "new.test"]);
    assert!(expect(&["--profile", "lab", "dns", "list"]).contains("new.test"));
    expect(&["profile", "remove", "lab"]);
    assert_eq!(std::fs::read(&config).unwrap(), original);
    assert!(!dir.path().join("profiles/lab.toml").exists());
    assert!(!run(&["--profile", "../other", "status"]).status.success());
}
