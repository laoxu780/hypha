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
fn ping_requires_at_least_one_reply() {
    for (rtt, success) in [("null", false), ("1.25", true)] {
        let response = format!(
            r#"{{"Ping":{{"results":[{{"target_name":"peer","target_ip":"100.64.0.2","seq":1,"rtt_ms":{rtt},"via_relay":false,"path":[]}}]}}}}"#
        );
        let output = with_stub_response(&["ping", "peer", "-c", "1"], "Ping", &response);
        assert_eq!(output.status.success(), success, "{}", stderr(&output));
    }
}
