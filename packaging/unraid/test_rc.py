#!/usr/bin/env python3
"""Exercise Unraid argument construction with isolated config and command stubs."""

import argparse
import fcntl
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile


HERE = Path(__file__).resolve().parent


def test_package_permissions(root):
    binary = root / "binary.stub"
    binary.write_text("#!/bin/sh\nexit 0\n")
    output = root / "package"
    subprocess.run(
        ["bash", str(HERE / "build_unraid_pkg.sh"), str(binary), str(binary), str(output)],
        capture_output=True, text=True, check=True, umask=0o077,
    )
    archive, = output.glob("*.txz")
    with tarfile.open(archive) as package:
        assert package.getmember(".").isdir()
        for member in package.getmembers():
            if member.isdir():
                assert member.mode == 0o755, (member.name, oct(member.mode))
    print("package: root and directory permissions are 0755")


def test_arguments(root):
    stub = root / "stub"
    stub.mkdir()
    (root / "node.toml").touch()
    capture = root / "args.json"
    (stub / "nohup").write_text(
        '#!/usr/bin/env python3\n'
        'import json, os, sys\n'
        'with open(os.environ["HYPHA_TEST_CAPTURE"], "w") as file:\n'
        '    json.dump(sys.argv[1:], file)\n'
    )
    for name, code in (("modprobe", 1), ("sysctl", 0), ("iptables", 0)):
        (stub / name).write_text(f"#!/bin/sh\nexit {code}\n")
    (stub / "ip").write_text("#!/bin/sh\nprintf 'default via 10.0.0.1 dev br0\\n'\n")
    (stub / "hyphactl").write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
    for executable in stub.iterdir():
        executable.chmod(0o700)
    script = (HERE / "rc.hypha").read_text()
    for original, replacement in (
        ("/boot/config/plugins/hypha", root),
        ("/var/run/hypha.sock", root / "hypha.sock"),
        ("/var/run/hypha.pid", root / "hypha.pid"),
        ("/var/log/hypha.log", root / "hypha.log"),
        ("/usr/local/bin/hyphactl", stub / "hyphactl"),
    ):
        script = script.replace(original, str(replacement))
    rc = root / "rc.hypha"
    rc.write_text(script)
    env = os.environ | {"PATH": f"{stub}:{os.environ['PATH']}", "HYPHA_TEST_CAPTURE": str(capture)}
    for label, contents, expected in (
        ("default", "", []),
        ("empty", 'API_LISTEN=""\n', []),
        ("explicit", 'API_LISTEN="127.0.0.1:38081"\n', ["--api-listen", "127.0.0.1:38081"]),
        ("exit", 'ADVERTISE_EXIT_NODE="1"\nEXIT_NODE="relay"\n', ["--advertise-exit-node", "--exit-node=relay"]),
    ):
        (root / "hypha.cfg").write_text(contents)
        capture.unlink(missing_ok=True)
        # The noop daemon exits without creating the socket. Only its argv is under test.
        subprocess.run(["bash", str(rc), "start"], env=env, capture_output=True, timeout=6)
        argv = json.loads(capture.read_text())
        assert argv[1:5] == ["--config", str(root / "node.toml"), "--socket", str(root / "hypha.sock")], argv
        assert argv[5:7] == ["--log-file", str(root / "hypha.log")], argv
        assert argv[7:] == expected, argv
        print(f"{label}: {argv[7:] or '(HTTP disabled)'}")

    (root / "hypha.pid").write_text(str(os.getpid()))
    result = subprocess.run(
        ["bash", str(rc), "status"], env=env, capture_output=True, text=True, timeout=6, check=True
    )
    assert result.stdout.splitlines()[1:] == [
        "--config", str(root / "node.toml"), "--socket", str(root / "hypha.sock"), "status"
    ], result.stdout
    print("status: dispatched to hyphactl")


def test_actions(root, php):
    source = (HERE / "include/action.php").read_text()
    for original, replacement in (
        ("'/boot/config/plugins/hypha'", "__DIR__"),
        ("'/etc/rc.d/rc.hypha'", "__DIR__ . '/rc.stub'"),
        ("'/usr/local/bin/hyphactl'", "__DIR__ . '/cli.stub'"),
        ("'/var/run/hypha.sock'", "__DIR__ . '/hypha.sock'"),
        ("'/var/run/hypha.pid'", "__DIR__ . '/hypha.pid'"),
        ("'/var/log/hypha.log'", "__DIR__ . '/hypha.log'"),
        ("'/sbin/runuser'", "__DIR__ . '/runuser.stub'"),
    ):
        source = source.replace(original, replacement)
    handler = root / "action.php"
    handler.write_text(source)
    (root / "rc.stub").write_text("#!/bin/sh\nprintf '%s\\n' \"$1\" >> \"$HYPHA_TEST_RC\"\nexit 0\n")
    (root / "runuser.stub").write_text('#!/bin/sh\nshift 3\nexec "$@"\n')
    (root / "cli.stub").write_text(f"#!{sys.executable}\n" + r'''import json, os, sys
from pathlib import Path
args = sys.argv[1:]
with open(os.environ["HYPHA_TEST_CLI"], "a") as capture:
    capture.write(json.dumps(args) + "\n")
if "status" in args:
    print(json.dumps({"Status": {"advertised_routes": [], "advertise_exit_node": False, "accept_routes": False, "software_version": "0.2.3", "platform": "Linux · x86_64 (Unraid)", "subnet_routes": [{"cidr": "192.0.2.0/24", "enabled": True}]}}))
elif "update" in args:
    if os.environ["HYPHA_TEST_FAIL_FLAG"] == "update":
        print("update metadata HTTP 503 Service Unavailable", file=sys.stderr)
        sys.exit(1)
    print("stub diagnostic", file=sys.stderr)
    print(json.dumps({"eligibility": {"status": "current"}}))
elif "invite" in args:
    print(json.dumps({"Invite": {"token": "hypha1_fake"}}))
elif "mesh" in args:
    print(json.dumps({"MeshSnapshot": {"nodes": [{"rx_bytes": 90, "tx_bytes": 42}]}}))
elif "ping" in args:
    print(json.dumps({"summary": {"transmitted": 3, "received": 0, "loss_percent": 100}}))
    sys.exit(1)
elif "join" in args:
    Path(args[args.index("--config") + 1]).write_text("new identity")
elif "set" in args and any(arg.startswith(os.environ["HYPHA_TEST_FAIL_FLAG"] + "=") for arg in args):
    print("stub runtime update failed")
    sys.exit(1)
''')
    for name in ("rc.stub", "cli.stub", "runuser.stub"):
        (root / name).chmod(0o700)
    config = root / "hypha.cfg"
    config.write_text('DNS_LISTEN="127.0.0.1:5353"\nTCP_FALLBACK="198.51.100.1:443"\n')
    (root / "node.toml").write_text("original identity")
    (root / "hypha.sock").touch()
    (root / "hypha.pid").unlink(missing_ok=True)
    cli_log = root / "cli.log"
    rc_log = root / "rc.log"
    runner = r"""
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $_POST = json_decode($argv[2], true);
        require $argv[1];
    """

    def call(fields, fail_flag=""):
        env = os.environ | {"HYPHA_TEST_CLI": str(cli_log), "HYPHA_TEST_RC": str(rc_log),
                            "HYPHA_TEST_FAIL_FLAG": fail_flag}
        result = subprocess.run(
            [php, "-r", runner, str(handler), json.dumps(fields)], env=env,
            capture_output=True, text=True, check=True, timeout=6,
        )
        assert not result.stderr, result.stderr
        return json.loads(result.stdout)

    result = call({"action": "save", "ACCEPT_ROUTES": "1", "ADVERTISE_ROUTES": "10.20.30.0/24", "ADVERTISE_EXIT_NODE": "1", "EXIT_NODE": "relay"})
    assert result["ok"], result
    saved = config.read_text()
    assert 'DNS_LISTEN="127.0.0.1:5353"' in saved and 'TCP_FALLBACK="198.51.100.1:443"' in saved, saved
    assert 'ADVERTISE_EXIT_NODE="1"' in saved and 'EXIT_NODE="relay"' in saved, saved
    assert rc_log.read_text().splitlines() == ["reload-nat"]
    calls = [json.loads(line) for line in cli_log.read_text().splitlines()]
    assert [args[5:] for args in calls if args[4] == "set"] == [
        ["--advertise-routes=10.20.30.0/24"], ["--accept-routes=true"],
        ["--advertise-exit-node=true"], ["--exit-node=relay"],
    ], calls
    rejected = call({"action": "save", "ADVERTISE_ROUTES": "10.20.30.0/999"})
    assert not rejected["ok"] and config.read_text() == saved, rejected
    rolled_back = call({"action": "save", "ADVERTISE_ROUTES": "10.30.40.0/24", "EXIT_NODE": "other"}, "--exit-node")
    assert not rolled_back["ok"] and config.read_text() == saved, rolled_back
    assert any(json.loads(line)[5:] == ["--advertise-routes="] for line in cli_log.read_text().splitlines())
    checked = call({"action": "save", "DNS_LISTEN": "", "TCP_FALLBACK": " 198.51.100.2:443 "})
    assert checked["restart_required"] and config.read_text() == saved, checked
    updated = call({"action": "save", "confirm_restart": "1", "DNS_LISTEN": "", "TCP_FALLBACK": " 198.51.100.2:443 "})
    assert updated["ok"], updated
    saved = config.read_text()
    assert 'DNS_LISTEN=""' in saved and 'TCP_FALLBACK="198.51.100.2:443"' in saved, saved
    assert rc_log.read_text().splitlines()[-1] == "restart"
    (root / "hypha.cfg").write_text(saved.replace('SERVICE="enable"', 'SERVICE="disable"'))
    assert call({"action": "save", "confirm_restart": "1", "API_LISTEN": "127.0.0.1:38081"})["ok"]
    assert rc_log.read_text().splitlines()[-1] == "restart"
    (root / "hypha.sock").unlink()
    previous_operations = rc_log.read_text()
    assert call({"action": "save", "confirm_restart": "1", "API_LISTEN": "127.0.0.1:38082"})["ok"]
    assert rc_log.read_text() == previous_operations
    (root / "hypha.sock").touch()
    with (root / "web-action.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        ping = call({"action": "ping", "target": "100.64.0.5"})
        assert ping["ok"] and ping["ping"]["summary"]["loss_percent"] == 100, ping
        assert call({"action": "update"})["output"] == "当前已是最新版本"
        failed_update = call({"action": "update"}, "update")
        assert not failed_update["ok"] and "HTTP 503" in failed_update["error"], failed_update
        assert not call({"action": "stop"})["ok"]
    for fields in [{"action": "save", "EXIT_NODE": "-relay"}, {"action": "invite", "name": "-node"},
                   {"action": "join", "token": "hypha1_fake", "confirm_switch": "1", "node_name": "-node"}]:
        assert not call(fields)["ok"], fields
    assert call({"action": "invite", "name": "peer"})["ok"]
    assert any("--name=peer" in json.loads(line) for line in cli_log.read_text().splitlines())
    status = call({"action": "status"})
    assert status["status"]["software_version"] == "0.2.3" and status["mesh"]["nodes"][0]["rx_bytes"] == 90, status
    assert call({"action": "save", "MANAGE_SYSTEM_ROUTES": "0"})["ok"]
    assert 'MANAGE_SYSTEM_ROUTES="0"' in config.read_text()
    assert call({"action": "set_subnet", "cidr": "192.0.2.0/24", "enabled": "0"})["ok"]
    assert not call({"action": "set_subnet", "cidr": "0.0.0.0/0", "enabled": "1"})["ok"]
    last_calls = [json.loads(line)[5:] for line in cli_log.read_text().splitlines() if '"set"' in line]
    assert last_calls[-2:] == [["--manage-system-routes=false"], ["--disable-subnet=192.0.2.0/24"]], last_calls
    refused = call({"action": "join", "token": "hypha1_fake"})
    assert not refused["ok"] and (root / "node.toml").read_text() == "original identity", refused
    joined = call({"action": "join", "token": "hypha1_fake", "confirm_switch": "1", "node_name": "joined"})
    assert joined["ok"], joined
    assert (root / "node.toml.bak").read_text() == "original identity"
    assert (root / "node.toml").read_text() == "new identity"
    assert any("--name=joined" in json.loads(line) for line in cli_log.read_text().splitlines())
    print("actions: hot routing and NAT, rollback, restart confirmation, ping and identity backup")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-php", action="store_true", help="fail when PHP CLI is unavailable")
    require_php = parser.parse_args().require_php
    php = shutil.which(os.environ.get("HYPHA_TEST_PHP", "php"))
    if not php and require_php:
        parser.error("PHP CLI is required. Install php-cli or set HYPHA_TEST_PHP to its executable.")
    with tempfile.TemporaryDirectory(prefix="hypha-unraid-") as directory:
        test_package_permissions(Path(directory))
        test_arguments(Path(directory))
        if php:
            test_actions(Path(directory), php)
        else:
            print("Skipped WebGUI action tests: PHP CLI unavailable. Install php-cli or set HYPHA_TEST_PHP.")
