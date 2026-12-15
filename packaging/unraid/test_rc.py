#!/usr/bin/env python3
"""Exercise Unraid argument construction with isolated config and command stubs."""

import json
import os
from pathlib import Path
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent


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
    for name in ("modprobe", "sysctl", "iptables"):
        (stub / name).write_text("#!/bin/sh\nexit 1\n")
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
    ):
        (root / "hypha.cfg").write_text(contents)
        capture.unlink(missing_ok=True)
        # The noop daemon exits without creating the socket. Only its argv is under test.
        subprocess.run(["bash", str(rc), "start"], env=env, capture_output=True, timeout=6)
        argv = json.loads(capture.read_text())
        assert argv[1:5] == ["--config", str(root / "node.toml"), "--socket", str(root / "hypha.sock")], argv
        assert argv[5:] == expected, argv
        print(f"{label}: {argv[5:] or '(HTTP disabled)'}")

    (root / "hypha.pid").write_text(str(os.getpid()))
    result = subprocess.run(
        ["bash", str(rc), "status"], env=env, capture_output=True, text=True, timeout=6, check=True
    )
    assert result.stdout.splitlines()[1:] == [
        "--config", str(root / "node.toml"), "--socket", str(root / "hypha.sock"), "status"
    ], result.stdout
    print("status: dispatched to hyphactl")


def test_save_preserves_advanced_settings(root):
    php = os.environ.get("HYPHA_TEST_PHP", "php")
    source = (HERE / "include/action.php").read_text()
    source = source.replace("'/boot/config/plugins/hypha'", "__DIR__")
    source = source.replace("'/etc/rc.d/rc.hypha'", "__DIR__ . '/rc.stub'")
    handler = root / "action.php"
    handler.write_text(source)
    (root / "rc.stub").write_text("#!/bin/sh\nexit 0\n")
    (root / "rc.stub").chmod(0o700)
    config = root / "hypha.cfg"
    config.write_text('DNS_LISTEN="127.0.0.1:5353"\nTCP_FALLBACK="198.51.100.1:443"\n')
    runner = r"""
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $_POST = json_decode($argv[2], true);
        $_REQUEST = ['action' => 'save'];
        require $argv[1];
    """

    def save(fields):
        result = subprocess.run(
            [php, "-r", runner, str(handler), json.dumps(fields)],
            capture_output=True, text=True, check=True, timeout=6,
        )
        assert json.loads(result.stdout)["ok"], result.stdout
        return config.read_text()

    saved = save({"ACCEPT_ROUTES": "1"})
    assert 'DNS_LISTEN="127.0.0.1:5353"' in saved, saved
    assert 'TCP_FALLBACK="198.51.100.1:443"' in saved, saved
    saved = save({"DNS_LISTEN": "", "TCP_FALLBACK": " 198.51.100.2:443 "})
    assert 'DNS_LISTEN=""' in saved, saved
    assert 'TCP_FALLBACK="198.51.100.2:443"' in saved, saved
    print("save: omitted advanced fields preserved and explicit edits applied")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="hypha-unraid-") as directory:
        test_arguments(Path(directory))
        test_save_preserves_advanced_settings(Path(directory))
