#!/usr/bin/env python3
"""Builds a RouterOS 7 / Docker-compatible image tarball (`docker load` & RouterOS `/container/add file=...`)
without requiring a local Docker daemon.

Bundles Alpine minirootfs (for /bin/sh + mknod) + static musl `hyphad` & `hyphactl` + `entrypoint.sh`.
"""
import hashlib
import io
import json
import os
import sys
import tarfile
import time


def add_file_to_tar(tf: tarfile.TarFile, arcname: str, src_path: str, mode: int):
    with open(src_path, "rb") as f:
        data = f.read()
    info = tarfile.TarInfo(name=arcname)
    info.size = len(data)
    info.mode = mode
    info.uid = 0
    info.gid = 0
    info.uname = "root"
    info.gname = "root"
    info.mtime = int(time.time())
    tf.addfile(info, io.BytesIO(data))


def add_bytes_to_tar(tf: tarfile.TarFile, arcname: str, data: bytes, mode: int = 0o644):
    info = tarfile.TarInfo(name=arcname)
    info.size = len(data)
    info.mode = mode
    info.uid = 0
    info.gid = 0
    info.mtime = int(time.time())
    tf.addfile(info, io.BytesIO(data))


def build_image_tar(
    arch: str,
    alpine_tgz: str,
    hyphad_bin: str,
    hyphactl_bin: str,
    entrypoint_sh: str,
    out_tar: str,
):
    # 1. Build single uncompressed rootfs layer.tar (Alpine base + Hypha static binaries + entrypoint)
    layer_buf = io.BytesIO()
    with tarfile.open(fileobj=layer_buf, mode="w") as layer_tf:
        with tarfile.open(alpine_tgz, mode="r:gz") as base_tf:
            for member in base_tf.getmembers():
                fobj = base_tf.extractfile(member) if member.isfile() else None
                layer_tf.addfile(member, fobj)
        add_file_to_tar(layer_tf, "usr/local/bin/hyphad", hyphad_bin, 0o755)
        add_file_to_tar(layer_tf, "usr/local/bin/hyphactl", hyphactl_bin, 0o755)
        add_file_to_tar(layer_tf, "usr/local/bin/entrypoint.sh", entrypoint_sh, 0o755)

        # Ensure /config directory exists
        d = tarfile.TarInfo(name="config")
        d.type = tarfile.DIRTYPE
        d.mode = 0o755
        d.uid = 0
        d.gid = 0
        layer_tf.addfile(d)

    layer_bytes = layer_buf.getvalue()
    layer_sha = hashlib.sha256(layer_bytes).hexdigest()
    layer_rel = f"{layer_sha}/layer.tar"

    # 2. Image config JSON (Docker Image Spec v1.2, compatible with RouterOS 7 /container)
    created = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    cfg_obj = {
        "architecture": arch,
        "os": "linux",
        "created": created,
        "config": {
            "Env": [
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "HYPHA_CONFIG_DIR=/config",
                "HYPHA_CONFIG=/config/node.toml",
                "HYPHA_SOCKET=/run/hypha/hypha.sock",
                "HYPHA_MASQUERADE=0",
            ],
            "Entrypoint": ["/usr/local/bin/entrypoint.sh"],
            "Volumes": {"/config": {}},
            "WorkingDir": "/config",
        },
        "rootfs": {
            "type": "layers",
            "diff_ids": [f"sha256:{layer_sha}"],
        },
    }
    cfg_bytes = json.dumps(cfg_obj, separators=(",", ":")).encode("utf-8")
    cfg_sha = hashlib.sha256(cfg_bytes).hexdigest()
    cfg_name = f"{cfg_sha}.json"

    manifest = [
        {
            "Config": cfg_name,
            "RepoTags": [f"hypha-routeros:{arch}"],
            "Layers": [layer_rel],
        }
    ]
    manifest_bytes = json.dumps(manifest, separators=(",", ":")).encode("utf-8")

    # 3. Assemble final Docker-save .tar
    with tarfile.open(out_tar, mode="w") as out_tf:
        add_bytes_to_tar(out_tf, cfg_name, cfg_bytes, 0o644)
        add_bytes_to_tar(out_tf, layer_rel, layer_bytes, 0o644)
        add_bytes_to_tar(out_tf, "manifest.json", manifest_bytes, 0o644)

    size_mb = os.path.getsize(out_tar) / (1024 * 1024)
    print(f"Built RouterOS 7 container image: {out_tar} ({size_mb:.2f} MB, arch={arch})")


if __name__ == "__main__":
    if len(sys.argv) != 7:
        print(
            "Usage: build_oci_tar.py <amd64|arm64> <alpine_minirootfs.tar.gz> <hyphad> <hyphactl> <entrypoint.sh> <out.tar>"
        )
        sys.exit(1)
    if sys.argv[1] not in {"amd64", "arm64"}:
        sys.exit("Architecture must be amd64 or arm64.")
    build_image_tar(*sys.argv[1:7])
