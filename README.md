# Hypha — Decentralized Self-Healing Mesh VPN in Rust

> 📖 **完整中文用户手册**：请查看 [docs/USER_MANUAL.md](docs/USER_MANUAL.md)（包含 macOS / Windows / Linux / Unraid 原生插件安装、Subnet Router 子网路由、MagicDNS 自定义域名与 CIDR、离线 CA 与 FAQ）。

**Hypha** combines **Tailscale's zero-config usability & NAT traversal** with **tinc's decentralized, self-healing multi-hop mesh architecture**, designed with clean end-to-end decoupling across data plane, control plane, offline CA, pluggable transport, and a local desktop client.

Download Hypha from [GitHub Releases](https://github.com/laoxu780/hypha/releases/latest). Use the macOS DMG for your processor, the Windows x64 setup executable, or the Linux `install.sh`. For the migration from v0.1.x, manually install v0.2.0 once and keep the existing node configuration. The management command is now `hyphactl`.

## Workspace architecture

```text
hypha/
├── crates/
│   ├── hypha-protocol   # 16B wire header, NodeCert, InviteToken, CA-signed CRL, Gossip & RemotePing RPC
│   ├── hypha-crypto     # Ed25519 PKI/CRL signing, ChaCha20-Poly1305 AEAD, Noise IK stateless transport
│   ├── hypha-router     # Signed Gossip directory, CRL eviction, Dijkstra multi-hop & arbitrary-node view
│   ├── hypha-nat        # Pure-Rust RFC 5389 STUN, LAN/IPv6 interface discovery, Fake-IP filter, HolePuncher
│   ├── hypha-transport  # Pluggable Transport trait: Dual-stack UDP, TCP fallback framing, SimNetwork
│   └── hypha-node       # Modular engine: dataplane / controlplane / rpc / MagicDNS / local IPC
└── bins/
    ├── hyphad           # Headless Mesh VPN daemon with local IPC
    ├── hyphactl            # CLI client (init / invite / join / up / status / routes / ping)
    ├── hypha-ca         # Offline Root CA tool (init / extract --strip-source / issue / revoke CRL)
    └── hypha-desktop       # Desktop client, built separately from the headless workspace
```

## Key Architectural Guarantees

1. **Data Plane vs Control Plane Lock Separation**:
   - Packet forwarding uses a dedicated `DataPlaneState` snapshot. The system route worker applies OS changes independently of the control-plane lock.
2. **Native Desktop and Local IPC**
   - The native tray uses `tray-icon`. GPUI renders the desktop and onboarding windows, which release their graphics surfaces when closed. Desktop commands use `hypha.sock` on Unix or a local Windows named pipe.
   - The desktop provides device and route management, signed invites and ACL import, topology perspectives, an on-demand connectivity matrix, and cross-node ping. The desktop opens without a browser or an HTTP listener.
   - `hyphad` and `hyphactl service install` keep the legacy JSON management API disabled by default. Existing integrations can explicitly pass `--api-listen <address>` to retain `/api/mesh`, `/api/crl`, `/health`, and the other legacy endpoints.
3. **Zero-Privilege Relays + Offline Root CA (`hypha-ca`)**:
   - Extract CA signing keys offline with `hypha-ca extract --from node.toml --out ca.toml --strip-source`.
   - Issue configs offline (`hypha-ca issue`) or generate CA-signed revocation lists (`hypha-ca revoke`) applied over local IPC with `hyphactl crl apply crl.b64` and then gossiped across the mesh.
4. **Pluggable Transport (Dual-Stack IPv4/IPv6 UDP + TCP Fallback)**:
   - Native dual-socket IPv4 + IPv6 UDP with LAN/IPv6 direct discovery, peer reflection, and configurable STUN probes.
   - Optional TCP length-framed fallback for runtime traffic and initial enrollment. An inviter with `--tcp-listen` includes its TCP endpoints in new invitations.

## Quick Commands

```bash
# Test the workspace and the separately built tray client
cargo test --workspace --locked
cargo test --locked --manifest-path bins/hypha-desktop/Cargo.toml

# Start a headless daemon with TCP fallback and optional MagicDNS
sudo hyphad --tcp-listen 0.0.0.0:51820 --dns-listen 127.0.0.1:5353

# Open the desktop client
hypha --open

# Offline CA operations
hypha-ca extract --from /etc/hypha/node.toml --out ca.toml --strip-source
hypha-ca revoke --ca ca.toml --seq 1 --node-id <hex_id>

# Check for signed updates and perform atomic self-update (Ed25519 + SHA-256 verified)
hyphactl update check
hyphactl update apply
```
