# Hypha — Decentralized Self-Healing Mesh VPN in Rust

> 📖 **完整中文用户手册**：请查看 [docs/USER_MANUAL.md](docs/USER_MANUAL.md)（包含 macOS / Windows / Linux / Unraid 原生插件安装、Subnet Router 子网路由、MagicDNS 自定义域名与 CIDR、离线 CA 与 FAQ）。

**Hypha** combines **Tailscale's zero-config usability & NAT traversal** with **tinc's decentralized, self-healing multi-hop mesh architecture**, designed with clean end-to-end decoupling across data plane, control plane, offline CA, pluggable transport, and host-agnostic management UI.

## Workspace architecture

```text
hypha/
├── crates/
│   ├── hypha-protocol   # 16B wire header, NodeCert, InviteToken, CA-signed CRL, Gossip & RemotePing RPC
│   ├── hypha-crypto     # Ed25519 PKI/CRL signing, ChaCha20-Poly1305 AEAD, Noise IK stateless transport
│   ├── hypha-router     # Signed Gossip directory, CRL eviction, Dijkstra multi-hop & arbitrary-node view
│   ├── hypha-nat        # Pure-Rust RFC 5389 STUN, LAN/IPv6 interface discovery, Fake-IP filter, HolePuncher
│   ├── hypha-transport  # Pluggable Transport trait: Dual-stack UDP, TCP fallback framing, SimNetwork
│   └── hypha-node       # Modular engine: dataplane / controlplane / rpc / pure JSON api / MagicDNS / IPC
└── bins/
    ├── hyphad           # Lean headless Mesh VPN daemon (no Web UI, exposes optional JSON Access Point API)
    ├── hypha            # CLI client (init / invite / join / up / status / routes / ping)
    ├── hypha-console    # Standalone host-agnostic Web Console (N×N matrix, topology SVG, RemotePing, multi-AP)
    ├── hypha-ca         # Offline Root CA tool (init / extract --strip-source / issue / revoke CRL)
    └── hypha-tray       # Desktop client, built separately from the headless workspace
```

## Key Architectural Guarantees

1. **Data Plane vs Control Plane Lock Separation**:
   - Packet forwarding uses a dedicated `DataPlaneState` snapshot. The system route worker applies OS changes independently of the control-plane lock.
2. **Headless Access Point + Host-Agnostic Console**:
   - `hyphad --api-listen 100.64.0.1:8081` serves pure CORS-enabled JSON APIs (`/api/mesh/summary`, `/api/mesh/matrix`, `/api/mesh`, `/api/ping`, `/api/invite`, `/api/crl`, `/health`).
   - `hypha-console --listen 100.64.0.1:8080 --endpoint http://100.64.0.1:8081` (or `dist/hypha-console.html`) runs anywhere, supports multi-access-point automatic failover, an on-demand N×N connectivity matrix, NAT diagnostics, and cross-node `RemotePing`.
3. **Zero-Privilege Relays + Offline Root CA (`hypha-ca`)**:
   - Extract CA signing keys offline with `hypha-ca extract --from node.toml --out ca.toml --strip-source`.
   - Issue configs offline (`hypha-ca issue`) or generate CA-signed revocation lists (`hypha-ca revoke`) pushed to `POST /api/crl` and automatically gossiped across the mesh.
4. **Pluggable Transport (Dual-Stack IPv4/IPv6 UDP + TCP Fallback)**:
   - Native dual-socket IPv4 + IPv6 UDP with LAN/IPv6 direct discovery and zero third-party STUN by default.
   - Optional TCP length-framed fallback for runtime traffic and initial enrollment. An inviter with `--tcp-listen` includes its TCP endpoints in new invitations.

## Quick Commands

```bash
# Test the workspace and the separately built tray client
cargo test --workspace --locked
cargo test --locked --manifest-path bins/hypha-tray/Cargo.toml

# Start headless daemon with JSON Access Point + TCP fallback
sudo hyphad --api-listen 100.64.0.1:8081 --tcp-listen 0.0.0.0:51820 --dns-listen 127.0.0.1:5353

# Run standalone Web Management Console anywhere
hypha-console --listen 127.0.0.1:8088 --endpoint http://100.64.0.1:8081

# Offline CA operations
hypha-ca extract --from /etc/hypha/node.toml --out ca.toml --strip-source
hypha-ca revoke --ca ca.toml --seq 1 --node-id <hex_id>
```
