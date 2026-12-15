# AGENTS.md — Hypha AI 编程助手开发指南

## 项目概述

**Hypha** 是一个使用 Rust 编写的去中心化、自愈型 Mesh VPN。它将 Tailscale 风格的零配置体验与 NAT 穿透能力，同 tinc 风格的多跳自愈 Mesh 路由相结合，内置 Noise IK 端到端加密、离线根 CA、基于本地 IPC 的原生桌面托盘客户端，以及基于 Ed25519 签名的跨平台自动更新机制。

GitHub 仓库：`https://github.com/laoxu780/hypha`（公开仓库）。

---

## 仓库目录结构

> **重要提示**：`bins/hypha-desktop` 刻意被**排除**在根 Cargo workspace 之外，以确保无头 Linux / 静态 musl 构建无需依赖 GPUI 或托盘图形库。它独立维护自己的 `bins/hypha-desktop/Cargo.toml` 和 `bins/hypha-desktop/Cargo.lock`。

```text
hypha/
├── Cargo.toml / Cargo.lock        # 无头核心 workspace（crates/* + hyphactl、hyphad、hypha-ca）
├── crates/
│   ├── hypha-protocol             # 16B 线协议头、NodeCert、InviteToken、CRL、Gossip、ACL、本地 IPC 控制协议
│   ├── hypha-crypto               # Ed25519 PKI/CRL/ACL 签名、ChaCha20-Poly1305 AEAD、Noise IK 传输加密
│   ├── hypha-router               # 签名 Gossip 路由目录、CRL 驱逐、Dijkstra 多跳计算与迟滞防抖
│   ├── hypha-nat                  # 纯 Rust RFC 5389 STUN、LAN/IPv6 发现、UPnP/NAT-PMP、打洞引擎
│   ├── hypha-transport            # 可插拔 Transport trait：双栈 UDP、TCP 回退分帧、SimNetwork 仿真网络
│   ├── hypha-config               # node.toml 配置结构、默认路径、MagicDNS 规范化、激活路径管理
│   ├── hypha-client               # 本地 IPC 客户端（Unix socket / Windows 命名管道）与入网握手
│   ├── hypha-updater              # 纯 Rust 签名更新清单校验、HTTPS/SHA-256 下载器与原子替换回滚
│   └── hypha-node                 # 核心引擎：数据面、控制面、系统路由、MagicDNS、ACL、IPC、RPC
├── bins/
│   ├── hyphactl                      # CLI 客户端、事务化系统服务安装器、`hyphactl update check/apply`
│   ├── hyphad                     # 无头特权 VPN 后台守护进程
│   ├── hypha-ca                   # 离线根 CA 工具 + `hypha-ca release` 更新清单签名工具
│   └── hypha-desktop                 # 独立原生桌面/托盘客户端（GPUI + tray-icon，视图位于 src/views/）
├── packaging/
│   ├── macos/                     # Info.plist + build_app.sh（按 arm64 / x86_64 构建 Hypha.app、DMG 和 ZIP）
│   ├── windows/                   # build_zip.ps1 和 Inno Setup（x86_64-pc-windows-msvc + Wintun 0.14.1）
│   ├── unraid/                    # Slackware .txz 构建脚本、rc.hypha、WebGUI 页面、在线/离线 .plg
│   └── routeros/                  # RouterOS 7 容器镜像构建（amd64 + arm64）、入口脚本、.rsc 配置
└── docs/
    ├── USER_MANUAL.md             # 完整中文用户手册
    └── acl.example.toml           # 去中心化 ACL 策略示例
```

---

## 核心架构红线（禁止破坏）

1. **数据面与控制面锁分离**
   - 数据包转发（`crates/hypha-node/src/dataplane.rs`）基于 `DataPlaneState` 快照运行，严禁阻塞在控制面锁上。
   - 操作系统路由变更必须在独立路由工作线程（`crates/hypha-node/src/os_route/`）中执行。

2. **系统路由归属保护与内核状态对账**
   - 严禁删除或覆盖非 Hypha 拥有的宿主/用户自定义路由。
   - Exit Node 接管与回滚必须与真实内核路由表状态对账，在拆分路由完全移除前必须保留底层 underlay 旁路路由。

3. **默认本地 IPC，旧版 HTTP API 仅显式开启**
   - 桌面端与 CLI 默认通过本地 IPC（Unix `hypha.sock`、Windows 受限权限命名管道）与守护进程通信。
   - `hyphad` 和 `hyphactl service install` **默认关闭**旧版 JSON HTTP 管理接口，仅在显式传入 `--api-listen <addr>` 时启用。

4. **事务化系统服务激活与自动回滚**
   - `bins/hyphactl/src/service.rs` 与 `bins/hyphactl/src/activation.rs` 负责 macOS `launchd`、Linux `systemd`、Windows 计划任务的事务化安装，包含激活日志、DNS 快照、IPC 就绪探测与失败回滚。
   - 修改服务安装、身份切换或自动更新重启逻辑时，必须严格保留既有回滚保障。

5. **100% 纯 Rust 交叉编译纪律（极重要）**
   - 无头核心 crate（尤其是 `hypha-updater`、`hypha-crypto`、`hypha-transport`、`hypha-node`、`hyphactl`、`hyphad`、`hypha-ca`）**必须保持纯 Rust 实现**——严禁引入 C/C++ 或原生 TLS 依赖（如 `openssl-sys`、`ring`、`aws-lc-rs`、`zstd-sys`、`bzip2-sys` 等）。
   - `hypha-updater` 刻意采用 `ureq`（`rustls-no-provider` + `rustls-webpki-roots`）搭配 `rustls-rustcrypto`、`flate2`（`rust_backend`）、`tar` 和 `zip`（`deflate-flate2`），确保 Linux 静态 musl（`x86_64` / `aarch64`）和 Windows MSVC 交叉编译（`xwin` + `rust-lld`）在无交叉 C 编译器环境下也能顺利链接。

6. **签名自动更新安全规范**
   - 自动更新必须使用内置在 `crates/hypha-updater/src/keys.rs` 的 Ed25519 公钥，对带域前缀 `hypha-update-manifest-v2\n` 的 `update-manifest.v2.json` 及其独立签名信封 `update-manifest.v2.sig.json` 进行验签。
   - 强制远端 URL 使用 HTTPS（仅本地回环测试允许 HTTP）、强制 SemVer 防降级校验、严格校验压缩包 SHA-256 与字节大小、拒绝路径穿越（zip-slip）及符号链接逃逸，并以原子替换 + 失败回滚方式完成安装。
   - **严禁**将发布签名私钥提交至 Git（私钥必须离线保存在仓库外，例如 `~/.config/hypha-release/release-signing.toml`）。

---

## 构建、测试与验证命令

提交代码或发起 PR 前，请运行以下检查：

```bash
# 1. 无头 workspace 全量锁定测试（所有 crates + hyphactl、hyphad、hypha-ca）
cargo test --workspace --locked

# 2. 独立桌面托盘客户端锁定测试
cargo test --manifest-path bins/hypha-desktop/Cargo.toml --locked

# 3. Unraid 启动脚本与配置保存测试（需要 PHP CLI）
python3 packaging/unraid/test_rc.py

# 4. 空白字符与格式卫生检查
git diff --check
```

### Lockfile 与跨平台规范

- 只要新增或调整了 `Cargo.toml` 或 `crates/*` 中的依赖，必须**同步更新根目录 `Cargo.lock` 与 `bins/hypha-desktop/Cargo.lock`**，确保 CI 的 `--locked` 检查通过。
- CI（`.github/workflows/ci.yml`）覆盖 `ubuntu-latest`、`macos-latest`、`windows-latest` 以及 macOS 分架构（arm64 / x86_64）和 Windows MSVC 打包。平台专属代码需规范使用 `#[cfg(target_os = "...")]`、`#[cfg(unix)]`、`#[cfg(windows)]` 隔离，避免仅在特定平台触发 `dead_code` 编译警告。

---

## 版本升级与发版检查清单

升级版本号（例如 `0.1.0` → `0.1.1`）时，需同步修改以下 3 处：
1. `Cargo.toml`（`[workspace.package].version`）
2. `bins/hypha-desktop/Cargo.toml`（`[package].version`）
3. `packaging/macos/Info.plist`（`CFBundleVersion` 与 `CFBundleShortVersionString`）

发布 GitHub Release（`laoxu780/hypha`）步骤：
1. 将全平台发行包构建并校验输出至 `dist/v<版本号>/`，生成 `SHA256SUMS`。
2. 使用离线发布私钥生成并签名更新清单：
   ```bash
   hypha-ca release sign \
     --key ~/.config/hypha-release/release-2026-a.toml \
     --version <版本号> --seq <递增序号> --channel stable \
     --min-self-update <最低可自更新版本> \
     --mirror "https://github.com/laoxu780/hypha/releases/download/v<版本号>" \
     --dist-dir "dist/v<版本号>"
   hypha-ca release verify \
     --manifest "dist/v<版本号>/update-manifest.v2.json" \
     --sig "dist/v<版本号>/update-manifest.v2.sig.json" \
     --dist-dir "dist/v<版本号>"
   ```
3. 上传签名清单列出的平台发行包（含 macOS 更新 ZIP）、RouterOS 的 `hypha-routeros-amd64.tar` 与 `hypha-routeros-arm64.tar`、macOS DMG、Windows 安装程序、Linux `install.sh`、`routeros-setup.rsc`、`SHA256SUMS`、`update-manifest.v2.json`、`update-manifest.v2.sig.json`，以及顶层 Unraid 文件（`hypha.plg` + `hypha-unraid-<版本号>-x86_64-1.txz`）。

---

## 安全与文案约定

- **测试禁止改动真实宿主机状态**：自动化测试严禁修改宿主机真实路由表、`/etc/resolver`、Windows NRPT 规则或正在运行的特权 `hyphad` 服务，一律使用临时目录和平台存根（stub）。
- **禁止提交密钥与构建产物**：严禁提交 `dist/`、`target/`、`.DS_Store`、`node.toml`、`ca.toml` 及发布签名私钥。
- **语言风格约定**：
  - 核心 Rust 代码注释、CLI `--help` 文本与内部错误信息：使用简洁英文。
  - 桌面端界面（`bins/hypha-desktop/src/views/*`、托盘菜单项、面向用户的桌面通知）与 `docs/USER_MANUAL.md`：使用清晰自然的简体中文（`zh-CN`）。
