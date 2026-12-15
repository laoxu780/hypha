# Hypha 全链路用户体验优化 — 产品需求与技术规格文档（PRD）

> **文档定位**：本需求文档面向**下游研发 Agent / 工程师**直接实现，按“模块命名体系 → 架构红线 → 分阶段详细需求（M0–M5，含精确文件路径、协议/交互/GPUI 架构定义、边界条件）→ 验收标准与验证命令”编写，确保无需二次猜测即可分阶段高质量交付。

---

## 1. 目标与背景（Goal Description）

**Hypha** 已具备扎实的底层架构：去中心化自愈 Mesh、Noise IK 加密、离线根 CA、本地 IPC、事务化系统服务激活与回滚、以及 Ed25519 签名的纯 Rust 跨平台自动更新。

然而从真实用户的完整生命周期（**下载安装 → 首次建网/入网 → 日常连接与切换 → 故障排查与吊销 → 升级与卸载**）审视，当前存在五大核心体验短板：
1. **模块命名层次不清**：桌面客户端叫 `hypha-tray`（听起来像附属小图标而非主程序），Windows 用户解压后易误双击控制台程序 `hypha.exe` 导致黑框闪退。
2. **破坏信任感的 P0 缺陷与安全断层**：Windows 自动更新停错计划任务名、Unraid 保存配置静默清空高级项、默认安全架构（关闭旧 HTTP API）下无法通过本地 IPC/CLI 吊销设备（CRL）、CLI 存在密钥误覆盖与静默失败隐患。
3. **桌面端 WebView 依赖与前后端割裂**：当前桌面端基于 `tao + wry`（依赖 Windows WebView2 / Linux WebKitGTK），存在 Bridge JSON 反序列化假死、macOS WKWebView 剪贴板快捷键缺失、无法零 CLI 创建新网络、后端丰富遥测未展示等问题。
4. **CLI 与系统服务运维门槛**：`sudo` 与默认配置路径冲突、`service` 生命周期命令不完整、缺少 `doctor` / `logs` / `matrix` 等诊断工具、Linux `systemd-resolved` 自动配置未落地。
5. **多平台与文档体验不齐**：Unraid WebGUI 保存配置即断线重启且缺失 Exit Node/路由表/Ping；RouterOS 脚本存在硬编码容器索引 `0` 的误删风险；macOS/Windows 缺少标准应用图标与安装包体验；用户手册滞后于新能力。

本 PRD 规划 **6 个可独立合入、逐步验证的里程碑（M0–M5）**：先定型 **方案 B 清晰分层命名**，完成核心 P0 止血，再以 **GPUI 100% 纯 Rust 重写桌面客户端**，并同步升级 CLI、Unraid/RouterOS、跨平台分发与文档，最终发布 **`v0.2.0`**。

---

## 2. 研发 Agent 必守架构红线（Non-Negotiable Constraints）

> [!CAUTION]
> 下游实现 Agent 在执行任何里程碑时，**严禁破坏**以下源自 `AGENTS.md` 的核心红线：
> 1. **数据面与控制面锁分离**：`crates/hypha-node/src/dataplane.rs` 基于 `DataPlaneState` 快照运行，严禁阻塞在控制面锁上；OS 路由变更必须在独立路由工作线程 `crates/hypha-node/src/os_route/` 中执行。
> 2. **路由归属保护与内核对账**：严禁删除或覆盖非 Hypha 拥有的宿主路由；Exit Node 切换/回滚必须保留底层 underlay 旁路路由直至拆分路由完全清除。
> 3. **默认本地 IPC**：`hyphad` 与 `hyphactl service install` 必须保持旧版 HTTP API 默认关闭，新管理能力一律优先通过本地 IPC（`ControlRequest`/`ControlResponse`）暴露。
> 4. **事务化服务激活与回滚**：修改 `service.rs` 与 `activation.rs` 时必须完整保留激活日志、DNS 快照、就绪探测与失败回滚机制。
> 5. **无头核心 100% 纯 Rust 交叉编译纪律（极重要）**：根 workspace 中的无头核心 crates 与 `hyphactl` / `hyphad` / `hypha-ca` **严禁引入任何 C/C++ 或原生 TLS 依赖**（如 `openssl-sys`、`ring`、`aws-lc-rs`、`zstd-sys`）。GPUI 桌面端 `bins/hypha-desktop` 必须**继续排除在根 Cargo workspace 外**，独立维护 `bins/hypha-desktop/Cargo.toml` 与 `bins/hypha-desktop/Cargo.lock`，避免图形栈依赖污染无头 Linux musl / Windows MSVC 静态构建。
> 6. **双 Lockfile 与多平台隔离**：调整依赖必须同时更新根 `Cargo.lock` 与 `bins/hypha-desktop/Cargo.lock`；平台专属代码严格使用 `#[cfg(...)]` 隔离且无 `dead_code` 警告。
> 7. **语言与测试安全规范**：核心 Rust 注释、CLI `--help` 与 CLI 错误信息使用简洁英文；桌面端 UI、托盘文案、桌面通知与 `docs/USER_MANUAL.md` 使用自然简体中文（`zh-CN`）。自动化测试严禁修改真实宿主机路由表、`/etc/resolver`、NRPT 或运行中的特权 `hyphad` 服务。

---

## 3. 实施路线图（Milestone Roadmap）

```mermaid
flowchart LR
    M0["M0: 模块分层重命名\n(Hypha桌面端 + hyphactl\n+ hyphad + hypha-ca)"]
    M1["M1: 核心 P0 止血与协议补齐\n(IPC CRL/Exit + Win更新修复\n+ Unraid数据保护 + CLI防误删)"]
    M2["M2: GPUI 纯 Rust 桌面端重写\n(去除WebView + 托盘常驻 + 0->1建网\n+ 遥测/Canvas图表/二维码 + 暗黑模式)"]
    M3["M3: CLI 与系统服务运维升级\n(sudo路径提示 + service生命周期\n+ ping/status/matrix + doctor/logs)"]
    M4["M4: Unraid & RouterOS 对齐\n(热更新不断线 + 功能齐平\n+ 在线更新 + RouterOS安全脚本)"]
    M5["M5: 跨平台分发与文档焕新\n(macOS图标/DMG + Win无WebView2安装包\n+ Linux安装脚本 + 手册重写)"]

    M0 --> M1
    M1 --> M2
    M1 --> M3
    M1 --> M4
    M2 --> M5
    M3 --> M5
    M4 --> M5
```

> [!TIP]
> **给下游 Agent 的执行顺序与省力原则**：
> - 先独立完成 **M0（模块重命名）** 与 **M1（核心 P0 止血与协议基座）** 并确保全量测试绿灯。
> - 由于 **M2 直接用 GPUI 重写整个 `bins/hypha-desktop` 并移除旧 HTML/JS/WebView**，**M1 不必在即将删除的旧 `main.js`/`setup.js` 上做重复修补**（所有旧桌面端 P0 缺陷作为硬性基线直接由 M2 的 GPUI 架构从根源解决）。
> - M1 完成后，**M2（GPUI 桌面端）**、**M3（CLI/服务）**、**M4（Unraid/RouterOS）** 几乎无文件冲突，可串行按序或拆分工作树并行推进，最后通过 **M5** 统一收口打包、版本升级（`v0.2.0`）与用户手册。

---

## 4. 关键产品与技术决策（Design Decisions）

> [!IMPORTANT]
> 以下关键决策已与产品负责人对齐，下游研发 Agent 直接遵循：
> 1. **模块命名体系（方案 B，升级至 `v0.2.0`）**：桌面端 `Hypha`（Linux `hypha`）、命令行 `hyphactl`、后台服务 `hyphad`、离线根 CA `hypha-ca`。`hypha-updater` 统一按新文件名安装，并在 `v0.2.0` Release Notes 中说明 `v0.1.x` 老用户覆盖安装一次完成迁移。
> 2. **桌面端全面转向 GPUI 纯 Rust 架构**：彻底告别 `tao`/`wry`/WebView2/WebKitGTK 与前端 JS Bridge，选用 `gpui`（可按需搭配 `gpui-component`）+ `tray-icon` 实现 100% Rust 桌面应用，依赖系统原生 CJK 字体回退（不内嵌大体积字体），关窗时彻底销毁 GPU 窗口表面以降低托盘常驻内存。
> 3. **Linux MagicDNS 自动配置策略（M3）**：优先探测 `systemd-resolved`（写入 `/etc/systemd/resolved.conf.d/99-hypha.conf` 并在卸载/回滚时清理）；若宿主未运行 `systemd-resolved`，不强行改写 `/etc/resolv.conf`，改为打印可直接复制的手动配置指引。
> 4. **Windows 安装包与 macOS 签名边界（M5）**：交付可离线构建的 Inno Setup (`.iss`) 脚本、`.ico`/`.icns` 图标资源与 `.dmg` 打包脚本，预留签名环境变量钩子，并在手册提供首次运行放行指引。

---

## 5. 分阶段详细需求与技术规格（Proposed Changes）

---

### Milestone 0：模块分层重命名与目录定型（方案 B）

**目标**：建立清晰直观的四层命名体系，让桌面普通用户双击 `Hypha` 即用、运维管理员通过 `hyphactl` 控制、后台服务 `hyphad` 与离线根 CA `hypha-ca` 职责分明；同时保持内部 `crates/hypha-*` 与系统服务 ID 稳定。

#### 0.1 最终命名映射表（Single Source of Truth）

| 模块角色 | 旧路径 / 包名 | 新路径 / 包名 | 各平台最终可执行文件名 | 说明 |
|---|---|---|---|---|
| **桌面图形客户端** | `bins/hypha-tray` (`hypha-tray`) | `bins/hypha-desktop` (`hypha-desktop`) | macOS: `Hypha.app/Contents/MacOS/Hypha`<br>Windows: `Hypha.exe`<br>Linux: `hypha` | 独立于根 workspace（独立 `Cargo.lock`）；`Cargo.toml` 中 `[[bin]] name = "hypha"`，macOS/Windows 打包产出 `Hypha` / `Hypha.exe` |
| **命令行管理工具** | `bins/hypha` (`hypha`) | `bins/hyphactl` (`hyphactl`) | macOS/Linux: `hyphactl`<br>Windows: `hyphactl.exe` | 根 workspace 成员，全部日常/运维/服务/更新命令入口 |
| **后台核心服务** | `bins/hyphad` (`hyphad`) | **保持不变** (`bins/hyphad`) | macOS/Linux: `hyphad`<br>Windows: `hyphad.exe` | 无头特权 Mesh VPN 守护进程 |
| **离线根 CA 工具** | `bins/hypha-ca` (`hypha-ca`) | **保持不变** (`bins/hypha-ca`) | macOS/Linux: `hypha-ca`<br>Windows: `hypha-ca.exe` | 离线根密钥、证书签发、CRL/ACL/发布清单签名 |
| **内部 Rust Crates** | `crates/hypha-*` | **保持不变** | N/A | 不改动库名，避免无收益重构 |
| **系统服务标识** | macOS `io.hypha.daemon`<br>Linux `hypha.service`<br>Windows `HyphaDaemon` | **保持不变** | N/A | 保持服务 ID 稳定，避免老版本升级残留双服务 |

#### 0.2 改动清单与技术规格

- **涉及文件**：
  - `[MODIFY]` `Cargo.toml` + 根 `Cargo.lock`
  - `[RENAME]` `bins/hypha/` → `bins/hyphactl/`（更新 `bins/hyphactl/Cargo.toml` 的 `name = "hyphactl"` 及所有自引用 help/doc/测试）
  - `[RENAME]` `bins/hypha-tray/` → `bins/hypha-desktop/`（更新 `bins/hypha-desktop/Cargo.toml` 的 `name = "hypha-desktop"`、`[[bin]] name = "hypha"` 与独立 `Cargo.lock`）
  - `[MODIFY]` `crates/hypha-updater/src/install.rs`、`crates/hypha-updater/src/lib.rs`、`crates/hypha-updater/src/manifest.rs`
  - `[MODIFY]` `bins/hypha-desktop/src/platform.rs`、`bins/hypha-desktop/src/desktop.rs`、`bins/hypha-desktop/src/main.rs`
  - `[MODIFY]` `bins/hyphactl/src/service.rs`、`bins/hyphactl/src/service/*.rs`、`bins/hyphactl/src/update.rs`
  - `[MODIFY]` `packaging/macos/Info.plist`、`packaging/macos/build_app.sh`
  - `[MODIFY]` `packaging/windows/build_zip.ps1`
  - `[MODIFY]` `packaging/unraid/build_unraid_pkg.sh`、`packaging/unraid/rc.hypha`、`packaging/unraid/include/action.php`、`packaging/unraid/Hypha.page`、`packaging/unraid/test_rc.py`
  - `[MODIFY]` `packaging/routeros/Dockerfile`、`packaging/routeros/build_oci_tar.py`、`packaging/routeros/entrypoint.sh`
  - `[MODIFY]` `.github/workflows/ci.yml`、`AGENTS.md`、`README.md`
- **关键实现细节**：
  1. **集中二进制名称常量**：在 `crates/hypha-updater/src/install.rs` 中定义统一常量函数，消除散落硬编码：
     - `cli_bin_name()` → Windows `"hyphactl.exe"` / Unix `"hyphactl"`
     - `daemon_bin_name()` → Windows `"hyphad.exe"` / Unix `"hyphad"`
     - `ca_bin_name()` → Windows `"hypha-ca.exe"` / Unix `"hypha-ca"`
     - `desktop_bin_name()` → macOS `"Hypha"` / Windows `"Hypha.exe"` / Linux `"hypha"`
     - 同步更新 `InstallLayout::detect_from_exe`、`apply_macos_bundle`（校验 `Contents/MacOS/{hyphactl,hyphad,Hypha}`）、`apply_binary_dir` 与单测。
  2. **跨二进制调用同步**：
     - 桌面端提权执行服务激活/升级/更新时，查找同目录 `hyphactl`（Windows `hyphactl.exe`）。
     - macOS `Info.plist` 将 `CFBundleExecutable` 改为 `Hypha`；登录自启项指向 `Hypha.app/Contents/MacOS/Hypha`；Windows `HKCU\...\Run\HyphaTray` 指向 `Hypha.exe`。
  3. **全仓检索清零旧二进制硬编码**：完成后用 `grep -rnE --exclude-dir=target "hypha-tray" bins/ crates/ packaging/ .github/` 确认无遗漏引用。

**M0 验收标准**：
- `cargo test --workspace --locked`、`cargo test --manifest-path bins/hypha-desktop/Cargo.toml --locked`、`python3 packaging/unraid/test_rc.py`、`git diff --check` 全部通过；CI 配置文件与新目录名完全对齐。

> **注**：以下 M1–M5 均基于 M0 完成后的新路径（`bins/hyphactl/`、`bins/hypha-desktop/`）与新命令名（`hyphactl`、`Hypha`）编写。

---

### Milestone 1：核心 P0 止血、安全闭环与协议补齐

**目标**：修复无头核心、本地 IPC、跨平台更新、Unraid 数据保存与 CLI 中的所有 P0 缺陷，为 M2/M3/M4 补齐完整的本地 IPC 协议能力。

#### 1.1 本地 IPC 协议补齐 CRL 吊销与本机 Exit Node 通告

- **痛点**：默认关闭 `--api-listen` 后，管理员无法通过本地 IPC 吊销设备；本机也无法动态开关 `advertise_exit_node`；`SetAdvertiseRoutes` 静默丢弃非法 CIDR。
- **涉及文件**：
  - `[MODIFY]` `crates/hypha-protocol/src/control.rs`
  - `[MODIFY]` `crates/hypha-node/src/engine.rs`
  - `[MODIFY]` `crates/hypha-node/src/ipc.rs`
- **规格要求**：
  1. 在 `ControlRequest` 中新增：
     ```rust
     ApplyCrl {
         crl_b64: String,
     },
     CrlStatus,
     SetAdvertiseExitNode {
         enabled: bool,
     },
     ```
  2. 在 `ControlResponse` 中新增：
     ```rust
     CrlStatus {
         seq: u64,
         revoked_ids: Vec<String>, // lowercase 8-char hex NodeId
     },
     ```
  3. 在 `ControlResponse::Status` 中补充 `#[serde(default)] advertise_exit_node: bool`（向后兼容）。
  4. `engine.rs` 处理 `ApplyCrl` 时复用现有 `handle.apply_crl(crl)` 逻辑（与 `api.rs` 一致），明确区分“Base64/反序列化非法”“验签失败”“序列号过期（stale seq）”并返回清晰错误；处理 `SetAdvertiseExitNode` 时更新运行态、广播路由更新并将 `advertise_exit_node` 持久化写入 `node.toml`。
  5. `engine.rs` 的 `SetAdvertiseRoutes` **禁止使用 `filter_map` 静默丢弃非法 CIDR**，必须逐条校验 IPv4 CIDR；任一条非法即返回 `ControlResponse::Error` 且不改动现有配置。

#### 1.2 跨平台更新与 Unraid 配置保存防数据丢失

- **涉及文件**：
  - `[MODIFY]` `bins/hyphactl/src/service/windows.rs`
  - `[MODIFY]` `bins/hyphactl/src/update.rs`
  - `[MODIFY]` `bins/hyphactl/src/service.rs`
  - `[MODIFY]` `packaging/unraid/include/action.php`
- **规格要求**：
  1. **修复 Windows 自动更新任务名错误**：将 `stop_task_for_update()` 中的 `'HyphaMeshVPN'` 改为统一常量 `TASK_NAME`（`'HyphaDaemon'`），并在单测中覆盖任务名一致性断言。
  2. **修复 Unraid 保存配置静默清空高级项**（`action.php:107-108`）：仅当 `array_key_exists('DNS_LISTEN', $_POST)` / `array_key_exists('TCP_FALLBACK', $_POST)` 时才更新对应字段，否则保留 `hypha.cfg` 原值。
  3. **修复 Unraid 上执行 `hyphactl update apply` 误改 RAMFS**：在 Linux 上检测 `/etc/unraid-version` 且存在 `/etc/rc.d/rc.hypha` 时，拒绝直接覆盖易失性 `/usr/local/bin`（除非显式传入 `--force`），明确提示用户在 Unraid WebUI `Plugins -> Check for Updates` 中升级以防重启回滚。
  4. **禁止静默吞掉服务探测错误**：`active_service_info()` 返回 `Result<Option<ActiveServiceInfo>>`；若探测失败或检测到运行中的非托管守护进程，更新完成后打印醒目提示指导用户手动重启服务。

#### 1.3 CLI 数据保护与静默失败清零

- **涉及文件**：
  - `[MODIFY]` `bins/hyphactl/src/main.rs`
  - `[MODIFY]` `bins/hypha-ca/src/main.rs`
- **规格要求**：
  1. **防密钥误覆盖**：`hyphactl init` 和 `hyphactl join` 写入前若 `config_path` 已存在，必须拒绝覆盖并提示传入 `--force`（并建议备份原 `node.toml`）。
  2. **修复 `hyphactl set` 空调用**：使用 clap `ArgGroup` 要求至少传入一个配置项，无参调用时报错并输出用法。
  3. **修复脚本退出码与 stdout 污染**：
     - `hyphactl status --json` 遇到 `ControlResponse::Error` 时仍输出 JSON 但必须以非 0 退出码结束。
     - `hyphactl ping` 当 `--count 0` 时直接校验报错；当收到 0 个有效回复（100% 丢包）时返回非 0 退出码。
     - `tracing_subscriber::fmt()` 统一输出至 `.with_writer(std::io::stderr)`，避免 `RUST_LOG` 污染 `--json` 标准输出。
  4. **修复 `hypha-ca` 隐患**：
     - `hypha-ca acl test`：解析端口失败时明确报错，严禁 `unwrap_or(0)` / `unwrap_or(443)`。
     - `hypha-ca revoke`：新增 `--from-node <node.toml>` 与 `acl sign` 对齐；`--seq` 未传时默认当前 Unix 时间戳；回显吊销节点列表时输出十六进制 `08x` 格式；将后续操作指引更新为 `hyphactl crl apply <file>`。
     - `hypha-ca issue`：新增 `--domain <suffix>` 参数，并在传入 `--bootstrap-addr` 但缺失 `--bootstrap-node` 时报错而非静默忽略。

**M1 验收标准**：
- 新增单测覆盖：`ApplyCrl`/`CrlStatus`/`SetAdvertiseExitNode` IPC 往返、`SetAdvertiseRoutes` 非法 CIDR 拒绝、Windows 任务名常量一致、`init/join` 已有文件保护、`status --json` 与 `ping` 退出码、`action.php` 保留未提交字段；`cargo test --workspace --locked` 全绿。

---

### Milestone 2：基于 GPUI 的 100% 纯 Rust 桌面客户端重写与体验跃升

**目标**：彻底用 **GPUI** 重写 `bins/hypha-desktop`，移除 `tao` / `wry` / HTML / JS / WebView2 / WebKitGTK 依赖；实现高颜值原生桌面质感、零 CLI 0→1 建网入网闭环、高效系统托盘、后端全量遥测可视化与暗黑模式。

#### 2.1 GPUI 技术架构与工程约束

- **依赖策略（`bins/hypha-desktop/Cargo.toml`）**：
  - **移除**：`tao`、`wry`、`bins/hypha-desktop/ui/*`、`bins/hypha-desktop/tests/desktop-dom.mjs`。
  - **引入**：`gpui`（锁定与当前 Rust 工具链兼容的稳定版本；可选搭配 `gpui-component` 提供现代输入/弹窗/下拉/表格组件，或以 GPUI 原生组件实现）、`tray-icon`（系统托盘与原生菜单）、`qrcode`（纯 Rust 二维码矩阵生成，零 C 依赖）、既有 `hypha-client` / `hypha-config` / `hypha-protocol` / `hypha-updater`。
  - **严格隔离**：保持 `bins/hypha-desktop` 不在根 `Cargo.toml` workspace 中，独立维护 `bins/hypha-desktop/Cargo.lock`。
- **推荐模块目录结构（`bins/hypha-desktop/src/`）**：
  - `[KEEP & ADAPT]` `desktop.rs`（核心业务服务：配置读写、邀请解析、事务化提权激活、更新检查、诊断包生成、系统 DNS 探测）、`platform.rs`（OS 提权、自启、系统通知、剪贴板、友好取消授权错误映射）、`tray.rs`、`icon.rs`
  - `[NEW]` `app_state.rs`：全局 `Entity<AppState>`（驱动所有视图响应式刷新，管理 IPC 轮询、更新检查、Toast 通知队列、窗口句柄跟踪）
  - `[NEW]` `theme.rs`：语义化浅色/深色主题令牌（Surface、Card、Border、TextPrimary/Muted、Accent、Success、Warn、Danger），支持 `跟随系统`（订阅 GPUI `WindowAppearance`）/ `浅色` / `深色` 三态持久化
  - `[NEW]` `views/setup.rs`：首次启动/建网/入网/切换网络向导窗口
  - `[NEW]` `views/main_window.rs`：主窗口框架（侧边栏 + 顶部/浮层 Toast + 快捷键分发 + 全局离线空状态）
  - `[NEW]` `views/devices.rs`：设备页（本机身份卡 + `canvas` 实时流量图 + 筛选搜索 + 可展开设备详情 + Ping 诊断卡）
  - `[NEW]` `views/routes.rs`：路由与出口页（Exit Node 选择 + 本机 Exit Node 开关 + 远端路由表 + CIDR 编辑器）
  - `[NEW]` `views/topology.rs`：拓扑与诊断页（`canvas` 矢量拓扑图 + N×N 矩阵 + Dijkstra 路由表）
  - `[NEW]` `views/settings.rs`：设置与安全页（偏好/主题、更新、ACL/CRL、服务生命周期与卸载、日志过滤与脱敏导出）
  - `[NEW]` `views/invite_modal.rs`：邀请设备弹窗（实时校验 + 明文邀请码 + `canvas` 矢量二维码）
  - `[NEW]` `views/widgets.rs`：复用的轻量纯 Rust 控件（Badge、CopyButton、ConfirmDialog、ToastOverlay、Spinner、SparklineCanvas、QrCodeCanvas）

#### 2.2 关键底层架构规格（防踩坑必读）

1. **无窗口后台常驻与托盘事件循环集成（核心架构要点）**：
   - **macOS**：`Info.plist` 保持 `LSUIElement=true`（无 Dock 图标的 Accessory 模式）；应用启动时不强制退出无窗口状态（配置 GPUI `Application` 在最后一个窗口关闭时**保持运行**而非 `quit`）。
   - **销毁窗口释放 GPU 内存**：当用户关闭主窗口或引导窗口时，**真正销毁 GPUI Window**（释放 Metal/DirectX/Vulkan 渲染表面与显存），仅在 `AppState` 中清除窗口引用；再次从托盘打开时按需重建窗口并聚焦；若窗口当前处于最小化状态，则恢复并置顶激活。
   - **托盘与 GPUI 线程桥接**：`tray-icon` 菜单事件与图标点击事件通过异步无锁 channel（如 `async-channel` / `flume`）投递给 GPUI 主线程上的 `cx.spawn(...)` 循环，统一触发 `AppState` 更新或 `cx.open_window(...)`，严禁在非主线程直接操作 UI。
2. **原生中文字体渲染与剪贴板/输入法**：
   - 不内嵌十几 MB 中文字体文件；依靠 GPUI 系统字体引擎（macOS CoreText、Windows DirectWrite、Linux Fontconfig）指定系统无衬线 UI 字体栈（macOS 优先 `.AppleSystemUIFont` / `PingFang SC`，Windows 优先 `Microsoft YaHei UI` / `Segoe UI`，Linux 优先 `Noto Sans CJK SC` / `sans-serif`），等宽信息（IP/CIDR/Node ID/日志）使用系统等宽字体。
   - 完整绑定平台标准文本编辑快捷键（macOS `cmd-c`/`cmd-v`/`cmd-x`/`cmd-a`/`cmd-z`，Windows/Linux `ctrl-*`），彻底根除旧版 macOS 无法 `Cmd+V` 粘贴邀请码的问题。
3. **后台轮询节能与状态变化通知**：
   - 当无任何可见窗口（纯托盘常驻）时，IPC 轮询间隔自动放宽至 **5 秒**；有打开窗口时保持 **2 秒**。
   - 系统 DNS 探测（`verify_system_dns`）节流：仅在连接状态变化、DNS 地址变化或间隔 ≥ 30 秒时触发，避免高频系统解析。
   - 后台运行时若检测到意外掉线、Exit Node 进入 `Failed` 或健康状态降级，触发一次去重系统通知。
4. **友好化提权取消与跨平台路径检测**：
   - `platform.rs` 捕获 macOS AppleScript `User canceled` / `(-128)` 与 Windows UAC `1223`，映射为简洁简体中文 `"已取消管理员授权，可稍后重试"`。
   - macOS 启动时检测是否位于 `/AppTranslocation/` 或 `~/Downloads`，若是则在主窗口显示温和提示横幅建议拖入「应用程序」文件夹。

#### 2.3 首启引导窗口（`views/setup.rs`）

1. **三种清晰启动模式（消除旧版锁死陷阱）**：
   - **模式 A：已有已保存配置且后台服务离线（非切换网络）**：展示清晰的「启动已保存网络」卡片（显示网络名、设备名、虚拟 IP 与主按钮「启动后台服务」），下方提供次级按钮「切换或加入其他网络」再展开建网/入网表单。
   - **模式 B：加入已有网络（首次默认标签）**：粘贴邀请码或 `hyphactl join …` / `hypha join …` 命令（扫描任意 token 中首个 `hypha1_` / `hypha2_`），即时解析预览目标网络/IP/过期时间；支持实时校验本机设备名（合法 DNS 标签 `[a-z0-9-]`，最长 63 字符，非法就地高亮提示）；支持点击选择或拖拽导入离线 `node.toml` 并在预览卡中展示网络名、虚拟 IP、证书到期时间与是否含 CA 私钥。
   - **模式 C：创建新网络（新增零 CLI 建网标签）**：填写网络名称（默认 `my-mesh`）、本机设备名（默认规范化本机 hostname）、可折叠高级项（虚拟网段 CIDR 默认 `100.64.0.0/10`、MagicDNS 后缀默认 `hypha`）。提交后调用 `hypha-config` 本地生成 CA 密钥与初始 `node.toml.pending`，走既有事务化提权激活与回滚流程。
2. **修复首启记忆逻辑**：`preferences.offered_setup` 仅在以下任一情况持久化为 `true`：① 成功完成建网/入网；② 用户显式点击「稍后设置 / 最小化到托盘」。直接关闭未完成的引导窗不再永久静默跳过。
3. **激活进度与完成态**：三步激活进度带动画加载指示器；激活进行中点击关闭窗口时在窗内弹出温和提示而非静默无响应；完成页提供「复制虚拟 IP」「复制 MagicDNS」独立反馈（2.5 秒后自动复位）及「打开主界面」「最小化到托盘」。

#### 2.4 系统托盘与状态图标（`tray.rs`、`icon.rs`）

1. **高频操作前置与即时反馈**：
   - 一级菜单直接置顶：`本机：<name> · <ip>（点击复制）`，点击复制并发送轻量系统通知确认；保留 `本机详情` 子菜单复制 MagicDNS 与外网反射端点。
   - 所有托盘复制项（本机、设备、子网 CIDR）均触发系统通知反馈结果。
2. **动态精简菜单**：
   - 健康无告警时**隐藏**“查看异常与修复…”项（不再显示灰显占位行）。
   - 缩短 `出口节点` 与 `局域网子网路由` 子菜单标题（如 `出口节点：gateway` / `出口节点：未启用`），详细异常放进子菜单首行或主窗口。
   - `我的设备` 子菜单按在线优先排序，超过 15 台时底部提供「在主界面查看全部 N 台设备…」。
   - 新增快捷项：`邀请设备…`（仅 CA 节点显示）、`复制诊断包`。
3. **6 态清晰图标 + 更新角标**（`icon.rs`）：
   - 独立区分：`ConnectedDirect`（直连绿）、`ConnectedRelay`（中继青）、`ConnectedExitNode`（全局出口紫/蓝外环带出口标识）、`DegradedWarning`（橙色 `!` 徽标）、`Connecting`（中性半透明）、`Disconnected`（灰度）。
   - 检测到未忽略的新版本时，在图标右上角叠加清晰圆点角标。

#### 2.5 主窗口四页功能规格（`views/main_window.rs` 及各子页）

1. **全局框架与交互**：
   - 左侧导航栏（`设备`、`路由与出口`、`拓扑与诊断`、`设置与安全`），底部展示当前版本号（有更新时在「设置与安全」旁显示圆点）与本机连接状态卡（实时 `↓/↑` 速率 + `暂停/恢复连接`）。
   - **浮动 Toast 体系**：所有成功/错误通知以浮层 Toast 显示在右下角/右上角，**均带 `×` 关闭按钮**（不再挤占内容高度，错误不再永久粘死）；警告横幅中的“查看后台日志”可直接点击跳转并定位至日志区。
   - **全局离线态引导**：后台服务离线时，在 `设备`、`路由与出口`、`拓扑与诊断` 任意页均展示统一离线卡片与一键启动/修复入口。
   - **快捷键**：`Esc` 关闭弹窗/Ping 面板、`Cmd/Ctrl+1..4` 切页、`Cmd/Ctrl+,` 打开设置、`Cmd/Ctrl+K` 聚焦设备搜索。
2. **设备页（`views/devices.rs`）**：
   - **本机身份卡**：可复制 MagicDNS 与虚拟 IP、CA 标签、网段 CIDR、运行时长（`uptime_secs`）、累计流量（`total_rx_bytes` / `total_tx_bytes`）+ **GPUI `canvas` 实时流量折线图**（消费 `MeshSnapshot.traffic_history`）。
   - **搜索与筛选胶囊**：`全部` / `在线` / `直连` / `中继` / `出口` / `离线`。
   - **可展开设备详情面板**：点击设备行展开，完整展示后端已返回的字段：十六进制 Node ID（`id_hex` + 一键复制）、传输能力标签（`capabilities`）、直连地址或中继路径链（`direct_addr` / `path`）、实时速率（`rx_bps`/`tx_bps`）与累计流量、离线设备“最后在线 X 分钟前”（`last_seen_secs_ago`）、设备通告子网、以及一键 Ping 按钮。
   - **Ping 诊断卡**：右上角带 `×` 关闭按钮，末尾输出汇总行（发送/收到/丢包率/最小-平均-最大 RTT）。
   - **非 CA 节点说明**：禁用「＋ 邀请设备」时清晰标明“仅持有 CA 密钥的节点可签发邀请码”。
3. **路由与出口页（`views/routes.rs`）**：
   - **全局出口节点选择**：无可用出口节点时显示清晰操作指引。
   - **本机作为出口节点开关**：新增卡片绑定 `ControlRequest::SetAdvertiseExitNode`，附转发与 NAT 提示。
   - **局域网子网路由**：展示远端路由表与 `accept_routes` 开关；在 macOS/Windows 上若 `accept_routes_mode` 为 `tunnel_only` / `unavailable`，以提示卡清晰说明平台自动 OS 路由边界。
   - **本机通告子网编辑器**：前端即时校验每条 IPv4 CIDR，编辑后提供「保存通告」与「取消修改」。
4. **拓扑与诊断页（`views/topology.rs`）**：
   - **GPUI `canvas` 自绘 Mesh 拓扑图**：含图例（实线=直连、虚线=中继、绿点=在线、灰点=离线、紫标=Exit Node）；离线节点以虚线边框+低不透明度区分；多跳连线采用轻弧度贝塞尔曲线防遮挡；点击节点切换观测视角时显示加载态。
   - **N×N 连通矩阵与 Dijkstra 表**：矩阵显示“采集时间 HH:MM:SS”、一键刷新与颜色图例，实测 Ping 结果卡可手动关闭；Dijkstra 表展示 `cost_ms` 列并支持点击复制目标 IP。
5. **邀请设备弹窗（`views/invite_modal.rs`）**：
   - 实时校验设备名与可选固定 IP；当固定 IP 为空时自动禁用并取消勾选“替换占用同 IP 的旧设备”。
   - 生成成功后同时展示：**可滚动只读明文邀请码** + **纯 Rust `qrcode` + GPUI `canvas` 矢量二维码** + 两个独立按钮（「复制邀请码」「复制 CLI 命令 `hyphactl join …`」）并分别弹出明确复制提示。
6. **设置与安全页（`views/settings.rs`）**：
   - **通用偏好**：登录后自动启动、自动检查更新、外观主题（`跟随系统` / `浅色` / `深色`）、托盘点击设备默认复制项、外网反射端点展示。
   - **软件更新**：展示当前版本、上次检查时间（`last_checked_at`）、更新状态；点击「检查更新」必给 Toast 反馈；点击「立即更新」先弹二次确认框；存在被忽略版本时支持一键「恢复提示」。
   - **安全策略（ACL & CRL）**：ACL 完整展示 `seq`、`mode`、`default_action`、`rule_count`、`allowed_packets`、`denied_packets` 与文件导入；新增 **设备吊销列表（CRL）** 卡片展示 `seq` 与已吊销节点数，并支持导入 CA 签名 CRL 文件（调用 `ControlRequest::ApplyCrl`）。
   - **维护与生命周期**：切换网络、重装/升级后台服务（成功后按钮切为「完成」）、**卸载后台服务**（二次确认，调用 `hyphactl service uninstall`）、**退出当前网络**（卸载服务并备份清理本地配置）、打开配置目录、macOS 专属「安装 `hyphactl` 到 PATH」。
   - **后台日志与诊断**：支持日志级别筛选（全部 / WARN / ERROR）、关键词过滤、自动滚动开关、复制诊断包与**导出脱敏诊断报告（.txt，默认打码外网 IP 后两段）**。

**M2 验收标准**：
- `bins/hypha-desktop/Cargo.toml` 无任何 `tao` / `wry` / WebView 依赖，仓库中无遗留 `bins/hypha-desktop/ui/` 静态前端文件。
- 使用 `#[gpui::test]`（`TestAppContext`）与 Rust 单元测试覆盖：建网/入网校验与已有配置离线态、设备筛选与详情展开、本机 Exit Node 开关、CRL 导入、二维码矩阵生成、Toast 弹出与关闭、主题切换、`AppState` 后台轮询节流。
- `cargo test --manifest-path bins/hypha-desktop/Cargo.toml --locked` 全绿；同步更新 `.github/workflows/ci.yml` 与 `AGENTS.md`（移除 Node `happy-dom` 与 WebKitGTK 步骤）。

---

### Milestone 3：CLI（`hyphactl`）与系统服务运维体验升级

**目标**：让开发者、服务端运维和自动化脚本用户使用 `hyphactl` 像现代云原生 CLI 一样顺手、清晰、可脚本化。

#### 3.1 补齐 IPC 能力与高频 CLI 增强

- **涉及文件**：
  - `[MODIFY]` `bins/hyphactl/src/main.rs`
  - `[MODIFY]` `crates/hypha-client/src/ipc.rs`
- **规格要求**：
  1. **支持环境变量默认配置**：`--config` 支持读取 `HYPHA_CONFIG`、`--socket` 支持读取 `HYPHA_SOCKET`（clap `env`），简化 Unraid / Docker / RouterOS / 服务器运维。
  2. **新增 `hyphactl crl` 子命令**：
     - `hyphactl crl apply <FILE_OR_B64>`（支持文件路径或直接传入 Base64 字符串，支持 `--json`）
     - `hyphactl crl status [--json]`
  3. **增强 `hyphactl join`**：新增 `--public <IP:PORT>`（可重复）直接写入 `public_endpoints`，彻底消灭手动 `sed` 修改 `node.toml`。
  4. **增强 `hyphactl set`**：新增 `--advertise-exit-node <true|false>`；帮助文本明确标注 `true|false` 用法并说明“变更持久化到 `node.toml`”；对 `connect`/`disconnect` 说明“仅影响当前运行态”。
  5. **增强 `hyphactl status`**：
     - 节点列表默认自适应列宽，展示 `NAME`、`ID (hex)`、`VIRTUAL IP`、`STATE`、`PATH/HOP`、`RTT`、`FLAGS (relay/exit)`。
     - 头部展示 `Accept Routes Mode`、`Advertise Exit`、`Legacy API`（仅开启时显示）。
     - 新增 `--verbose` / `-v`（附加 `direct_addr`、`last_seen`、实时/累计流量）与 `--watch [SECS]` / `-w`（清屏实时刷新）。
  6. **增强 `hyphactl ping`**：
     - 新增 `--from <NODE>` 调用 `ControlRequest::RemotePing`。
     - 输出结尾打印统计汇总（`transmitted / received / loss% / min-avg-max ms`）；支持 `--json`。
  7. **新增 `hyphactl matrix [--json]`**：调用 `ControlRequest::MeshMatrix` 输出清晰 ASCII 表格（`D(12ms)` / `R(45ms)` / `X`）。
  8. **增强 `hyphactl invite`**：支持 `--json` 和 `--token-only`；人类可读模式显示本地/UTC 格式化过期时间。
  9. **补齐全局 `--json` 与准确帮助文案**：为 `routes`、`ping`、`invite`、`acl status`、`crl status`、`service status` 统一提供 `--json`；修正全局 `--help` 使其反映各平台真实默认路径，修正 `crates/hypha-client/src/ipc.rs` 连接失败报错（提示检查 `hyphactl service status` 与 `sudo` 配置目录差异，Windows 不再误报“旧版 loopback IPC”）。
  10. **对齐 `init`/`join` 后续指引与跨二进制默认值**：完成后同时提示前台运行（`hyphactl up`）与后台安装（`sudo hyphactl service install`）。

#### 3.2 `hyphactl service` 全生命周期与防坑升级

- **涉及文件**：
  - `[MODIFY]` `bins/hyphactl/src/service.rs`
  - `[MODIFY]` `bins/hyphactl/src/activation.rs`
  - `[MODIFY]` `bins/hyphactl/src/service/linux.rs`
  - `[MODIFY]` `bins/hyphactl/src/service/macos.rs`
  - `[MODIFY]` `bins/hyphactl/src/service/windows.rs`
- **规格要求**：
  1. **前置权限检查与 `SUDO_USER` 智能提示**：
     - `service install / uninstall / start / stop / restart` 执行前先校验管理员权限（Unix `geteuid() == 0`，Windows 管理员 token），权限不足直接给出明确指引（`Please run with sudo ...` / `Run as Administrator`）。
     - 在 Unix 下以 root 运行且未显式传入 `--config`（且无 `HYPHA_CONFIG`）时，若 root 目录不存在 `node.toml`：若存在 `/etc/hypha/node.toml` 则自动提示或使用；若存在 `SUDO_USER` 且原用户配置目录存在 `node.toml`，明确报错并打印可直接复制的 `sudo hyphactl --config <user_path> service install` 命令。
  2. **新增 `service start | stop | restart`**：无需每次重跑 `service install`（避免丢失之前的 `--api-listen` 等参数）。
  3. **增强 `service status` 与 `service uninstall`**：
     - `service status`（支持 `--json`）展示：运行状态（Linux 兼容 `activating`/`deactivating` 不再报错）、PID、配置文件路径、IPC socket 路径、二进制路径、日志文件路径、MagicDNS 配置、是否存在待恢复激活日志、IPC 健康状态。
     - `service uninstall` 输出清晰结果（成功卸载 / 当前未安装）；新增 `--force` 允许在原 `node.toml` 已删除时强制清理残留服务。
  4. **补齐 `service install` 参数对齐**：新增 `--advertise-exit-node`、`--exit-node`、`--no-dns`、`--accept-routes <true|false>`；在 macOS 上安装新版本时清理 `/private/var/db/io.hypha.daemon/` 下早期的过期 `hyphad-<sha256>` 孤儿文件（保留当前与回滚所需版本）。
  5. **落地 Linux `systemd-resolved` 分流 DNS**：
     - 探测 `systemd-resolved` 活跃状态，写入受 Hypha 管理的 `/etc/systemd/resolved.conf.d/99-hypha.conf`（配置 `DNS=<addr>` 与 `Domains=~<domain>`）并在 `uninstall` / 回滚时按事务清理；若未启用 `systemd-resolved`，打印精准可执行的手动配置步骤。
  6. **统一语言风格与帮助隐藏**：将 `activation.rs` 中面向 CLI 的中文报错改为简洁英文（桌面端按错误模式本地化展示）；在 `hyphactl service install --help` 中隐藏桌面内部参数 `--activate-pending` / `--recover`，当 `ensure_idle()` 触发恢复阻塞时在错误提示中明确写出恢复命令。

#### 3.3 自动更新体验与排障工具箱

- **涉及文件**：
  - `[MODIFY]` `bins/hyphactl/src/update.rs`
  - `[MODIFY]` `crates/hypha-updater/src/http.rs`
  - `[MODIFY]` `bins/hyphactl/src/main.rs`
- **规格要求**：
  1. **`hyphactl update` 升级**：
     - 下载前预检目标安装路径写权限与服务重启权限，不足时立即中止并提示提权。
     - 下载过程支持进度回调（终端 TTY 显示进度条与 MB 单位，非 TTY 简洁日志）；`update check` 展示发布时间、包体积与 SHA-256 摘要；`update apply` 支持 `--dry-run` 与 `--json`；CLI 更新桌面包时若检测到桌面端 `Hypha` 正在运行，提示重启桌面应用。
  2. **新增 `hyphactl doctor [--json]`**：一键检查并输出分级报告（`OK` / `WARN` / `FAIL`）：
     - 配置文件存在性与证书有效期（临期提前 30 天预警）、是否仍保留 `ca_secret_hex`
     - IPC 连通性与后台服务状态、是否存在未清理激活日志
     - TUN 接口状态、STUN/公网反射与 NAT 连通概览
     - MagicDNS 解析实测（本机域名解析到本机虚拟 IP）
     - 常见代理 Fake-IP 冲突检测（检测 `198.18.0.0/15` 等异常路由或 DNS 劫持迹象，给出修复建议）
  3. **新增 `hyphactl logs [-f] [-n <LINES>]`**：自动定位当前平台后台日志（macOS `/var/log/hypha.log`、Linux `journalctl -u hypha`、Windows `<config_dir>/hyphad.log`、Unraid `/var/log/hypha.log`）。
  4. **新增 `hyphactl whoami [--json]` 与 `hyphactl completions <bash|zsh|fish|powershell>`**（引入纯 Rust `clap_complete`）。

**M3 验收标准**：
- `cargo test --workspace --locked` 全绿；新增单测覆盖 `hyphactl doctor` 存根诊断、`service` 权限与 `SUDO_USER` 解析、`systemd-resolved` drop-in 生成与回滚（基于临时目录）、`hyphactl update` 权限预检与进度回调。

---

### Milestone 4：Unraid WebGUI 与 RouterOS 容器体验对齐

**目标**：消除 NAS 与软路由场景下的断线风险、安全隐患和功能缺口，让 Unraid 用户享有与桌面端接近的管理体验。

#### 4.1 Unraid WebGUI 全面升级

- **涉及文件**：
  - `[MODIFY]` `packaging/unraid/Hypha.page`
  - `[MODIFY]` `packaging/unraid/include/action.php`
  - `[MODIFY]` `packaging/unraid/rc.hypha`
  - `[MODIFY]` `packaging/unraid/build_unraid_pkg.sh`
  - `[MODIFY]` `packaging/unraid/test_rc.py`
- **规格要求**：
  1. **热更新不断线**：保存 `ADVERTISE_ROUTES`、`ACCEPT_ROUTES`、`ADVERTISE_EXIT_NODE`、`EXIT_NODE` 时，除写入 `hypha.cfg` 持久化外，若守护进程在线，优先通过 `hyphactl set` 热生效（仅当修改需要重启的参数如 `DNS_LISTEN`/`TCP_FALLBACK` 或切换 `SERVICE` 开关时才提示并执行 `rc.hypha restart`）。
  2. **高危操作防误触与备份**：
     - 点击「停止」「重启」时弹出确认提示（提醒若当前正通过 Hypha 远程访问 Unraid，停服将导致断连）。
     - 已加入网络（`has_config=true`）时将「加入/切换网络」折叠在二级面板中，提交前二次确认，并在覆盖 `/boot/config/plugins/hypha/node.toml` 前自动备份 `node.toml.bak`。
  3. **功能对齐**：
     - `rc.hypha` 新增对 `ADVERTISE_EXIT_NODE`、`EXIT_NODE` 配置项的支持。
     - `Hypha.page` 新增：高级设置折叠区（显式展示并保存 `DNS_LISTEN`、`TCP_FALLBACK`、`ADVERTISE_EXIT_NODE`、选择远端 `EXIT_NODE`）、远端子网路由表、单节点 Ping 按钮（通过 `action.php` 新增 `ping` 接口调用 `hyphactl ping --json`）、CA 节点邀请码生成、ACL 状态展示、当前版本与在线更新提示；LAN 网段检测兼容 `br0 | bond0 | eth0` 并提供「一键填入本机网段」按钮，移除硬编码 `192.168.16.0/24`。
  4. **前端健壮性与安全**：
     - 所有设备名、IP、路径渲染全部走安全 DOM 节点（`textContent`）或严格 HTML 转义，消除 `innerHTML` 注入风险。
     - 所有提交/启停按钮增加请求中 `disabled` + loading 文案，防止双击并发执行。
     - 轮询优化：网络异常时在页面顶部展示柔和提示；日志区仅在用户未选中文本且滚动条在底部时自动刷新，默认展示最近 100 行；虚拟 IP 与 MagicDNS 支持点击复制。
  5. **SSH 运维便利与构建对齐**：
     - `build_unraid_pkg.sh` 自动从根 `Cargo.toml` 读取版本号写入 `.plg` 与 changelog；安装 `/etc/profile.d/hypha.sh` 预设 `HYPHA_CONFIG=/boot/config/plugins/hypha/node.toml` 与 `HYPHA_SOCKET=/var/run/hypha.sock`，让管理员在 Unraid SSH 中直接敲 `hyphactl status` 即可运行。

#### 4.2 RouterOS 7 容器加固

- **涉及文件**：
  - `[MODIFY]` `packaging/routeros/routeros-setup.rsc`
  - `[MODIFY]` `packaging/routeros/build_oci_tar.py`
  - `[MODIFY]` `packaging/routeros/entrypoint.sh`
  - `[MODIFY]` `packaging/routeros/Dockerfile`
- **规格要求**：
  1. **消除容器编号误删风险**：给容器添加 `comment="hypha"`，全部 `/container/start 0`、`/container/stop 0`、`/container/remove 0` 替换为 `[find comment="hypha"]`。
  2. **消除硬编码私网与虚拟 IP**：使用清晰占位变量（`:local hyphaIp "<节点虚拟IP>"`、`:local lanSubnet "<局域网网段>"`），并支持 `HYPHA_DNS_LISTEN=auto`（在 `entrypoint.sh` 中读取 `node.toml` 自动绑定 `<本机虚拟IP>:53`）。
  3. **统一构建与 NAT 行为**：确保 `build_oci_tar.py` 与 `Dockerfile` 行为一致（或在 `routeros-setup.rsc` 中完整给出 LAN + WAN masquerade 规则并在 `entrypoint.sh` 中明确打印是否启用了容器内 NAT，不静默跳过）。
  4. **容器内 CLI 零参数体验**：镜像内置 `HYPHA_CONFIG=/config/node.toml` 与 `HYPHA_SOCKET=/run/hypha/hypha.sock`，进入容器 shell 直接执行 `hyphactl status` 即可工作。

**M4 验收标准**：
- `python3 packaging/unraid/test_rc.py` 扩展覆盖 `ADVERTISE_EXIT_NODE` / `EXIT_NODE` / `action.php` 行为测试并通过；`routeros-setup.rsc` 无任何硬编码容器索引 `0` 与个人网段；`entrypoint.sh` 通过 `sh -n` 语法校验。

---

### Milestone 5：跨平台分发打包与用户手册全面焕新

**目标**：充分发挥 GPUI 零 WebView 运行时依赖的优势，打磨三端安装包与图标体验，将版本升级至 `0.2.0`，文档与真实软件 100% 同步。

#### 5.1 macOS 分发体验升级

- **涉及文件**：
  - `[NEW]` `packaging/macos/gen_icon.py`（纯脚本生成 `AppIcon.icns`，保持零重型依赖）
  - `[MODIFY]` `packaging/macos/Info.plist`
  - `[MODIFY]` `packaging/macos/build_app.sh`
- **规格要求**：
  1. 为 `Hypha.app` 生成并嵌入正式 `Contents/Resources/AppIcon.icns`，在 `Info.plist` 中配置 `CFBundleIconFile`，`CFBundleExecutable` 为 `Hypha`。
  2. `build_app.sh` 打包 `Hypha`、`hyphactl`、`hyphad`、`hypha-ca` 进 `Contents/MacOS/`，并支持输出包含 `/Applications` 快捷方式的 `.dmg`（继续保留 `.zip` 以兼容现有自动更新资产名 `hypha-macos-arm64.zip` / `hypha-macos-x64.zip`）。

#### 5.2 Windows 与 Linux 分发体验升级

- **涉及文件**：
  - `[NEW]` `packaging/windows/hypha.iss`（Inno Setup 安装包脚本）
  - `[NEW]` `packaging/windows/gen_ico.py` + `[NEW]` `bins/hypha-desktop/build.rs`（条件嵌入 `.ico` 与版本信息）
  - `[MODIFY]` `packaging/windows/build_zip.ps1`
  - `[NEW]` `packaging/linux/install.sh` + `[NEW]` `packaging/linux/hypha-desktop.desktop`
- **规格要求**：
  1. **Windows（彻底免 WebView2 依赖）**：保留 `hypha-windows-x64.zip`（供自动更新，内含 `Hypha.exe`、`hyphactl.exe`、`hyphad.exe`、`hypha-ca.exe`、`wintun.dll`），同时新增 `hypha.iss` 生成标准安装器：默认安装至 `C:\Program Files\Hypha`、加入系统 `PATH`、创建开始菜单快捷方式 `Hypha` 与控制面板卸载项；无需引导安装 WebView2 Runtime。为 `Hypha.exe` 嵌入 `.ico` 图标。
  2. **Linux（彻底免 WebKitGTK 依赖）**：提供幂等安装脚本 `packaging/linux/install.sh`（自动识别 `x86_64` / `aarch64`、校验 SHA-256、安装 `hyphactl` / `hyphad` / `hypha-ca` 至 `/usr/local/bin`、可选安装纯 Rust 桌面端 `hypha` 及 `.desktop` 与图标）。

#### 5.3 版本号升级与用户手册全面同步

- **涉及文件**：
  - `[MODIFY]` `Cargo.toml`（`0.2.0`）、`bins/hypha-desktop/Cargo.toml`（`0.2.0`）、`packaging/macos/Info.plist`（`0.2.0`）
  - `[MODIFY]` `docs/USER_MANUAL.md`、`README.md`、`AGENTS.md`
- **规格要求**：
  1. **新增缺失核心章节**：
     - 模块分工说明（`Hypha` 纯 Rust GPUI 桌面端 / `hyphactl` 命令行 / `hyphad` 后台服务 / `hypha-ca` 离线根 CA）与 `v0.1.x -> v0.2.0` 升级说明
     - 自动更新指南（CLI `hyphactl update`、桌面端一键更新、Unraid Plugins 在线升级原理与注意事项）
     - 去中心化 ACL 策略实战（关联 `docs/acl.example.toml` 与 `hypha-ca acl test` 演练）
     - Exit Node 完整配置指南（并在最显眼处明确标注 macOS / Windows 自动 OS 路由当前边界与手动/Linux 网关方案）
     - RouterOS 7 容器部署与安全升级指南
  2. **修复历史过期与不准确内容**：
     - 全文命令统一更新为 `hyphactl`；移除 Windows WebView2 与 Linux WebKitGTK 前置依赖说明（改为说明 GPU/Vulkan 环境要求）。
     - 下载链接改为 GitHub Releases（`https://github.com/laoxu780/hypha/releases/latest`），移除面向普通用户的本地 `dist/` 路径。
     - Unraid 安装将 `Plugins -> Install Plugin` 在线 `hypha.plg` URL 设为首选方式，离线包降为备选。
     - 清理个人公网 IP `8.138.205.144` 与硬编码私网段，统一改为 RFC 5737 示例 IP（`203.0.113.10`）与 `192.0.2.0/24` / `<局域网网段>`。
     - 更新交叉编译文档与 `AGENTS.md` 对齐（移除过时的 `cargo +1.100.1` 与 `x86_64-pc-windows-gnu`）。
     - 同步更新 CLI 速查表（补充 `crl`、`matrix`、`doctor`、`logs`、`whoami`、`update`、`acl`、`set --advertise-exit-node`、`service start/stop/restart`、`completions`）。

---

## 6. 整体验证计划（Verification Plan）

下游研发 Agent 在**每个里程碑完成后**都必须执行以下全量自动化检查并确保全部通过：

### 6.1 自动化测试命令

```bash
# 1. 无头 workspace 全量锁定测试（含新增 IPC/CLI/服务/更新单测）
cargo test --workspace --locked

# 2. 独立 GPUI 纯 Rust 桌面客户端锁定测试（含 #[gpui::test] 界面状态与交互测试）
cargo test --manifest-path bins/hypha-desktop/Cargo.toml --locked

# 3. Unraid 启动脚本与动作逻辑单元测试
python3 packaging/unraid/test_rc.py

# 4. 格式与空白字符检查
git diff --check

# 5. Shell 脚本语法检查（修改了 packaging 脚本时）
sh -n packaging/routeros/entrypoint.sh
sh -n packaging/linux/install.sh
```

### 6.2 关键手工验收清单（交付给用户前核对）

| 场景 | 验证动作 | 预期结果 |
|---|---|---|
| **模块命名与双端体验** | 查看 Windows 安装/解压目录、macOS `Hypha.app`；在终端运行 `hyphactl --version` | Windows 直接双击 `Hypha.exe` 打开 GPUI 桌面界面（无 WebView2 依赖）；macOS `Hypha.app` 含正式图标；`hyphactl`/`hyphad`/`hypha-ca` 职责清晰 |
| **GPUI 托盘常驻与显存释放** | 打开主窗口后点关闭按钮，检查活动监视器/任务管理器；再从托盘菜单重新打开 | 关窗后进程不退出、托盘菜单可用、窗口渲染表面释放；点击托盘可即时重建/还原主窗口 |
| **macOS/Windows 首启与中文粘贴** | 全新配置打开 `Hypha` → 测试「创建新网络」与 `Cmd+V`/`Ctrl+V` 粘贴邀请码 → 取消一次管理员授权再重试 | 中文渲染清晰、快捷键粘贴正常、取消授权显示友好中文提示、建网与入网均可 0 CLI 完成 |
| **遥测、Canvas 图表与暗黑模式** | 切换系统深色模式；点击托盘本机 IP；查看设备详情、流量折线图、拓扑图与邀请二维码 | 主题平滑切换；托盘复制弹出系统通知；设备详情显示 hex Node ID / 能力 / 路径；流量图、拓扑图与矢量二维码清晰渲染 |
| **CRL 本地吊销** | 默认无 `--api-listen` 运行 `hyphad` → `hypha-ca revoke` → `hyphactl crl apply` 或桌面端导入 CRL | 无需开启 HTTP API 即可通过本地 IPC 完成吊销并全网 Gossip 生效 |
| **Unraid 安全配置** | 修改子网路由点击保存；检查 `hypha.cfg` 中的 `DNS_LISTEN`/`TCP_FALLBACK`；SSH 直接敲 `hyphactl status` | 隧道不断线热生效，高级项未被清空，SSH 免长参数直接查看状态 |
| **CLI 运维与诊断** | 非 root 执行 `hyphactl service install`；执行 `hyphactl doctor`、`hyphactl matrix`、`hyphactl ping --from` | 权限提示明确；诊断报告逐项清晰输出；`--json` 输出纯净无日志污染 |

---

## 7. 给下游实现 Agent 的交接指引（Handoff Notes）

1. **严格按顺序起步**：先完整落地 **M0** 与 **M1** 并分别 commit / PR，确认全量测试绿灯后再推进 **M2 / M3 / M4**，最后以 **M5** 收口发布 `v0.2.0`。
2. **严守双 workspace 边界**：GPUI 及其图形依赖**只能**存在于 `bins/hypha-desktop/Cargo.toml`，绝不可泄漏到根 `Cargo.toml` 或任何 `crates/hypha-*`；若在 M3 引入 `clap_complete`，确认其无原生 C 依赖并同步更新两份 `Cargo.lock`。
3. **GPUI 版本选型先探路**：开始 M2 时先用最小 PoC 验证 `gpui` + `tray-icon` 在 macOS/Windows/Linux（至少本机编译 + CI 矩阵）上的无窗口常驻与事件循环桥接，锁定兼容版本后再铺开 5 个视图模块，避免后期返工。
4. **测试隔离**：所有新增单测（包括 `systemd-resolved`、Unraid 检测、`hyphactl doctor`、Windows 任务名、updater 布局与 GPUI `TestAppContext` 测试）均须基于临时目录或存根，不得触碰真实宿主机状态。
