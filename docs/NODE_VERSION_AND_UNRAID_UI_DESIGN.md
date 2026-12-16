# Hypha 节点版本号/平台信息全端展示 & Unraid WebGUI 重构设计规范

- **适用仓库**：`hypha`（核心无头 workspace + `bins/hypha-desktop` + `bins/hyphactl` + `packaging/unraid/` + `packaging/routeros/`）
- **交互原型文件**：
  - 全端节点版本号展示原型：[hypha-node-version-prototype.html](prototypes/hypha-node-version-prototype.html)
  - Unraid WebGUI (`/Settings/Hypha`) 终版原型：[hypha-unraid-prototype.html](prototypes/hypha-unraid-prototype.html)
- **已拍板产品决策**：
  1. 桌面端设备列表行采用 **「全显示版本号」** 策略（所有已上报节点均显示版本胶囊；落后版本用琥珀色醒目标示；旧协议未上报节点用弱灰虚线胶囊标示）。
  2. 节点元数据报文 **同步携带系统平台信息（`os` / `arch` 及可选 `platform_hint`）**，在桌面端展开抽屉、CLI `hyphactl status` 和 Unraid 表格中统一展示。
  3. Unraid 插件页 **不内置主题开关**，运行时自动读取 Unraid 原生 `$display['theme']` 无缝适配 `Black / Gray / White / Azure` 四套官方主题。

---

## 第一部分：去中心化节点版本号与平台信息上报（协议 + 守护进程 + 全端 UI）

### 1.1 线协议设计（100% 向后兼容旧节点）

> **架构红线**：严禁修改现有 `PeerAdvertisement` 或 `NodeCert` 的 `bincode` 字段布局，否则会破坏与现网旧版本（Unraid / RouterOS / 旧桌面端）的签名校验与互通。必须完全沿用 `NatReport`（`MsgType::NatReport = 16`）的独立签名报文模式。

1. **新增报文类型**（`crates/hypha-protocol/src/packet.rs`）：
   - `MsgType` 新增 `NodeInfo = 17`，并在 `TryFrom<u8>` 中映射 `17 => Ok(Self::NodeInfo)`。
   - 老版本节点收到未知 `MsgType = 17` 时由 `PacketHeader::decode` 返回 `UnknownMsgType(17)` 并安全丢弃，对既有组网零影响。
2. **新增签名数据结构**（`crates/hypha-protocol/src/gossip.rs`）：
   ```rust
   /// Signed software version & platform metadata flooded alongside Gossip
   /// in a separate packet (`MsgType::NodeInfo`) for full wire compatibility.
   #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
   pub struct NodeInfoReport {
       pub node_id: NodeId,
       pub timestamp: u64,
       pub version: String,               // e.g. "0.2.3" (CARGO_PKG_VERSION)
       pub os: String,                    // e.g. "macos", "linux", "windows"
       pub arch: String,                  // e.g. "arm64", "x86_64"
       pub platform_hint: Option<String>, // e.g. Some("unraid"), Some("routeros")
       pub signature: Vec<u8>,
   }
   ```
   - `signing_bytes(&self)` 使用独立域前缀 `b"hypha:node-info:v1"`，序列化 `(self.node_id, self.timestamp, &self.version, &self.os, &self.arch, &self.platform_hint)`。
   - **防滥用校验（必须强制）**：接收端反序列化后必须校验字段长度与字符集（防恶意超大字符串或控制字符注入）：
     - `version`: 非空、`<= 32` 字节、仅允许 ASCII 可见字符 `[A-Za-z0-9.+-]`；
     - `os` / `arch`: 非空、`<= 24` 字节、仅允许 `[A-Za-z0-9_-]`；
     - `platform_hint`: 若为 `Some(s)` 则非空、`<= 24` 字节、仅允许 `[A-Za-z0-9_-]`。
3. **Ed25519 签名与验签**（`crates/hypha-crypto/src/pki.rs`）：
   - 新增 `pub fn sign_node_info(node_secret: &[u8; 32], report: &mut NodeInfoReport)`；
   - 新增 `pub fn verify_node_info(node_public: &[u8; 32], report: &NodeInfoReport) -> Result<(), CryptoError>`。

### 1.2 守护进程洪泛、缓存与平台识别（`crates/hypha-node`）

参考 `crates/hypha-node/src/nat_status.rs` 实现独立模块（如 `crates/hypha-node/src/node_info.rs`）：

1. **本机平台与环境识别**：
   - `version`: `env!("CARGO_PKG_VERSION").to_owned()`
   - `os`: 规范化为 `"macos"`（`cfg!(target_os = "macos")`）、`"windows"`、`"linux"` 或 `std::env::consts::OS`
   - `arch`: `std::env::consts::ARCH`（如 `"aarch64"` / `"arm64"`、`"x86_64"`；展示层可统一呈现 `arm64` / `x86_64`）
   - `platform_hint` 自动探测（仅启动时探测一次，零运行时开销）：
     1. 优先读取环境变量 `HYPHA_PLATFORM_HINT`（可在 `packaging/routeros/` 入口脚本中设置 `HYPHA_PLATFORM_HINT=routeros`，在 `packaging/unraid/rc.hypha` 中设置 `HYPHA_PLATFORM_HINT=unraid`）；
     2. 其次在 Linux 上检查 `/etc/unraid-version` 存在时返回 `Some("unraid")`；
     3. 其他情况为 `None`。
2. **发布与接收洪泛逻辑**：
   - 随控制面周期性维护（与 `publish_nat_report` 同周期，且在首次建立直连后尽快触发一次）向直连邻居广播本机签名的 `NodeInfoReport`。
   - `handle_node_info`（接入 `engine.rs` 的 `MsgType::NodeInfo` 分支）执行与 `handle_nat_report` 同等级别的安全检查：
     - 忽略来自本机 `node_id` 的回环；
     - 校验 `timestamp` 在有效期内（允许未来 +30s 漂移，生存期 `REPORT_LIFETIME` 可与 `NatReport` 一致或略长，如 30 分钟）；
     - 校验 `sender` 存在匹配 `from` 的直连链路；
     - 防重放：仅接受 `report.timestamp > known.timestamp` 的更新；
     - 校验字符/长度合法性、`!router.is_revoked(report.node_id)`、节点证书有效、`verify_node_info(&cert.ed25519_pub, &report)` 通过；
     - 缓存到 `ControlPlaneState` 并向其他直连邻居转发洪泛（排除 `sender` 与 `report.node_id`）；
     - 节点被 CRL 吊销或清理时同步移除缓存。
3. **IPC 响应字段扩展**（`crates/hypha-protocol/src/control.rs`）：
   - 在 `ControlResponse::Status`、`PeerStatusInfo`、`MeshNodeView` 中新增向后兼容的可选字段：
     ```rust
     #[serde(default)]
     pub software_version: Option<String>,
     #[serde(default)]
     pub platform: Option<String>, // 规范化展示串，如 "macOS · arm64" / "Linux · x86_64 (Unraid)" / "RouterOS · amd64"
     ```
   - 对本机节点直接填充本机 `software_version` 与 `platform`（不会为 `None`）；对未收到 `NodeInfoReport` 的老版本对端返回 `None`。

### 1.3 版本对比规则（全端统一）

- **全网已知最新版本 `mesh_latest_version`**：取「本机 `software_version`」与「所有在线/已知对端上报的合法 SemVer `software_version`」中的最大值（使用 `semver::Version::parse` 比较，忽略无法解析的非标准串）。
- **节点版本状态分类**：
  1. `UpToDate`：已上报版本且 `peer_ver >= mesh_latest_version`；
  2. `Outdated`：已上报版本且 `peer_ver < mesh_latest_version`；
  3. `LegacyUnknown`：`software_version.is_none()`（旧协议节点尚未升级，不影响组网互通）。

### 1.4 桌面端 UI 展示规范（`bins/hypha-desktop`）

对照原型 [hypha-node-version-prototype.html](prototypes/hypha-node-version-prototype.html)：

1. **设备页（`views/devices.rs`）**：
   - **页头状态提示**：若存在 `Outdated` 或 `LegacyUnknown` 节点，在「`X 台设备在线 · Y 直连 · Z 中继`」旁展示可点击的琥珀色小胶囊 `↑ N 台节点非最新版`，点击直接切到 `旧版本` 筛选。
   - **本机身份卡**：在「本机 MagicDNS / 本机虚拟 IP」旁补充展示「本机版本与平台」（如绿底 `v0.2.3` + 灰底 `macOS · arm64`）。
   - **筛选栏与搜索**：
     - 筛选枚举新增 `DeviceFilter::Outdated`（文案 `旧版本 N`，仅当 `N > 0` 或始终显示均可，推荐当存在非最新版节点时醒目展示）；
     - 搜索框占位符更新为 `搜索名称 / IP / 版本`，支持按版本号（如 `0.2.1`）过滤。
   - **设备行（全显示版本号）**：
     - 紧跟在设备名与角色徽章（`Relay` / `Exit` / `N 子网`）右侧展示版本胶囊：
       - `UpToDate`：柔和中性描边胶囊 `v0.2.3`（等宽字体、`palette.subtle` 背景 + `palette.border` 描边 + `palette.muted` 文字）；
       - `Outdated`：琥珀色语义胶囊 `v0.2.1 · 旧版`（`palette.warning_soft` 背景 + `palette.warning_text` 文字）；
       - `LegacyUnknown`：弱化虚线/低对比胶囊 `未上报`（`palette.quiet` 文字 + `palette.border` 描边）。
   - **展开详情抽屉**：
     - 新增清晰两项元数据：`软件版本`（展示 `v0.2.1` + `落后最新 v0.2.3` 或 `已是最新` 或 `未上报（早期版本，兼容互通）`）与 `系统平台`（展示 `Linux · amd64 (RouterOS)` 等）。
2. **托盘 Popover（`views/tray_popover.rs`）**：
   - 保持 332px 紧凑不拥挤：本机标题旁以弱灰等宽小字显示 `v0.2.3`；对端设备名右侧——最新节点显示极轻量弱灰 `v0.2.3`，落后版本显示紧凑琥珀胶囊 `v0.2.1`，未上报节点不占位。
3. **CLI（`bins/hyphactl/src/output.rs`）**：
   - `hyphactl status` 头部增加本机版本与平台；对端表格新增 `VERSION` 与 `PLATFORM` 两列（落后版本在版本号后标 `*`，老协议节点显示 `-`）；`--json` 直接透出 `software_version` 与 `platform`。

---

## 第二部分：Unraid WebGUI (`/Settings/Hypha`) 重构规范

对照终版原型 [hypha-unraid-prototype.html](prototypes/hypha-unraid-prototype.html)，主要改造文件为 `packaging/unraid/Hypha.page`（以及必要的轻量配合改动 `packaging/unraid/include/action.php`）。

### 2.1 原生 4 主题自动跟随与 CSS 彻底隔离

1. **自动读取 Unraid 主题，页面内不放主题开关**：
   ```php
   <?php
   $unraidTheme = $display['theme'] ?? 'white';
   $hyphaTheme = in_array($unraidTheme, ['black', 'gray'], true) ? 'dark' : 'light';
   ?>
   <div class="hypha-shell" data-theme="<?= $hyphaTheme ?>">
   ```
   - `Black / Gray` → `data-theme="dark"`；`White / Azure` → `data-theme="light"`。
   - `.hypha-shell` 外层背景保持 `transparent`，直接透出 Unraid 宿主页面底色，兼容第三方 `Theme Engine`。
2. **彻底隔离 Dynamix 全局样式污染**：
   - 所有组件限定在 `.hypha-shell` 作用域内，禁止使用裸 `<input type="button">` 或未重置样式的 `<button>`（显式重置 `appearance`, `background`, `border`, `color`, `text-transform`, `letter-spacing`, `margin`, `padding`），彻底消除原版 KPI 卡片内 IP/域名按钮被染成 Unraid 橙色大按钮的问题。
   - 全部文本插值严格走安全 DOM `textContent` / HTML 转义，防止节点名或日志内容触发 XSS。

### 2.2 信息架构与页面区块（自上而下）

1. **顶部标题与上下文感知操作栏（`.h-header`）**：
   - 左侧：品牌 Logo + `Hypha Mesh VPN` + 语义状态胶囊（`● 运行中` 绿 / `○ 已停止` 红）+ 本机版本胶囊 `v0.2.3` +（检测到新版本时）品牌色徽章 `发现 v0.2.4`。
   - 右侧操作按钮按服务状态收敛：
     - **运行中**：显示「重启服务」、「停止服务」（点击变为内联「确认停止 / 取消」，防止远程误点失联）、「刷新」；
     - **已停止**：主按钮仅显示「启动服务」+「刷新」。
   - **有新版本提示横幅**：检测到新版本时展示语义提示条，引导前往 Unraid 原生 `/Plugins` 页面执行一键升级（说明会自动保留 `/boot/config/plugins/hypha` 配置）。
2. **4 张 KPI 概览卡（`.kpi-grid`）**：
   - 卡 1：**所属网络 / 本机角色**（网络名 + `CA 管理员` / `普通节点` 徽章 + 本机名与自启摘要）；
   - 卡 2：**本机虚拟地址**（独立的 1-click 复制 Chip：`100.64.0.200 ❐` 与 `unraid.hypha ❐`，点击反馈 `✓` + Toast）；
   - 卡 3：**在线对端 / 版本健康**（`5 台在线` + `3 直连`；若存在非最新版节点显示可点击琥珀提示 `↑ N 台节点非最新版 →`，点击直达下方「旧版本」筛选）；
   - 卡 4：**出口与子网状态**（`直接上网` 品牌色胶囊或 `出口 <node>` 紫色胶囊 + `接收远端子网：已开启 (N) / 已关闭`）。
3. **首屏提升：Mesh 对端节点与版本总览表（`.h-card`）**：
   - 从原版页面最底部**提至 KPI 卡正下方**。
   - 头部提供分段筛选器（`全部` / `在线` / `旧版本 N`）+ 实时搜索框（支持按节点名 / IP / 版本号过滤）。
   - 6 列结构：`节点 / 平台`（名称 + `Relay`/`Exit`/`N 子网` 徽章 + 次行等宽平台信息）| `虚拟 IP 与 MagicDNS`（双复制 Chip）| `版本`（`v0.2.3` / `v0.2.1 · 旧版` / `未上报`）| `链路 / 延迟`（`直连 · 11 ms` 绿 / `中继 · 28 ms` 紫）| `累计流量` | `诊断`（`Ping` 按钮）。
   - 修复原版空态行缺少 `colspan="6"` 导致表格错位的问题。
   - 表格下方内置**可关闭的 Ping 诊断条（`.ping-bar`）**，替换原版裸 `<p id="hypha-ping">`。
4. **中段双栏配置与管理（`.two-col`，窄屏自动退化为单栏）**：
   - **左栏：节点与网络配置**：
     - 采用 1px 水平细分割线（`.form-row`）与现代 Switch 控件，覆盖开机自启（`SERVICE`）、接收远端子网（`ACCEPT_ROUTES`）、通告全局出口（`ADVERTISE_EXIT_NODE`）、本机通告局域网段（`ADVERTISE_ROUTES`，带自动探测的 `br0/bond0/eth0` CIDR 提示）、出口节点选择（`EXIT_NODE`）、高级端口/回退选项（折叠区：`DNS_LISTEN`、`TCP_FALLBACK`、`API_LISTEN`、`ENABLE_MASQUERADE`）。
     - **脏状态智能保存栏（`.save-bar`）**：未修改时禁用保存按钮；修改后自动区分「仅含热生效项，保存后无需重启连接」与「含需重启项（`SERVICE`/`DNS_LISTEN`/`TCP_FALLBACK`/`API_LISTEN`），保存后需重启服务生效」，并提供「还原」按钮。
   - **右栏：独立功能卡栈（`.stack`）**：
     - 将原版挤在同一个 `.hypha-box` 里的内容彻底拆分：
       1. **远端子网路由卡**：条列展示各远端 CIDR（带复制 Chip）、网关节点与直连/中继延迟胶囊；
       2. **访问控制策略 (ACL) 卡**：展示生效模式（观察/强制）、`seq #N` 与规则数；
       3. **签发新设备邀请码卡**：仅当节点持有 CA 私钥（`can_invite`）时展示；
       4. **切换 / 加入新网络**：默认折叠（`<details>`），标明「危险操作 · 默认折叠」，展开后提供邀请码校验与覆盖切换（保留现有 `action.php` 事务回滚）。
5. **底部运行日志（默认折叠）**：
   - 替换原版常驻占屏 220px 的日志框，默认收起；展开后支持 `全部 / INFO / WARN / ERROR` 级别筛选、一键复制、手动刷新，日志框采用固定高度 + 双向滚动（`overflow: auto; white-space: pre;`），杜绝长日志撑破页面宽度。
6. **未初始化首屏态（`!$hasConfig`）**：
   - 当 `/boot/config/plugins/hypha/node.toml` 不存在时，隐藏空 KPI 与空节点表，直接展示干净的「加入已有网络 / 初始化新网络」引导卡片，避免满屏 `—` 与报错。

### 2.3 `action.php` 轻量配合检查

- `status` 接口已调用 `hyphactl status --json` 与 `hyphactl mesh --json`（如尚未合并 `mesh` 中的流量/平台/版本字段，可在 `status` 响应中一并返回 `mesh` 或 `peers` 的 `software_version`、`platform`、`rx_bytes`、`tx_bytes`、`can_invite` 字段），确保前端一次轮询即可渲染完整表格与角色卡片。
- 确保检查更新接口（`action=update`）在本地版本高于远端时同样返回友好的「当前已是最新版本」，不透出原始英文错误。

---

## 第三部分：macOS / Windows 安全系统路由与远端子网精细手动控制

> **背景**：目前 [os_route.rs](../crates/hypha-node/src/os_route.rs) 中 `supports_system_routes()` 仅对 `linux` 返回 `true`，导致 macOS 与 Windows 上打开「接收远端子网」或切换「全局出口」后只停留在 `TunnelOnly` 状态，无法直接访问远端内网或公网出口。本节补齐 macOS / Windows 安全系统路由后端，并提供「自动/手动接管切换」与「远端子网按条开关」。

### 3.1 macOS 与 Windows 安全系统路由后端（严守归属保护红线）

1. **启用跨平台系统路由协调**（`crates/hypha-node/src/os_route.rs` & `os_route/installer.rs`）：
   - 新增 `crates/hypha-node/src/os_route/darwin.rs` 与 `crates/hypha-node/src/os_route/windows.rs`，均实现既有 `RouteBackend` trait，复用 `Installer<B>` 的对账、借用不删、回滚重试与退出清理状态机。
   - `supports_system_routes()` 扩展为 `cfg!(any(target_os = "linux", target_os = "macos", target_os = "windows"))`。
2. **绝不误删非 Hypha 路由的归属保障**：
   - **TUN 绑定路由（远端子网与 Exit Node 拆分路由 `0.0.0.0/1`、`128.0.0.0/1`）**：
     - Hypha 创建的 `utunX`（macOS）与 `Wintun`（Windows）均为 Hypha 独占虚拟接口。
     - 安装前通过 `exact(prefix)` 核对内核无其他非 Hypha 路由占用该前缀（冲突则跳过不覆盖）；
     - **macOS (`darwin.rs`)**：安装时严格绑定到当前 `utunX`（`route -n add -net <cidr> -interface <utunX>` 或 `PF_ROUTE`）；删除前必须先查询确认内核路由接口仍精确为该 `utunX`，且删除时显式携带 `-interface <utunX>`（绝不使用无接口/无网关约束的裸 key-only 删除）。
     - **Windows (`windows.rs`)**：通过 `windows-sys` IP Helper API（`CreateIpForwardEntry2` / `GetIpForwardTable2` / `DeleteIpForwardEntry2`）严格绑定到本次 Wintun 的 `InterfaceLuid` 与 `NextHop = 0.0.0.0`；`DeleteIpForwardEntry2` 按 `(DestinationPrefix, InterfaceLuid, NextHop)` 三元组精确删除，绝不影响 Wi-Fi/以太网或其他 VPN 路由。
   - **Exit Node 底层 underlay 旁路 `/32` 路由**：
     - 复用 `Installer` 既有规则：若宿主机原本已存在该 `/32` 主机路由，则仅借用、永不删除；若由 Hypha 创建，删除前先核对 `(dst, gateway, interface)` 三元组完全一致，且必须在 `0.0.0.0/1` 与 `128.0.0.0/1` 全部移除后才回收。
   - **单测更新**：保留归属安全回归测试，验证 macOS 与 Windows 后端严禁执行无接口/无网关归属约束的裸删操作，且外部覆盖或同网段冲突时绝不误删宿主路由。

### 3.2 「自动安装系统路由 / 仅隧道手动模式」可热切换

1. **配置与控制协议扩展**（`crates/hypha-config`、`crates/hypha-protocol/src/control.rs`）：
   - `NodeConfig` 新增 `#[serde(default = "default_true")] pub manage_system_routes: bool`（默认 `true`，零破坏兼容既有 `node.toml`）。
   - `ControlRequest` 新增 `SetManageSystemRoutes { enabled: bool }`（支持热切换，同时持久化回 `node.toml`）。
   - `ControlResponse::Status` 新增：
     - `#[serde(default)] pub manage_system_routes: bool`
     - `#[serde(default)] pub tun_name: Option<String>`（例如 `"utun4"`、`"hypha0"`、`"Hypha"`，供手动模式生成精确的一键复制路由命令）。
2. **运行时行为**：
   - `manage_system_routes = true`（默认）：在 Linux / macOS / Windows 上自动通过 `OsRouteInstaller` 安装并维护系统路由（`AcceptRoutesMode::System` / `ExitNodeState::Active`）。
   - `manage_system_routes = false`（手动/仅隧道模式，适合与 Clash / Surge / 自定义分流共存）：`OsRouteInstaller` 立即按既有安全流程优雅撤除所有 Hypha 拥有的系统路由，保留隧道数据面转发，对外上报 `AcceptRoutesMode::TunnelOnly` / `ExitNodeState::TunnelOnly`。
3. **易懂中文提示文案与一键复制手动命令**：
   - 将桌面端 `AcceptRoutesMode::TunnelOnly` 的晦涩文案润色为：
     `当前未自动添加系统路由：本机直接访问远端内网不会自动走 Hypha，如需访问请开启自动系统路由或手动将目标网段指向 Hypha 网卡。`
   - 当处于 `TunnelOnly` 模式且 `tun_name` 已知时，界面为每条远端子网提供「复制路由命令」小按钮：
     - macOS：`sudo route -n add -net <cidr> -interface <tun_name>`
     - Linux：`sudo ip route replace <cidr> dev <tun_name>`
     - Windows：`route add <net> mask <mask> <self_ip>`（带当前虚拟 IP 提示）

### 3.3 远端子网「按条手动开关」与本机局域网冲突保护

1. **配置与控制协议扩展**（采用黑名单设计，100% 向后兼容既有 `accept_routes = true`）：
   - `NodeConfig` 新增 `#[serde(default)] pub disabled_subnet_routes: Vec<String>`（保存用户手动关闭的远端 CIDR 列表，如 `["192.168.16.0/24"]`）。
   - `ControlRequest` 新增 `SetSubnetRouteEnabled { cidr: String, enabled: bool }`（热生效并写回 `node.toml`）：
     - `enabled = false`：加入 `disabled_subnet_routes`，立即从数据面转发表与 `DesiredOsRoutes` 移除该 CIDR（`OsRouteInstaller` 同步撤除对应系统路由）；
     - `enabled = true`：从 `disabled_subnet_routes` 移除，若总开关 `accept_routes = true` 且无本机局域网冲突，立即恢复生效。
   - `SubnetRouteStatusInfo` 新增状态字段（均为 `#[serde(default)]`）：
     - `pub enabled: bool`（该条子网是否被本机允许）
     - `pub local_lan_conflict: bool`（由 `hypha_nat::local_lan_overlaps_cidr` 检测是否与本机物理局域网段重叠）
     - `pub os_route_installed: bool`（是否已真实写入内核路由表）
2. **桌面端「路由与出口」页（`bins/hypha-desktop/src/views/routes.rs`）与 Unraid 插件页交互**：
   - 保留顶部总开关「接收远端子网」；下方新增次级设置行「自动安装系统路由」（默认开启，支持随时切到「仅隧道手动模式」）。
   - 每条远端子网行右侧展示 **独立 Switch 开关**（受总开关控制）：
     - 开启且系统路由已安装：显示绿色/紫色延迟徽章（`直连 · 11 ms` / `经 ecs · 28 ms`）；
     - 检测到 `local_lan_conflict == true`：显示柔和琥珀徽章 `与本机局域网相同 · 已跳过系统路由`，避免用户在自家局域网内误把本机网段切走导致断网；
     - 用户手动关闭该条：整行弱化显示 `已手动关闭`，不安装系统路由也不转发该网段；
     - 处于「仅隧道手动模式」且该条开启：显示「复制路由命令」按钮。
   - CLI `hyphactl set` 同步支持 `--manage-system-routes <true|false>`、`--enable-subnet <cidr>`、`--disable-subnet <cidr>`。

---

## 第四部分：验证与自动化测试要求

实现完成后必须满足以下全部检查：

```bash
# 1. 无头 workspace 全量锁定测试（含新协议/加密/节点/CLI 测试）
cargo test --workspace --locked

# 2. 独立桌面端锁定测试
cargo test --manifest-path bins/hypha-desktop/Cargo.toml --locked

# 3. Unraid 启动脚本单元测试 + PHP 语法检查
python3 packaging/unraid/test_rc.py
php -l packaging/unraid/Hypha.page
php -l packaging/unraid/include/action.php

# 4. 空白与格式检查（含双 Cargo.lock 同步校验）
git diff --check
```

**必须新增的核心单测**：
1. **`hypha-protocol` & `hypha-crypto`**：`NodeInfoReport` 的 `bincode` 编解码、域前缀签名与篡改验签拒绝、超长/非法字符字段校验。
2. **`hypha-node`**：
   - `handle_node_info` 接收合法报告并洪泛、拒绝过旧时间戳重放、拒绝已吊销节点与伪造签名、与 `NatReport` 互不干扰；
   - 仿真多节点 Mesh（`mesh_simulation` 或单元测试）验证 A→B→C 多跳洪泛后，所有节点在 `MeshNodeView` / `PeerStatusInfo` 中都能看到彼此的 `software_version` 与 `platform`，且未发送 `NodeInfo` 的老节点兼容返回 `None`。
3. **`hypha-desktop`**：
   - 全网最新版本 SemVer 比较（本机最新、远端更新、旧版标示、未上报 `None` 兼容）；
   - `DeviceFilter::Outdated` 筛选及按版本号字符串搜索。
4. **`hyphactl`**：`status`（文本与 `--json`）输出版本号与平台列，老节点回退显示 `-`。
5. **macOS / Windows 安全系统路由与子网手动控制单测**：
   - `hypha-node`：使用 Fake `RouteBackend` 覆盖 `manage_system_routes = false` 时自动回滚撤除所有 Hypha 路由并切换为 `TunnelOnly`；覆盖 `disabled_subnet_routes` 单独禁用/恢复某条子网时仅安装/撤除该 CIDR 且保留其余子网；验证 `local_lan_conflict` 标记与绝不覆盖宿主路由；
   - `hypha-desktop`：验证单条子网开关发出 `SetSubnetRouteEnabled`、`manage_system_routes` 开关发出 `SetManageSystemRoutes`，以及 `TunnelOnly` 新文案与一键复制路由命令格式正确。
6. **打包检查**：确保无头 core 依然 100% 纯 Rust 无 C/原生 TLS 依赖；同步更新 `packaging/routeros/` 与 `packaging/unraid/rc.hypha` 的 `HYPHA_PLATFORM_HINT` 环境变量设置。
