# Hypha Android 客户端架构设计与分阶段实施规范

- **适用仓库**：`hypha`（新增独立桥接 crate `crates/hypha-android` 与原生 Android 工程 `mobile/android/`，并向 `crates/hypha-node` / `crates/hypha-transport` 补充少量跨平台接口）
- **交互架构图与 UI 原型**：
  - 分层架构与 4 条核心链路图：[hypha-android-architecture.html](prototypes/hypha-android-architecture.html)
  - Android 移动端高保真交互原型：[hypha-android-ui-prototype.html](prototypes/hypha-android-ui-prototype.html)
- **目标定位**：免 Root、支持直接侧载 APK 的原生 Android Mesh VPN 客户端，复用 Hypha 100% 纯 Rust 核心引擎（Noise IK、Gossip 路由、NAT 打洞、ACL/CRL、`NodeInfo` 版本上报），提供单手 3-Tab 极简体验、扫码秒入网、下拉快捷磁贴、分应用绕过 VPN 与 Wi-Fi ↔ 5G 切网自愈。

---

## 1. 架构红线与 Workspace 隔离

1. **严格隔离在根 Cargo workspace 之外**
   - 与 `bins/hypha-desktop` 相同，`crates/hypha-android` **必须排除在根 `Cargo.toml` 的 `[workspace].members` 之外**（加入 `exclude`），独立维护 `crates/hypha-android/Cargo.toml` 与 `crates/hypha-android/Cargo.lock`，确保无头 Linux / 静态 musl / macOS / Windows 构建与 `cargo test --workspace --locked` 不受 UniFFI 或 Android NDK 依赖影响。
2. **核心 100% 纯 Rust 纪律**
   - `crates/hypha-node`、`crates/hypha-transport`、`crates/hypha-nat`、`crates/hypha-crypto` 等无头核心严禁引入任何 C/C++ 或原生 TLS 依赖；Android 交叉编译仅需 `cargo-ndk` + Android NDK 链接 `aarch64-linux-android`（主发版架构）及可选 `armv7-linux-androideabi`、`x86_64-linux-android`（模拟器）。
3. **数据面与控制面锁分离**
   - Android 热替换 TUN `fd` 时严禁让数据面持控制面锁，必须通过原子切换或通道把新 `Arc<tun_rs::AsyncDevice>` 交给数据面任务，保留所有既有 Noise 会话不中断。
4. **语言规范**
   - Rust 注释与内部日志使用英文；Android 面向用户界面（Compose 文案、通知栏、快捷磁贴、Toast、错误提示）统一使用自然简体中文（`zh-CN`）。

---

## 2. 目录结构规划

```text
hypha/
├── crates/
│   ├── hypha-node/                # 补充外部 TUN fd 接管/热替换、Android 路由观察器、虚拟 DNS 拦截、网络重绑钩子
│   ├── hypha-transport/           # 补充底层 UDP/TCP Socket 重绑（rebind）与可选 protect_socket 回调钩子
│   └── hypha-android/             # 【新增，排除在根 workspace 外】UniFFI cdylib 桥接层（~400 行）
│       ├── Cargo.toml / Cargo.lock
│       └── src/lib.rs             # HyphaAndroidEngine + AndroidVpnCallback + UniFFI 导出
├── mobile/
│   └── android/                   # 【新增】标准 Gradle + Kotlin + Jetpack Compose 工程
│       ├── app/src/main/
│       │   ├── AndroidManifest.xml
│       │   ├── kotlin/io/hypha/android/
│       │   │   ├── vpn/HyphaVpnService.kt      # VpnService + ForegroundService + NetworkCallback
│       │   │   ├── vpn/HyphaTileService.kt     # Quick Settings Tile 快捷磁贴
│       │   │   ├── data/HyphaRepository.kt     # StateFlow 状态管理、node.toml/偏好持久化
│       │   │   ├── ui/AppNav.kt                # Material 3 3-Tab 导航 + 翡翠青主题令牌
│       │   │   ├── ui/DevicesScreen.kt         # 设备列表、全员版本胶囊、复制 Chip、Bottom Sheet + Ping
│       │   │   ├── ui/RoutesScreen.kt          # 全局出口切换与远端子网路由
│       │   │   ├── ui/SettingsScreen.kt        # 分应用代理、Always-on、电池优化、更新、折叠日志
│       │   │   └── ui/OnboardingScreen.kt      # CameraX 扫码入网 + 手动邀请码 + VPN 授权引导
│       │   └── jniLibs/arm64-v8a/libhypha_android.so  # 由 CI/脚本构建产出（不提交 Git）
│       └── build.gradle.kts
└── .github/workflows/
    └── android.yml                # GitHub Actions 自动编译 libhypha_android.so + APK
```

---

## 3. 核心 Rust 层改造设计（`hypha-node` + `hypha-transport` + `hypha-android`）

### 3.1 外部 TUN 接管与热替换（`crates/hypha-node/src/tun_dev.rs` & `dataplane.rs`）

1. **接管 `VpnService` 传入的 `RawFd`**：
   - 在 `TunDevice` 中新增 `#[cfg(unix)] pub fn from_raw_fd(fd: i32, name: String) -> Result<Self>`（底层通过 `tun_rs::AsyncDevice::from_fd(fd)` 封装；注意 `fd` 所有权移交 Rust 后由 `Drop` 关闭，Kotlin 侧调用 `pfd.detachFd()` 避免双重关闭）。
2. **零断连热替换 TUN（`swap_tun`）**：
   - Android 切换全局出口（Exit Node）或开启/关闭远端子网时，无法调 `ip route`，必须重建 `VpnService.Builder` 获取新 `fd`。
   - 数据面 TUN 读循环通过 `tokio::sync::watch::Receiver<Option<Arc<TunDevice>>>` 监听 TUN 切换：收到新 `Arc<TunDevice>` 时立即切换到新句柄读写并丢弃旧句柄（自动关闭旧 `fd`），整个过程不重启 `hypha-node`，不拆除任何对端 Noise IK 会话。

### 3.2 Android 路由观察器（替代 Linux netlink）

- `crates/hypha-node/src/state.rs` 已通过 `watch::Sender<DesiredOsRoutes>` 发布期望的远端子网和 Exit Node 状态。
- 新增 `RouteDelegate` trait（或回调闭包）：
  ```rust
  pub struct AndroidRouteSpec {
      pub virtual_ip: String,          // e.g. "100.64.0.6"
      pub prefix_len: u8,              // e.g. 10
      pub mtu: u16,                    // 1280
      pub dns_server: String,          // "100.100.100.100"
      pub dns_search_domain: String,   // e.g. "hypha"
      pub routes: Vec<String>,         // 远端子网 CIDR；开启 Exit Node 时含 "0.0.0.0/0"
      pub exit_active: bool,
  }
  ```
- 当 `DesiredOsRoutes` 变化且路由集合有实质变更时，异步路由工作线程回调 Kotlin `rebuild_vpn(spec: AndroidRouteSpec) -> Result<i32>` 拿到新 `tun_fd`，执行 `swap_tun(new_fd)`，并调用 `shared.publish_system_exit(...)` 更新真实生效状态（与桌面端状态机 100% 一致）。

### 3.3 防流量死循环（Loop Prevention）

- **主策略**：Kotlin 侧 `VpnService.Builder` 强制调用 `addDisallowedApplication(context.packageName)`，使 Hypha 自身发出的所有底层 UDP/TCP 密文包完全绕过 TUN，零死循环风险、零复杂 underlay 旁路路由维护。
- **可选兜底**：在 `hypha-transport` 预留可选 `SocketProtector` 回调（`protect(fd: i32) -> bool`），以兼容极少数定制 ROM 或未来需要本机应用走自身代理的场景。

### 3.4 Wi-Fi ↔ 5G 切网自愈（`notify_network_changed`）

- `hypha-transport` 的双栈 UDP Transport 提供 `rebind()` 方法（重新绑定底层 UDP 监听套接字，处理 Android 切网后旧套接字绑定在失效接口上的 `ENETUNREACH` / `EPERM` 问题）。
- `hypha-node` 暴露 `notify_network_changed()`：触发 `transport.rebind()`，清空过期的 STUN 反射缓存，立即发送一轮 STUN 探测并经中继/直连对端重发 `Ping` + `PeerAdvertisement` + `PunchCoord`，实现 Wi-Fi ↔ 5G 切换秒级自愈。

### 3.5 Android 内置 MagicDNS（免 Root）

- `VpnService.Builder` 配置：
  - `addDnsServer("100.100.100.100")`（CGNAT 保留段内的固定虚拟 DNS 地址，同时 `addRoute("100.100.100.100", 32)` 确保 DNS 包进 TUN）；
  - Android 10+（API 29+）可按需配合 `addSearchDomain(dns_domain)`。
- 在 `hypha-node` 数据面（仅当启用虚拟 DNS 拦截模式时）：
  - 拦截从 TUN 读出的目的地址为 `100.100.100.100:53`（UDP）的 IPv4 数据包；
  - 交给既有 `hypha-node::dns` 处理：匹配 `*.<dns_domain>` 时直接就地构造 UDP/IPv4 响应写回 TUN；
  - 非 `*.<dns_domain>` 域名异步转发到 Android 当前底层网络提供的上游 DNS（通过 `ConnectivityManager.getLinkProperties(activeNetwork).dnsServers` 动态传入，默认兜底 `223.5.5.5` / `1.1.1.1`，由于 Hypha 自身已 `addDisallowedApplication`，转发请求直接走物理网口不会回环）。

### 3.6 `NodeInfo` 平台标识

- `hypha-android` 启动引擎前设置 `platform_hint = Some("android")`（或 `os = "android"`, `arch = "arm64"`），确保桌面端、CLI 与 Unraid 节点表能准确展示 `Android · arm64` 及本机版本号。

### 3.7 UniFFI 桥接接口契约（`crates/hypha-android/src/lib.rs`）

采用 `uniffi`（proc-macro 模式，免手写 `.udl`），导出极简接口：

```rust
#[uniffi::export(callback_interface)]
pub trait AndroidVpnCallback: Send + Sync {
    /// Rebuild VpnService with updated routes and return detached raw TUN fd (< 0 on error).
    fn rebuild_vpn(&self, spec: AndroidRouteSpec) -> Result<i32, AndroidError>;
    /// Optional socket protection hook.
    fn protect_socket(&self, fd: i32) -> bool;
    /// Push lightweight status/log change notification to Kotlin UI.
    fn on_state_changed(&self);
}

#[uniffi::export]
impl HyphaAndroidEngine {
    #[uniffi::constructor]
    pub fn new(config_dir: String, callback: Box<dyn AndroidVpnCallback>) -> Result<Self, AndroidError>;

    /// Offline-verify an invite token (hypha1_/hypha2_) before joining.
    pub fn preview_invite(&self, input: String) -> Result<String, AndroidError>; // JSON

    /// Perform join handshake and write node.toml atomically.
    pub fn join_network(&self, input: String, device_name: Option<String>) -> Result<String, AndroidError>;

    /// Start mesh engine using the initial detached TUN fd.
    pub fn start(&self, initial_tun_fd: i32, upstream_dns: Vec<String>) -> Result<(), AndroidError>;

    /// Gracefully stop engine and release TUN fd.
    pub fn stop(&self);

    /// Called by ConnectivityManager.NetworkCallback on Wi-Fi <-> 5G handover.
    pub fn notify_network_changed(&self, upstream_dns: Vec<String>);

    /// Execute any existing ControlRequest JSON and return ControlResponse JSON.
    /// Reuses Status / MeshSnapshot / Ping / SetPaused / SetExitNode / SetAcceptRoutes 1:1.
    pub fn control(&self, request_json: String) -> Result<String, AndroidError>;

    /// Read recent in-memory ring-buffer logs (no extra disk wear on mobile flash).
    pub fn recent_logs(&self, max_lines: u32) -> String;

    /// Export redacted diagnostics report text.
    pub fn export_diagnostics(&self) -> Result<String, AndroidError>;
}
```

> **设计亮点**：`control(request_json) -> response_json` 直接复用 `hypha_protocol::ControlRequest` / `ControlResponse` 的 JSON 协议，Kotlin 端用 `kotlinx.serialization` 即可零漂移消费全部状态、节点版本、Ping 与路由控制，不用为每个字段重复写一遍 UniFFI struct！

---

## 4. Android 原生客户端设计（`mobile/android/`）

对照原型 [hypha-android-ui-prototype.html](prototypes/hypha-android-ui-prototype.html)：

### 4.1 视觉系统与导航结构

- **技术栈**：Kotlin + Jetpack Compose + Material 3（动态浅色 / 深色 / 跟随系统）+ CameraX + ML Kit Barcode（或纯开源 ZXing，推荐 **ZXing / zxing-cpp** 保持 100% 开源无 Google Play 服务强依赖，确保国产手机与无 GMS 机也能扫码！）。
- **品牌色令牌**：与桌面端 `GPUI_VISUAL_DESIGN.md` 完全一致（主色翡翠青 `#0D9488` / 暗色 `#14B8A6`、直连绿 `#10B981`、中继/出口紫 `#7C3AED`、旧版/警告琥珀 `#D97706`）。
- **单手 3-Tab 底部导航**：
  1. **设备（Devices）**：
     - 顶部连接 Hero 卡（网络名、连接状态、大号拇指主开关、本机虚拟 IP + MagicDNS 一键复制 Chip、实时 `↓ / ↑` 速率、`Android · arm64`）。
     - 筛选胶囊条（`全部` / `直连` / `中继` / `旧版本 N`）。
     - 设备卡片列表（**全显示版本号**：最新中性灰底 `v0.2.3`、落后琥珀 `v0.2.1 · 旧版`、旧协议虚线 `未上报`；角色徽章 `Relay` / `Exit` / `N 子网`；双一键复制 Chip；点击弹出 Bottom Sheet 展示系统平台、累计流量与一键 `Ping 探测`）。
  2. **路由与出口（Routes）**：
     - 全局出口节点单选列表（`直接上网` + 可用 Exit Node 列表，选中出口时顶部徽章与 Hero 卡切换紫色语义）。
     - 远端子网路由开关 + 可点击复制 CIDR 列表。
     - 移动端默认不开启「将本机通告为出口/子网」（省电与安全默认策略）。
  3. **设置（Settings）**：
     - 分组卡片 + 1px 水平细分割线：
       - **外观主题**（跟随系统 / 浅色 / 深色）
       - **分应用绕过 VPN**（勾选局域网/网银/国内 App 写入 `addDisallowedApplication` 列表，修改后热重建 `VpnService`）
       - **始终开启的 VPN（Always-on）**（引导跳转系统 VPN 设置页）
       - **后台电池优化检测**（调用 `PowerManager.isIgnoringBatteryOptimizations`，未放行时一键跳转设置）
       - **检查版本更新**（复用 GitHub Release 清单/标签检查，发现新 APK 引导下载安装）
       - **运行日志（默认折叠）** + **导出脱敏诊断包**（通过 Android `Intent.ACTION_SEND` 系统分享）
       - **切换或退出当前网络**（二次确认）

### 4.2 扫码入网与系统级集成

1. **Onboarding 首次入网**：
   - 首屏「扫描二维码加入」+「手动粘贴邀请码（`hypha2_...`）」。
   - 扫描后调用 `preview_invite` 离线验签，展示目标网络、分配设备名、分配虚拟 IP；点击「授权系统 VPN 并加入网络」触发 `VpnService.prepare(context)` 系统授权弹窗，同意后自动执行 `join_network` + 启动 `HyphaVpnService`。
2. **Quick Settings Tile（`HyphaTileService`）**：
   - Android 下拉快捷面板新增 `Hypha VPN` 磁贴，显示 `main · 5 在线` / `已暂停`，免打开 App 一键启停。
3. **Foreground Service 通知栏**：
   - 常驻低打扰通知展示连接状态、本机 IP 与实时速率，附带「暂停/恢复」「复制本机 IP」两个快捷 Action。

---

## 5. 分阶段实施路线图（M1 ~ M4）

开发 Agent 按以下 4 个可独立验收的阶段推进，每阶段单独提交并跑通对应检查：

| 阶段 | 核心交付物 | 验收标准（DoD） |
|---|---|---|
| **M1 · Rust 核心移动化适配** | 1. `hypha-node`：`TunDevice::from_raw_fd` + `swap_tun` 热替换、`RouteDelegate` 抽象、`notify_network_changed`、`100.100.100.100:53` 虚拟 DNS 拦截、内存环形日志缓冲；<br>2. `hypha-transport`：`rebind()` 与可选 `SocketProtector`；<br>3. `crates/hypha-android`：UniFFI 桥接层（排除在根 workspace 外）。 | - `cargo test --workspace --locked` 全绿（新增虚拟 DNS 拦截、热替换 TUN、rebind 单测）；<br>- `crates/hypha-android` 在宿主机编译单测通过；<br>- 零新增 C/原生 TLS 依赖。 |
| **M2 · Android VPN 服务层** | 1. `mobile/android/` Gradle 工程骨架 + `cargo-ndk` / `uniffi-bindgen` 构建脚本；<br>2. `HyphaVpnService`（`VpnService.Builder`、`addDisallowedApplication` 防回环、路由重建热换 `fd`、`NetworkCallback` 切网监听、前台通知）；<br>3. `HyphaTileService` 快捷磁贴。 | - `aarch64-linux-android` 编译出 `libhypha_android.so`；<br>- Kotlin 工程 `./gradlew testDebugUnitTest assembleDebug` 编译通过；<br>- 真机/模拟器可连入现有 Mesh、Ping 通对端与 `*.hypha` MagicDNS、Wi-Fi 切 5G 不断连。 |
| **M3 · Compose 完整 UI 与扫码** | 1. 严格按 [hypha-android-ui-prototype.html](prototypes/hypha-android-ui-prototype.html) 实现 3-Tab UI（设备含全员版本胶囊 & Bottom Sheet、路由与出口、设置与默认折叠日志）；<br>2. CameraX + ZXing 扫码入网与离线验签预览；<br>3. 分应用绕过 VPN 选择器 + 电池优化检测 + 系统分享诊断包。 | - 浅色/深色/跟随系统主题切换无视觉缺陷；<br>- 桌面端/Unraid 生成的邀请二维码一扫成功入网；<br>- 设备表能正确展示全网节点版本号与 `Android · arm64` 本机平台。 |
| **M4 · CI 自动出包与发版集成** | 1. 新增 `.github/workflows/android.yml`（`ubuntu-latest` + Android NDK + `cargo-ndk` + Gradle），PR 自动校验、Tag 自动构建签名/未签名 `hypha-android-arm64.apk`；<br>2. 更新 `docs/USER_MANUAL.md` 增加 Android 安装与扫码入网章节。 | - GitHub Actions 云端一键产出可安装 APK；<br>- 不影响现有 macOS / Windows / Linux / Unraid / RouterOS CI 流程。 |

---

## 6. 回归测试与安全红线检查清单

1. **无头核心不受污染**：每次变更后必须通过 `cargo test --workspace --locked` 与 `git diff --check`，且确认根 `Cargo.lock` 未引入 `uniffi` / Android 依赖。
2. **密钥与配置安全**：Android 端 `node.toml` 与私钥仅存于应用私有目录 `context.filesDir`（`0600`），严禁写入外部存储（SD 卡/Downloads），`AndroidManifest.xml` 中设置 `android:allowBackup="false"` 防止云端自动备份泄露节点私钥！
3. **禁止无 GMS 崩溃**：扫码库优先选用纯开源 ZXing，不强依赖 Google Play Services，保证国产 Android 手机与鸿蒙兼容环境正常使用。
4. **测试不改动真实宿主机状态**：所有 Rust 自动化测试使用临时目录与内存存根（Fake `AndroidVpnCallback` / `SimNetwork`），不触碰真实网卡与系统路由表。
