# Hypha 软件更新架构设计文档（Updater v2）

> **设计声明**：本文档是一套**从第一性原理全新设计**的软件更新架构规范，**不向后兼容 v1**，允许对 Manifest 格式、签名信封、CLI 子命令、IPC 状态字段与更新目录结构做破坏性重构。唯一目标：**安全、可靠、零黑盒、全平台自洽、运维无痛**。

---

## 1. 设计目标与六大核心原则

针对 Hypha（跨 macOS / Windows / Linux / Unraid / RouterOS 的去中心化 Mesh VPN，包含桌面客户端 `Hypha`、命令行 `hyphactl`、特权守护进程 `hyphad` 与离线根 CA `hypha-ca`），更新系统确立以下六大原则：

1. **最小权限分离（Privilege Separation）**
   - 联网、代理、下载、进度展示**永远在普通用户态执行**；
   - 特权进程只做离线二次验签与本地 1–2 秒原子切换，绝不在 root / SYSTEM 权限下联网或信任用户态解压产物。
2. **零信任分发（Zero-Trust Distribution）**
   - GitHub Releases、第三方 CDN、镜像站乃至未来 Mesh 内邻居缓存均视为**不可信传输通道**；
   - 安全性 100% 由内置多公钥 Ed25519 签名 + 归档 SHA-256 保障，可无缝支持多镜像回退与国内加速。
3. **端到端健康闭环（End-to-End Health Verification）**
   - 升级成功不以“文件写入完成”为准，而以**新 `hyphad` 启动 + 本地 IPC 返回目标版本号 + 隧道就绪**为准；任一步失败必须全自动回滚到旧版本并恢复连通。
4. **非破坏性服务重启（Non-Destructive Service Restart）**
   - 升级只替换二进制并原地重启服务，**严禁重写系统服务配置**（彻底杜绝丢失用户自定义 `--tcp-listen`、`--advertise-exit-node`、`--api-listen` 等参数）。
5. **平台原生自治（Platform-Native Strategy）**
   - 不同分发形态走各自最合理的机制：桌面/独立二进制走两阶段自替换；Unraid 委托原生 `.plg` 插件管理器；RouterOS/Docker/Homebrew/apt 等外部托管环境只提醒并给出精准升级指令，绝不误写只读或易失内存盘（RAMFS）。
6. **100% 纯 Rust 交叉编译纪律**
   - `hypha-updater` 继续保持零 C/C++ 依赖（`ureq` + `rustls-rustcrypto` + `rustls-webpki-roots` + `flate2(rust_backend)` + `tar` + `zip`），不破坏无头 Linux musl 与 Windows MSVC 静态构建。

---

## 2. 安全威胁模型与密码学信任链

### 2.1 威胁矩阵与防御措施

| 威胁场景 | 攻击方式 | Updater v2 防御机制 |
|---|---|---|
| **传输劫持 / 恶意镜像** | 篡改 manifest 或压缩包 | Ed25519 离线签名验证 canonical manifest 字节 + 强制校验归档 SHA-256 与字节大小 |
| **本地提权 TOCTOU** | 普通用户在下载完成与提权安装之间替换临时解压目录中的二进制 | 用户态只缓存**原始压缩包 + manifest + sig**；提权进程独立重新验签并重新计算归档 SHA-256，在 `0700` 特权私有临时目录内解压 |
| **URL 校验绕过 / 降级重定向** | 构造 `http://localhost.evil.com` 或 `https://` 302 跳转 `http://` | 严格解析 URL 主机边界（仅 `https://` 或精确回环主机 `127.0.0.1` / `localhost` / `[::1]`，拒绝非回环 HTTP）；拦截任何 HTTPS → HTTP 重定向 |
| **降级攻击（Downgrade）** | 重放历史上带已知漏洞的旧版合法签名 manifest | 强制 `target_semver > current_semver` 且 `release_seq > last_installed_seq`（仅显式 `--force` 允许同版本重装） |
| **冻结攻击（Freeze）** | 长期拦截并重放旧 manifest 使客户端永远停在旧版 | manifest 携带 `expires_at`（默认 90 天）；过期后拒绝静默自动更新并向用户明确告警 |
| **发布私钥轮换 / 泄露** | 单一写死公钥无法更换 | 内置 `TRUSTED_RELEASE_KEYS` 列表（支持多 `key_id` 与吊销位），签名信封携带 `key_id`，平滑完成双钥过渡与旧钥下线 |
| **压缩包逃逸** | Zip-Slip (`../`)、绝对路径、符号链接 / 硬链接 | 解压器拒绝任何绝对路径、父目录穿越、symlink/hardlink/特殊设备节点，并限制解压总大小与单文件大小上限 |

### 2.2 域分离与签名信封规范

- **签名域前缀（v2 全新域，与 v1 彻底隔离）**：
  ```text
  hypha-update-manifest-v2\n
  ```
- **独立签名信封文件（`update-manifest.v2.sig.json`）**：
  ```json
  {
    "schema_version": 2,
    "key_id": "release-2026-a",
    "algorithm": "ed25519",
    "signature_b64": "<base64-encoded 64-byte signature over domain || exact manifest bytes>"
  }
  ```
- **客户端内置信任根（`crates/hypha-updater/src/keys.rs`）**：
  ```rust
  pub struct TrustedReleaseKey {
      pub key_id: &'static str,
      pub public_key_hex: &'static str,
      pub revoked: bool,
  }
  ```
  验证时按 `sig.key_id` 查找未吊销的公钥；找不到或已吊销则立即拒绝。轮换密钥时，只需提前一个版本内置新公钥 → 切换发布机用新 `key_id` 签名 → 后续版本标记旧 `key_id` 为 `revoked = true`。

---

## 3. Manifest Schema v2 规范

每个发布通道提供一对签名清单文件：
- 稳定通道（默认）：`update-manifest.v2.json` + `update-manifest.v2.sig.json`
- 测试通道（可选）：`update-manifest.beta.v2.json` + `update-manifest.beta.v2.sig.json`

### 3.1 完整 Schema 示例

```json
{
  "schema_version": 2,
  "channel": "stable",
  "version": "0.2.0",
  "release_seq": 200,
  "published_at": "2026-12-20T12:00:00Z",
  "expires_at": "2027-03-20T12:00:00Z",
  "min_self_update_version": "0.2.0",
  "migration_notice": "v0.2.0 将桌面端更名为 Hypha、命令行更名为 hyphactl，旧版请下载安装包覆盖安装。",
  "notes_url": "https://github.com/laoxu780/hypha/releases/tag/v0.2.0",
  "notes": "全新 GPUI 原生桌面端、本地 IPC 设备吊销、Updater v2 两阶段原子更新。",
  "mirrors": [
    "https://github.com/laoxu780/hypha/releases/download/v0.2.0",
    "https://mirror.example.com/hypha/releases/v0.2.0"
  ],
  "targets": {
    "macos-arm64": {
      "filename": "hypha-macos-arm64.zip",
      "relative_path": "hypha-macos-arm64.zip",
      "sha256": "<64-char-hex>",
      "size": 18452310,
      "format": "zip",
      "layout": "macos_app_bundle",
      "expected_entries": [
        "Hypha.app/Contents/MacOS/Hypha",
        "Hypha.app/Contents/MacOS/hyphactl",
        "Hypha.app/Contents/MacOS/hyphad",
        "Hypha.app/Contents/MacOS/hypha-ca"
      ]
    },
    "windows-x64": {
      "filename": "hypha-windows-x64.zip",
      "relative_path": "hypha-windows-x64.zip",
      "sha256": "<64-char-hex>",
      "size": 16210432,
      "format": "zip",
      "layout": "binary_dir",
      "expected_entries": [
        "Hypha.exe",
        "hyphactl.exe",
        "hyphad.exe",
        "hypha-ca.exe",
        "wintun.dll"
      ]
    },
    "linux-x64-core": {
      "filename": "hypha-linux-x64-core.tar.gz",
      "relative_path": "hypha-linux-x64-core.tar.gz",
      "sha256": "<64-char-hex>",
      "size": 9123456,
      "format": "tar_gz",
      "layout": "binary_dir",
      "expected_entries": [
        "hyphactl",
        "hyphad",
        "hypha-ca"
      ]
    }
  }
}
```

### 3.2 关键字段设计理由

1. **`mirrors` + `relative_path` 解耦域名**：不再把单一 GitHub URL 写死在每个 asset 中。客户端可自动按顺序尝试官方源与配置镜像（用户也可通过 `--mirror` / 配置项追加自建国内镜像），任何源下载后都必须过 SHA-256 校验。
2. **`expected_entries` 声明式校验**：由签名清单显式规定该发行包内必须存在的文件列表，彻底消灭更新器代码里散落的硬编码文件名，未来增删二进制工具无需改更新器逻辑。
3. **`min_self_update_version` + `migration_notice`**：遇到跨代破坏性升级时，低于门槛的客户端直接向用户展示友好迁移说明与下载链接，不再盲目下载后报错回滚。
4. **`release_seq` + `expires_at`**：提供单调递增防回退与有效期防冻结保护。

---

## 4. 平台自适应更新策略（`UpdateStrategy`）

更新器启动时首先检测当前安装形态，**按平台分流策略**，绝不“一刀切”硬改文件系统：

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "strategy", rename_all = "snake_case")]
pub enum UpdateStrategy {
    /// Standard atomic binary/bundle replacement (macOS .app, Windows dir/installer, standalone Linux).
    SelfReplace {
        layout: InstallLayout,
    },
    /// Unraid native plugin manager (.plg + persistent USB /boot/config/plugins/hypha/).
    UnraidPlugin {
        plg_path: PathBuf,
        plugin_script: PathBuf, // /usr/local/emhttp/plugins/dynamix.plugin.manager/scripts/plugin
    },
    /// Managed by container runtime or OS package manager (Docker, RouterOS, Homebrew, apt/rpm).
    ExternalManaged {
        manager: String,
        upgrade_hint: String,
    },
    /// Cannot self-update in place (e.g., macOS App Translocation / read-only volume).
    Blocked {
        reason: String,
        action_hint: String,
    },
}
```

### 各平台探测规则与行为

| 运行环境 | 探测依据 | `update check` 行为 | `update apply` 行为 |
|---|---|---|---|
| **macOS `.app`（`/Applications/Hypha.app`）** | 位于 `*.app/Contents/MacOS/*` 且不在 `/AppTranslocation/` | 正常检查 `macos-arm64` / `macos-x64` | 走两阶段 `SelfReplace`（整包原子 swap + `codesign --verify`） |
| **macOS App Translocation / 只读卷** | 路径含 `/AppTranslocation/` 或所在卷不可写 | 正常提示新版本 | 返回 `Blocked`，提示将 `Hypha.app` 拖入「应用程序」文件夹 |
| **Windows 安装目录 / 绿色目录** | 常规目录（探测 `Hypha.exe` 与卸载注册表） | 正常检查 `windows-x64` | 走两阶段 `SelfReplace` + 等待 `hyphad.exe` 释放锁 + 同步注册表 `DisplayVersion` |
| **Linux 独立安装（`/usr/local/bin` 等）** | 非容器、非 Unraid、非系统包管理器托管 | 正常检查 `linux-{x64,arm64}-{core,desktop}` | 走两阶段 `SelfReplace` + 原地重启 `systemd` 服务 |
| **Unraid NAS** | 存在 `/etc/unraid-version` 且存在 `/boot/config/plugins/hypha.plg` | 正常检查新版本并展示更新日志 | 走 `UnraidPlugin`：直接委托 `plugin update hypha.plg`（或提示在 Unraid Plugins 页点击更新），**绝不覆盖易失性 `/usr/local/bin`** |
| **RouterOS / Docker / Homebrew / apt** | 存在 `/.dockerenv`、`/run/.containerenv`、或路径位于 `/opt/homebrew` / `/usr/bin` | 正常检查并提示新版本 | 返回 `ExternalManaged`，输出对应升级命令（如拉取新容器镜像 / `brew upgrade`） |

---

## 5. 核心更新流程：两阶段状态机与自动回滚

### 5.1 全链路时序与状态流转

```mermaid
sequenceDiagram
    actor User as 用户 / 桌面端 / CLI
    participant Stage as Phase 1: 非特权用户态 (download)
    participant Mirror as 镜像源 / GitHub Releases
    participant Commit as Phase 2: 最小特权切换 (install-staged)
    participant Daemon as hyphad 系统服务 (本地 IPC)

    User->>Stage: 触发检查 / 下载更新
    Stage->>Mirror: 拉取 manifest.v2.json + .sig.json (HTTPS)
    Stage->>Stage: Ed25519 多公钥验签 + 检查 channel/seq/expires/min_version
    Stage->>Mirror: 按 mirrors 回退下载压缩包 (支持断点续传 + 进度条)
    Stage->>Stage: 校验字节大小 + SHA-256 -> 写入用户缓存目录
    Stage-->>User: 「vX.Y.Z 已下载就绪」(此时尚未弹任何密码框)

    User->>Commit: 确认安装 -> 触发 1 次 OS 提权 (仅耗时 1-2s)
    Commit->>Commit: 【防 TOCTOU】独立二次验签 manifest + 二次校验归档 SHA-256
    Commit->>Commit: 在 0700 特权临时目录解压 + 校验 expected_entries
    Commit->>Commit: 写入 update-journal.json
    Commit->>Daemon: 优雅停服并等待进程退出 (释放文件锁)
    Commit->>Commit: 原子替换二进制 / .app Bundle + 新 CLI --version 冒烟
    Commit->>Daemon: 原地启动服务 (保留全部原启动参数!)
    Commit->>Daemon: 轮询本地 IPC Status (<= 10s): 校验 daemon_version == target && tunnel_ready

    alt 全部健康校验通过
        Commit->>Commit: 清理 journal + 刷新 Windows DisplayVersion (如适用)
        Commit-->>User: 更新成功 -> 桌面端按稳定安装路径拉起新版本并退出旧进程
    else 任一步失败
        Commit->>Daemon: 停止异常新服务
        Commit->>Commit: 从 .bak 原子还原旧二进制
        Commit->>Daemon: 原地重新拉起旧服务并确认恢复
        Commit-->>User: 已自动安全回滚至旧版本 + 返回精确错误原因
    end
```

### 5.2 Phase 1：非特权预备（`Stage`）细节

- **缓存目录位置**：`<user_cache_dir>/hypha/updates/<version>/`
  - `update-manifest.v2.json`
  - `update-manifest.v2.sig.json`
  - `<archive_filename>`（下载中为 `<archive_filename>.part`）
  - `staged.json`（元数据：`version`、`target_key`、`staged_at`、`archive_sha256`）
- **断点续传与镜像回退（`crates/hypha-updater/src/http.rs`）**：
  - 若 `.part` 已存在且小于 `asset.size`，发送 `Range: bytes=<len>-`；服务端返回 `206 Partial Content` 则追加写入，返回 `200 OK` 则从头覆盖。
  - 若当前镜像连接失败、超时或返回 5xx/404，自动切换到 `mirrors` 中的下一个源，全部失败再聚合报错。
  - 实时回调 `ProgressCallback(DownloadProgress { downloaded, total, speed_bps, mirror_index })`：CLI TTY 显示进度条（如 `12.4 / 18.0 MB (69%) · 3.2 MB/s`），桌面端实时渲染进度条与「取消下载」按钮。
  - 缓存清理：保留最新 1 个已下载版本，自动清理更早的过期缓存目录。
  - **用户态下载互斥锁**：在 `<user_cache_dir>/hypha/updates/download.lock` 持有文件排他锁，防止桌面端后台自动下载与手动 CLI `hyphactl update download` 同时写入同一 `.part` 文件。

### 5.3 Phase 2：最小特权原子切换（`Commit`）细节

1. **零信任二次复验（防 TOCTOU）**：
   - `install-staged --staged-dir <dir>` **绝不接受已解压目录**，只读取 `<dir>` 中的原始 `update-manifest.v2.json`、`update-manifest.v2.sig.json` 与 `<archive>`。
   - 在提权进程内使用内置公钥重新验签，再流式读取 `<archive>` 复制进特权独占临时目录（Unix `0700`，Windows 仅 Administrators/SYSTEM ACL），边复制边计算 SHA-256；校验通过后在特权目录内解压并核对 `expected_entries`。
2. **原地服务启停（绝不重写服务配置）**：
   - **前提依赖**：由各平台服务模块提供统一的原生启停原语（均使用统一服务名常量，彻底消除任务名拼写错配）：
     - macOS：`launchctl bootout` / `launchctl kickstart -k system/io.hypha.daemon`（保留 `/Library/LaunchDaemons/io.hypha.daemon.plist` 原参数；并将新 `hyphad` 同步至 `/private/var/db/io.hypha.daemon/` 或使 plist 直接指向固定受控路径并清理旧哈希残留）
     - Linux：`systemctl stop hypha.service` / `systemctl start hypha.service`（保留原 unit drop-in 与全部参数）
     - Windows：`Stop-ScheduledTask -TaskName 'HyphaDaemon'` + 等待 `hyphad.exe` 进程句柄退出（最多 5s，每 100ms 轮询）→ 替换 → `Start-ScheduledTask -TaskName 'HyphaDaemon'`
   - **SSH 远程自更新防断网保护**：Unix 下在执行停服与重启阶段屏蔽 `SIGHUP`（`SIG_IGN`），并在 CLI 侧确认服务恢复或回滚完成后再退出，避免通过 Hypha VPN SSH 升级远端节点时因隧道闪断触发 `SIGHUP` 中断回滚逻辑。
3. **端到端 IPC 版本与健康探活（核心新增）**：
   - 在 `crates/hypha-protocol/src/control.rs` 的 `ControlResponse::Status` 中新增字段：
     ```rust
     #[serde(default)]
     pub daemon_version: Option<String>,
     ```
   - `hyphad` 返回 `env!("CARGO_PKG_VERSION")` 作为 `daemon_version`。
   - 新服务启动后，更新器轮询本地 IPC `ControlRequest::Status`（超时 10 秒，间隔 250ms），必须同时满足：
     1. IPC 连接成功并收到 `ControlResponse::Status`；
     2. `daemon_version` 等于目标版本 `manifest.version`；
     3. `readiness.tunnel_ready == true`（若节点当前处于 `paused == true` 则放行隧道检查）。
   - 超时或版本不匹配即判定新版本启动异常，**自动触发全量回滚**。
4. **崩溃恢复日志（`update-journal.json`）与特权互斥锁（`update.lock`）**：
   - Phase 2 入口先在系统服务状态目录获取排他文件锁 `update.lock`（非阻塞尝试，已占用则立即返回友好错误“已有另一个更新正在进行中”），彻底杜绝桌面端与 CLI 并发执行原子替换。
   - `update-journal.json` 存放于系统服务状态目录，记录 `phase` (`Swapping` / `Verifying` / `Committed`)、备份路径映射与原服务运行状态。
   - 若升级中途机器断电，下次执行任何 `hyphactl update` 或服务启动前可检测未完成日志并自动完成恢复或回滚。

### 5.4 Phase 3：桌面端优雅交接（`Handoff`）

- **稳定逻辑路径拉起（彻底弃用 `std::env::current_exe()`）**：
  - `InstallLayout` 明确给出更新后新桌面端的逻辑路径：
    - macOS：使用 `open -n <app_dir> --args --open`（由 LaunchServices 干净拉起替换后的 `/Applications/Hypha.app`）
    - Windows：使用 `<install_dir>\Hypha.exe --open`（不依赖旧进程被改名的 `.bak` 路径）
    - Linux：使用 `<install_dir>/hypha --open`
- **Windows 注册表版本同步**：替换完成后检查 `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Hypha_is1`（Inno Setup 项），存在则同步写入新的 `DisplayVersion`，保持控制面板与软件内版本号完全一致。
- **备份惰性清理**：Windows 上仍在运行的旧 `Hypha.exe.hypha-bak-*` 可能在提交瞬间被锁定无法删除；新版本启动后在空闲阶段自动扫描并清理残留 `*.hypha-bak-*` 文件。
- **CLI 触发桌面包更新的协调提示**：若用户通过终端执行 `hyphactl update apply` 更新包含桌面客户端的安装目录（`has_desktop == true`），更新提交后检测桌面端进程（`Hypha` / `hypha`）是否在运行；若仍在运行，打印清晰提示提醒用户退出并重新打开 `Hypha` 桌面应用以加载新版本界面。

---

## 6. 桌面端与 CLI 用户体验设计

### 6.1 桌面端（GPUI）更新交互状态机

| 状态 | 用户看到的界面 | 可执行操作 |
|---|---|---|
| `Idle` | 设置页显示当前版本、更新通道（稳定版/测试版）、上次检查时间 | 「检查更新」 |
| `UpdateAvailable` | 温和顶部横幅（可忽略此版本）+ 托盘图标角标 + 设置页更新日志摘要 | 「下载更新」「查看发行说明」「忽略此版本」 |
| `Downloading` | **零密码弹窗**，实时进度条 + 已下载/总大小 + 下载速率 + 当前镜像源 | 「取消下载」 |
| `ReadyToInstall` | 横幅变为「vX.Y.Z 已下载就绪，重启以完成更新」（支持开启「后台自动下载更新」） | 「立即重启更新」「稍后再说」 |
| `Installing` | 弹出一次简洁确认框（说明连接将短暂中断 2 秒）→ 触发 1 次 OS 提权 → 1–2 秒完成并自动重启新应用 | 仅等待 |
| `MigrationRequired` | 当 `current < min_self_update_version` 时，直接展示 `migration_notice` | 「前往下载页面」 |
| `Error` | 清晰中文错误原因（区分网络失败 / 取消授权 / 校验失败 / 已自动回滚） | 「重试安装」（复用已下载缓存，不重复下载！） |

### 6.2 CLI 命令体系（`hyphactl update`）

| 命令 | 权限需求 | 用途 |
|---|---|---|
| `hyphactl update check [--channel stable\|beta] [--mirror <url>] [--json]` | 普通用户 | 验签清单、识别平台策略、输出版本/体积/发布说明/是否需跨代迁移 |
| `hyphactl update download [--channel ...] [--mirror <url>] [--json]` | 普通用户 | 仅执行 Phase 1：下载（断点续传+进度条）并校验至缓存目录 |
| `hyphactl update apply [--yes] [--force] [--dry-run] [--no-restart] [--channel ...] [--mirror <url>] [--json]` | 自动适配 | 一键串联 Phase 1 + Phase 2；若当前需提权且无权限，**先在下载前就明确提示**；在 Unraid/容器下按 `UpdateStrategy` 自动分流 |
| `hyphactl update install-staged --staged-dir <path> [--no-restart] [--json]` | 特权用户 | 执行 Phase 2：二次独立验签 + 原子替换 + 原地重启 + IPC 健康探活 + 自动回滚 |
| `hyphactl update channel [stable\|beta]` | 普通用户 | 查看或切换更新通道（写入偏好配置） |
| `hyphactl update verify --manifest <file> --sig <file> [--archive <file>]` | 普通用户 | 离线校验本地清单签名与归档哈希（供运维审计与自动化脚本） |

---

## 7. 发布工具链设计（`hypha-ca release`）

发版体验同样决定更新系统是否容易出错，同步升级 `bins/hypha-ca` 的 `release` 子命令组：

1. **生成带 `key_id` 的离线发布密钥**：
   ```bash
   hypha-ca release keygen \
     --key-id release-2026-a \
     --out ~/.config/hypha-release/release-2026-a.toml
   ```
   输出 TOML 包含 `key_id`、`release_pub_hex`、`release_secret_hex`（权限 `0600`），并打印可直接粘贴进 `crates/hypha-updater/src/keys.rs` 的常量片段。
2. **一键构建并签名 Manifest v2**：
   ```bash
   hypha-ca release sign \
     --key ~/.config/hypha-release/release-2026-a.toml \
     --version 0.2.0 \
     --seq 200 \
     --channel stable \
     --dist-dir dist/v0.2.0 \
     --mirror "https://github.com/laoxu780/hypha/releases/download/v0.2.0" \
     --mirror "https://mirror.example.com/hypha/releases/v0.2.0" \
     --min-self-update 0.2.0 \
     --expires-days 90 \
     --notes-url "https://github.com/laoxu780/hypha/releases/tag/v0.2.0" \
     --notes-file RELEASE_NOTES.md
   ```
   - 自动扫描 `dist/v0.2.0` 中的归档文件，**自动检查每个归档内部是否包含预期二进制文件**（防止打包脚本漏打文件导致全网更新失败！），生成 `update-manifest.v2.json` 与 `update-manifest.v2.sig.json` 并当场用对应公钥自验签。
3. **发版前全量核验**：
   ```bash
   hypha-ca release verify \
     --manifest dist/v0.2.0/update-manifest.v2.json \
     --sig dist/v0.2.0/update-manifest.v2.sig.json \
     --dist-dir dist/v0.2.0
   ```
   在上传 GitHub Release 前一次性验证签名、有效期、全部文件哈希与包内结构完整性。

---

## 8. 远期扩展点：去中心化 Mesh 内节点加速缓存（零安全妥协）

由于 Updater v2 的传输层与密码学验证完全解耦，未来只需在 `crates/hypha-updater` 中扩展一个 `ArchiveSource` trait：
- `HttpsMirrorSource`（默认，v2 首批实现）
- `MeshPeerCacheSource`（远期）：在 Mesh 内部开启了 `--cache-updates` 的公网中继或 NAS 节点，通过本地/Mesh 内部只读通道向同网邻居分发已缓存的 `update-manifest.v2.*` 与压缩包；下游弱网/国内节点拉取后走**完全相同的 Ed25519 多公钥验签 + SHA-256 校验流水线**，实现去中心化内网极速分发，且零新增信任风险。

---

## 9. 代码结构规划与分步实施清单

### 9.1 `crates/hypha-updater/src/` 重构模块划分

| 模块文件 | 职责 |
|---|---|
| `keys.rs` `[NEW]` | 内置 `TRUSTED_RELEASE_KEYS`、按 `key_id` 查找、吊销状态校验 |
| `manifest.rs` `[REWRITE]` | Manifest v2 与签名信封数据结构、域分离签名/验签、`release_seq`/有效期/`min_self_update_version` 校验 |
| `strategy.rs` `[NEW]` | `UpdateStrategy` 与 `InstallLayout` 平台自适应探测（macOS `.app` / Translocation / Windows / Linux / Unraid / Docker / Homebrew） |
| `http.rs` `[REWRITE]` | 严格 URL 主机校验、禁止 HTTPS→HTTP 重定向、多镜像自动回退、`.part` 断点续传、流式进度回调 |
| `archive.rs` `[ENHANCE]` | 压缩包安全解压（禁路径穿越/符号链/硬链/超大炸弹）+ `expected_entries` 完整性核对 |
| `stage.rs` `[NEW]` | Phase 1 非特权下载、校验、缓存目录与 `staged.json` 管理、过期缓存清理 |
| `journal.rs` `[NEW]` | `update-journal.json` 持久化与断电崩溃恢复状态机 |
| `commit.rs` `[NEW]` | Phase 2 最小特权入口：防 TOCTOU 二次验签与二次哈希、`0700` 特权解压、原子文件替换、回滚执行器（取代旧 `install.rs`） |
| `health.rs` `[NEW]` | `--version` 冒烟 + 本地 IPC `ControlRequest::Status` 版本号与 `tunnel_ready` 轮询探活 |
| `lib.rs` `[REWRITE]` | 对外暴露干净的 `check`、`stage`、`commit_staged`、`detect_strategy` 顶层 API |

### 9.2 周边模块协同改动

1. **`crates/hypha-protocol/src/control.rs` & `crates/hypha-node/src/engine.rs`**：在 `ControlResponse::Status` 新增 `#[serde(default)] pub daemon_version: Option<String>`，由 `hyphad` 填入 `env!("CARGO_PKG_VERSION")`。
2. **`bins/hyphactl/src/service/`**：补齐各平台**原地启停**原语（`stop_for_update` + 进程退出等待、`start_after_update`），统一 Windows 任务名常量为 `HyphaDaemon`，不再通过重跑 `service install` 重启服务。
3. **`bins/hyphactl/src/update.rs`**：重写为调用 `hypha-updater` v2 API，提供 `check` / `download` / `install-staged` / `apply` / `channel` / `verify`，加入 TTY 进度条、`SIGHUP` 保护与权限预检。
4. **`bins/hypha-desktop/`**：接入两阶段流（用户态后台/进度条下载 → 确认后单次提权执行 `hyphactl update install-staged` → 基于稳定安装路径拉起新版本并退出旧进程）。
5. **`bins/hypha-ca/src/main.rs`**：升级 `hypha-ca release` 为 `keygen` / `sign` / `verify`（支持 `key_id`、多镜像、`expected_entries` 自动探测、`expires_days`）。

### 9.3 推荐实施顺序

1. **Step 1**：重构 `crates/hypha-updater` 核心（`keys` / `manifest` / `strategy` / `http` / `archive` / `stage` / `journal` / `commit` / `health`）并跑通全套单元与故障注入测试。
2. **Step 2**：在 `hypha-protocol` / `hypha-node` 补齐 `daemon_version`，在 `hyphactl/src/service/` 补齐原地启停与 Windows 句柄释放等待。
3. **Step 3**：重写 `bins/hyphactl/src/update.rs` 与 `bins/hypha-ca` 的 `release` 命令。
4. **Step 4**：在桌面端接入两阶段进度条下载 + 单次提权切换 + 稳定路径重启 + Windows `DisplayVersion` 同步。

---

## 10. 故障注入与自动化验证矩阵（Verification Plan）

所有测试均在临时目录、本地回环 HTTP 测试服务器和平台存根上运行，**严禁触碰真实宿主机状态**：

### 10.1 必测故障注入用例

| 编号 | 测试场景 | 预期行为 |
|---|---|---|
| `T1` | **URL 绕过与降级拦截** | `http://localhost.evil.com/m.json`、`http://127.0.0.1.evil.com/m.json` 及 `https -> http` 重定向全部被直接拒绝 |
| `T2` | **多公钥轮换与吊销** | 用 `key-2` 签名的 manifest 验证通过；用标记 `revoked = true` 的 `key-1` 或未知 `key_id` 验证失败 |
| `T3` | **防降级与防冻结** | `version <= current` 或 `release_seq <= last_seq` 拒绝自动更新；`expires_at` 已过期拒绝静默更新并报错 |
| `T4` | **跨代迁移门槛** | `current < min_self_update_version` 时不下载压缩包，返回 `MigrationRequired` 及 `migration_notice` |
| `T5` | **多镜像回退与断点续传** | Mirror 1 返回 503，自动切 Mirror 2 成功；写入一半 `.part` 文件后通过 HTTP `206 Range` 续传完成且 SHA-256 通过 |
| `T6` | **TOCTOU 篡改防御** | Phase 1 完成后恶意修改用户缓存中的归档字节，Phase 2 `install-staged` 独立二次校验立即拦截且不修改任何目标文件 |
| `T7` | **压缩包完整性与逃逸** | 缺少 `expected_entries` 任一文件或包含 `../` / symlink 立即拒绝解压 |
| `T8` | **冒烟失败自动回滚** | 注入退出码非 0 的假新二进制，`commit` 自动将旧二进制从 `.bak` 还原且文件内容与升级前完全一致 |
| `T9` | **IPC 版本探活失败回滚** | 新服务启动后存根 IPC 返回旧版本号或超时无响应，`commit` 自动回滚旧二进制并重新拉起旧服务 |
| `T10` | **平台策略分流** | 模拟 `/etc/unraid-version` + `hypha.plg` 识别为 `UnraidPlugin`；模拟 `/.dockerenv` 识别为 `ExternalManaged`；模拟 `/AppTranslocation/` 识别为 `Blocked` |
| `T11` | **跨进程并发互斥锁** | 持有 `download.lock` / `update.lock` 时并发启动第二个下载或 `commit` 请求，立即返回明确互斥错误且不破坏正在进行的事务 |

### 10.2 自动化验证命令

```bash
# 1. 核心 workspace 与 hypha-updater 全量锁定测试（含上述 T1-T10）
cargo test --workspace --locked

# 2. 独立桌面客户端锁定测试
cargo test --manifest-path bins/hypha-desktop/Cargo.toml --locked

# 3. 格式与空白字符卫生检查
git diff --check
```
