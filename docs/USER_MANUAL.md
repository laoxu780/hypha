# Hypha Mesh VPN 用户手册

> **Hypha** 是一款使用 Rust 编写的去中心化自愈 Mesh VPN，融合了 **Tailscale 的零配置易用性 / NAT 穿透 / 子网路由 / MagicDNS** 与 **tinc 的多跳自愈 Mesh 拓扑 / 无单点依赖架构**。

---

## 目录

- [组件与快速开始](#1-核心特性与组件架构)
- [安装与升级](#3-多平台客户端安装与使用)
- [子网、出口节点、MagicDNS 与设备安全](#4-核心进阶功能)
- [同时连接多个网络](#46-同时连接多个网络)
- [配置文件参考](#5-配置文件-nodetoml-参考)
- [命令行速查](#6-命令行速查表)
- [常见问题](#7-常见问题排查faq)
- [源码构建](#8-从源码编译与全平台打包)

## 1. 核心特性与组件架构

### 核心特性
- **端到端加密（Noise IK + ChaCha20-Poly1305）**：所有业务流量均在源节点与目标节点之间端到端加密，即使经过中继节点转发，中继也无法解密任何数据。
- **去中心化自愈路由（Signed Gossip + Dijkstra）**：无中心控制面单点故障；全网节点通过 Ed25519 签名的链路状态 Gossip 实时同步拓扑，基于延迟与跳数自动计算最短路径，任一中继故障数秒内自动切换。
- **中继优先，静默升级直连（Relay-First, Upgrade-to-Direct）**：支持 IPv4/IPv6 双栈、局域网直连发现、对端反射与 STUN 探测，以及 UDP 被封锁时的 TCP 回退通道。
- **子网路由（Subnet Router）**：支持通告本地局域网段（如 `192.0.2.0/24`）、最长前缀匹配（LPM）、多出口网关自动高可用切换与本机局域网冲突保护。
- **全自动 MagicDNS**：内置 RFC 标准 DNS 解析器，支持自定义域名后缀（如 `*.hypha`、`*.home.lan`）与静态内网设备别名。

### 解耦组件一览

| 组件 | 作用 | 运行场景 |
|---|---|---|
| `hyphad` | 极简无头后台引擎（TUN 数据面 + Gossip/Dijkstra + MagicDNS + 本机 IPC） | 服务器、NAS、桌面端后台服务 |
| `hyphactl` | 命令行工具（初始化网络、入网、邀请、状态/路由/Ping、系统服务安装） | 运维与 CLI 控制 |
| `Hypha`（Linux 为 `hypha`） | 原生托盘、桌面主界面、首次入网窗口 | macOS / Windows / Linux 桌面 |
| `hypha-ca` | 离线根 CA 工具（剥离公网私钥、离线签发节点配置、全网 CRL 吊销） | 高安全零特权部署 |

```text
  [Hypha 原生托盘 / 主界面] ──本机 IPC──▶ [hyphad 后台系统服务 (TUN + Noise)]
                                                                 │
                                                      UDP/IPv6 + TCP 回退
                                                                 ▼
                                                       [其他 Mesh 节点]
```

---

## 2. 快速开始：从零搭建你的 Mesh 网络

### 第 1 步：在首台公网服务器初始化网络
在公网服务器（需在安全组/防火墙放行 **UDP 51820**，可选放行 **TCP 51820**）上执行：

```bash
# 使用默认网段 100.64.0.0/10 与默认域名 *.hypha
sudo hyphactl --config /etc/hypha/node.toml --socket /run/hypha/hypha.sock \
  init --name ecs --network main --relay --public <你的公网IP>:51820

# 如需自定义网段 CIDR 和自定义域名后缀（例如 10.66.0.0/16 与 *.home.lan）：
sudo hyphactl --config /etc/hypha/node.toml --socket /run/hypha/hypha.sock \
  init --name ecs --network main --cidr 10.66.0.0/16 --domain home.lan \
  --relay --public <你的公网IP>:51820
```

### 第 2 步：启动首台服务器后台服务
```bash
# 注册开机自启后台服务（监听 MagicDNS 53 端口）
sudo hyphactl --config /etc/hypha/node.toml --socket /run/hypha/hypha.sock \
  service install --dns-listen 100.64.0.1:53 --accept-routes

```

### 第 3 步：生成一次性邀请码
在持有 CA 的桌面节点选择「设备 → 邀请设备」，或在服务器终端执行：
```bash
# 普通设备（如 mac / win / unraid）
hyphactl --config /etc/hypha/node.toml --socket /run/hypha/hypha.sock \
  invite --name laptop --ttl 86400

# 指定固定虚拟 IP
hyphactl --config /etc/hypha/node.toml --socket /run/hypha/hypha.sock \
  invite --name unraid --ip 100.64.0.4 --ttl 86400

# 签发第二个公网中继节点（需加 --relay）
hyphactl --config /etc/hypha/node.toml --socket /run/hypha/hypha.sock \
  invite --name ecs2 --relay --ttl 86400
```
命令会输出一次性签名邀请码。启用 `--tcp-listen` 的签发节点会生成带 TCP 引导地址的 `hypha2_...`，其余节点生成 `hypha1_...`。批量签发时，有效且待兑换的邀请会占用各自的虚拟 IP。要给已登记设备换机，使用 `hyphactl invite --name <设备名> --ip <原虚拟IP> --replace`。

新版客户端会从入网响应继承网络的 MagicDNS 后缀。`hyphactl join --domain` 可覆盖该设置。旧版签发节点默认下发 `hypha`。

---

## 3. 多平台客户端安装与使用

从 [GitHub Releases](https://github.com/laoxu780/hypha/releases/latest) 下载符合系统和处理器架构的安装包。`Hypha` 是 GPUI 桌面客户端，`hyphactl` 管理本机网络与后台服务，`hyphad` 负责隧道与路由，`hypha-ca` 用于离线签发和吊销设备。

### 3.1 macOS

- Apple Silicon 下载 `hypha-macos-arm64.dmg`，Intel 下载 `hypha-macos-x64.dmg`。
- 打开 DMG，把 `Hypha.app` 拖到「应用程序」，再从 Finder 打开。若本次发行包未经 Apple 公证，请确认来源和 `SHA256SUMS` 后，按系统提示从「系统设置 → 隐私与安全性」允许该应用。登录自启可在「设置与安全」中启用。
- 首次启动可创建网络、粘贴邀请码，或导入离线签发的 `node.toml`。管理员授权通过后，界面依次检查后台服务、隧道和 MagicDNS。取消授权后可用保存的身份重试。
- 「设置与安全」中可把 `hyphactl` 安装到 PATH。桌面配置通常位于 `~/Library/Application Support/hypha/`，后台日志位于 `/var/log/hypha.log`。

### 3.2 Windows

- 运行 `hypha-windows-x64-setup.exe`，默认安装到 `C:\Program Files\Hypha`。安装器添加 PATH、开始菜单和桌面快捷方式，并注册系统卸载入口。用开始菜单或桌面上的 `Hypha` 打开界面。便携安装可解压 `hypha-windows-x64.zip` 到固定目录并打开 `Hypha.exe`。
- 入网后按提示进行 UAC 授权，后台注册为 `HyphaDaemon`，通过本机命名管道管理。Wintun 适配器通常显示为 `Hypha`。Windows 需要支持 Direct3D 的图形驱动。
- 系统卸载入口会移除后台服务并保留网络身份。若只需卸载后台，在管理员 PowerShell 运行 `hyphactl service uninstall`。配置通常位于 `%APPDATA%\hypha`，后台日志为同目录下的 `hyphad.log`。

### 3.3 Linux

从发行页下载 `install.sh` 后运行。脚本识别 `x86_64` / `aarch64`，并根据发行页的 `SHA256SUMS` 校验选定归档。

```bash
sudo sh install.sh
sudo sh install.sh --desktop
```

第一条安装无头工具，第二条加入桌面客户端、应用菜单项和图标。桌面需 Vulkan 驱动，以及 GTK 3、AppIndicator 或 Ayatana AppIndicator、Fontconfig、XKB 和 `pkexec` 权限代理。服务器可直接安装系统服务。`systemd-resolved` 正在运行时，服务安装器为 MagicDNS 写入专用分流配置。

```bash
sudo hyphactl --config /etc/hypha/node.toml join <邀请码> --listen 0.0.0.0:51820 --public 203.0.113.10:51820
sudo hyphactl --config /etc/hypha/node.toml service install
hyphactl --config /etc/hypha/node.toml service status
```

仅公网可达的节点需要 `--public`。将示例公网地址替换为节点的真实公网地址。

Linux 隧道接口通常命名为 `hypha0`。如果该名称已被占用，内核会分配下一个可用的 `hyphaN`。可通过 `hyphactl --json status` 的 `tun_name` 字段查看实际名称。

### 3.4 Unraid

1. 打开「Plugins → Install Plugin」，粘贴 `https://github.com/laoxu780/hypha/releases/latest/download/hypha.plg`。离线安装时下载 `hypha-unraid-x86_64.zip`，解压到 Unraid 后执行包内 `install-unraid.sh`。
2. 打开「Settings → Network Services → Hypha Mesh VPN」，用邀请码入网。网络身份保存在 `/boot/config/plugins/hypha/node.toml`，切换网络会先备份为 `node.toml.bak`。
3. 页面可检测 `br0`、`bond0` 或 `eth0` 的网段，可查看远端子网、Ping 节点、签发邀请和查看 ACL。子网、接收路由和出口配置支持热应用。修改监听参数或服务开关时，页面会先提示连接中断风险。
4. 安装后重新登录 SSH 即可运行 `hyphactl status`。插件为登录 shell 设置了 `HYPHA_CONFIG` 和 `HYPHA_SOCKET`。

### 3.5 RouterOS 7

1. 启用 RouterOS 容器功能。x64 设备下载 `hypha-routeros-amd64.tar`，ARM64 设备下载 `hypha-routeros-arm64.tar`。将对应的 `.tar` 原样上传到 RouterOS 的 Files，再从同一发行页下载 `routeros-setup.rsc`，填写镜像文件名、容器 LAN IP、网关、LAN 网段、Mesh 网段、节点虚拟 IP 和一次性邀请码。
2. 保留挂载到 `/config` 的持久化目录。`HYPHA_DNS_LISTEN=auto` 会从节点证书读取虚拟 IP 并监听该地址的 53 端口。进容器 shell 后可直接用 `hyphactl status`。
3. 按脚本在 RouterOS 上设置 Mesh 回程、LAN 和 WAN 的 masquerade。若容器与 LAN 主机同桥且需要 RouterOS 对这段流量做 NAT，可给容器独立桥或 VLAN。容器内 NAT 也可通过 `HYPHA_MASQUERADE=1` 显式启用，启动日志会报告结果。
4. 升级前备份 `/config`，确认 `comment="hypha"` 只匹配一个容器，再按脚本顺序停止、移除旧容器、导入并启动新镜像。保留原配置挂载目录。

### 3.6 Android

1. 从 [GitHub Releases](https://github.com/laoxu780/hypha/releases/latest) 下载 `hypha-android-arm64.apk`。需要 Android 8.0 或更新版本和 ARM64 设备。打开 APK 并按系统提示允许当前下载来源安装应用。内部验证包和正式签名包使用不同签名时，Android 会要求先卸载原应用，卸载会清除手机上的本机身份。
2. 打开 Hypha，选择「扫描二维码加入」或「手动粘贴邀请码」。扫码使用开源 ZXing。确认页面显示的目标网络、设备名和虚拟 IP，选择「授权系统 VPN 并加入网络」。
3. 在「设备」页开启或暂停 VPN，点开设备卡片可查看版本、系统平台和流量，并进行 Ping 探测。在「路由」页可选择出口节点，或分别开启和关闭远端子网。
4. 可在系统快捷设置中添加「Hypha VPN」磁贴。进入「设置」可管理分应用绕过、系统始终开启 VPN、电池优化和运行日志，也可以分享脱敏诊断摘要。网络身份保存在应用私有目录，系统备份已关闭。

开发构建使用 JDK 17、Android SDK 35、NDK `27.2.12479018`、Rust `aarch64-linux-android` 目标和 `cargo-ndk 4.1.2`。在 `mobile/android` 下运行 `./gradlew testDebugUnitTest assembleDebug`。GitHub Actions 在 PR 上生成调试 APK，在版本标签上生成发行 APK。设置 `HYPHA_ANDROID_KEYSTORE_B64`、`HYPHA_ANDROID_STORE_PASSWORD`、`HYPHA_ANDROID_KEY_ALIAS` 和 `HYPHA_ANDROID_KEY_PASSWORD` 后，工作流会使用发行密钥签名。未配置密钥时保留未签名的工作流产物，供离线签名使用。

### 3.7 从 v0.1.x 迁移与后续更新

v0.1.x 升级到 v0.2.0 时，先备份 `node.toml`，再手动安装新版。旧命令行 `hypha` 改名为 `hyphactl`。Windows 旧便携包中的 `hypha.exe` 是旧 CLI，请停止旧托盘、使用新版安装器或把新版 ZIP 解压到新目录，并从新版界面重新注册现有身份。macOS 退出旧托盘后覆盖 `/Applications/Hypha.app`，再从「设置与安全」升级后台。Linux 保留同一份配置路径，并用新版 `hyphactl service install` 更新服务定义。此前签发且未过期的邀请码仍可使用。

```bash
hyphactl update check
hyphactl update apply --dry-run --json
hyphactl update apply
```

在 Linux 和 macOS 上，普通用户或 root 都可以直接运行 `hyphactl update check` 和 `hyphactl update apply`。普通用户在安装阶段通过 `sudo` 授权。root 启动时，Hypha 会以低权限子进程完成联网和下载，再以 root 身份离线安装。无人值守更新可使用 `hyphactl update apply --yes`。

在 Windows 和 Windows Server 上，普通终端和管理员终端都可以检查、下载和安装更新。普通终端在安装阶段请求管理员授权。已经以管理员权限运行时，可直接执行 `hyphactl update apply`。

也可以用 `hyphactl update download` 只下载并校验更新包。该命令输出暂存路径，可交给 `hyphactl update install-staged --staged-dir <暂存路径>` 在管理员终端离线安装。桌面端在「设置与安全 → 软件更新」下载安装，需要提权时会在下载完成并确认安装后请求管理员授权。

安装器会再次验证 Ed25519 签名、有效期、发布序号、归档大小和 SHA-256，并保留已有服务启动参数。新版后台的 IPC 版本或隧道就绪检查失败时，会恢复原二进制并重新启动旧服务。可用 `hyphactl update channel stable` 或 `hyphactl update channel beta` 切换通道。旧 v1 客户端需要先手动安装支持 v2 的版本。

Unraid 请使用「Plugins → Check for Updates」。容器安装请更新镜像并保留配置挂载。

## 4. 核心进阶功能

### 4.1 Subnet Router（访问远端局域网）

让身处公司/外出的设备像在家一样直接访问家里局域网的路由器、NAS、PVE、摄像头等设备。

1. **在局域网出口网关节点通告网段**：
   - Unraid：直接在插件设置页填写 `192.0.2.0/24`。
   - Linux 网关：
     ```bash
     # 开启转发与 NAT 伪装（让内网设备免配回程路由）
     sudo sysctl -w net.ipv4.ip_forward=1
     sudo iptables -t nat -A POSTROUTING -s 100.64.0.0/10 -d 192.0.2.0/24 -j MASQUERADE

     # 启动或热更新通告子网
     hyphactl set --advertise-routes 192.0.2.0/24
     ```
2. **在客户端节点接收路由**：
   - 桌面托盘：直接勾选「局域网子网路由 → **接收远端局域网路由 (Accept Routes)**」；
   - CLI：`hyphactl set --accept-routes true`（或启动参数加 `--accept-routes`）。
3. **内置安全与高可用机制**：
   - **本地局域网冲突保护**：如果本机物理网卡已经位于 `192.0.2.0/24`（比如你人就在家里），客户端会自动跳过下发该内核路由，绝不劫持本机局域网。
   - **最长前缀匹配（LPM）与多网关自愈**：`/26` 自动优先于 `/24`；两台设备同时通告同一网段时自动按 Dijkstra 最低开销选路，主网关离线自动切换备网关。

Linux 支持自动安装远端子网路由和 Exit Node 的 IPv4 全局路由。用 `hyphactl status` 查看请求的出口、实际转发的出口和清理进度。如果关闭或切换时只撤回了一个 `/1`，剩余半边仍可经可达且获 ACL 允许的旧出口转发。旧出口失效或被拒绝时，该半边的公网流量会中断，直到路由撤回或接管完成。

macOS 和 Windows 的删除 API 无法在内核执行时核验 Hypha 的路由所有权。这两种平台停用自动安装远端子网路由和 Exit Node 的 IPv4 全局接管，Mesh 虚拟 IP 仍可直达。由管理员单独配置到 Hypha TUN 的子网路由仍可配合「接收远端局域网路由」使用，安装与清理由管理员负责。`hyphactl status` 会说明请求的出口无法接管。升级前由旧版本安装的遗留路由也由管理员核实后处理。

---

**出口节点配置**

1. 用 Linux、Unraid 或 RouterOS 上具备公网出口的节点作为网关。在网关启用 IPv4 转发，并按真实出口接口配置 NAT 与防火墙转发。Unraid 可在插件内启用「通告为出口节点」和 NAT 伪装。
2. 在网关执行 `hyphactl set --advertise-exit-node true`。在 Linux 客户端执行 `hyphactl set --exit-node <网关名>`，或在桌面「路由与出口」选择网关。
3. 用 `hyphactl status` 检查请求出口和实际生效出口，用 `hyphactl set --exit-node off` 关闭。

**平台边界**：macOS 和 Windows 的桌面端可以选择出口，但当前只将已经进入 TUN 的流量交给该出口。需要全设备自动接管 IPv4 默认路由时使用 Linux 客户端，或由管理员用系统工具配置并维护自己的路由。

### 4.2 MagicDNS 与自定义域名 / 自定义 CIDR

#### 1. 自动域名访问
安装服务后，各系统自动配置分流 DNS（不影响公网正常上网）：
- **macOS**：自动写入 `/etc/resolver/<域名>` → 本机 `127.0.0.1:15353`
- **Windows**：自动创建 NRPT 规则 `.<域名>` → 本机虚拟 IP `:53`
- **Linux / ECS**：通过 `systemd-resolved` 将 `~<域名>` 分流至本机虚拟 IP `:53`
- **RouterOS 路由器（全家无感）**：`IP → DNS → Static` 添加正则 `.*\.hypha$` 转发至 `100.64.0.1`（或 Unraid 虚拟 IP）。

直接即可使用：`ping ecs.hypha`、`ssh root@unraid.hypha`。

#### 2. 自定义域名后缀与局域网设备别名
修改各节点 `node.toml` 即可（无需重签证书，改完重启服务或重跑 `service install` 自动刷新系统分流规则）：
```toml
dns_domain = "home.lan"   # 任意自定义后缀，如 home.lan / my.vpn / corp.internal

[dns_records]
router = "192.0.2.1"   # 解析 router.home.lan -> 192.0.2.1
pve    = "192.0.2.10"  # 解析 pve.home.lan    -> 192.0.2.10
```

#### 3. 自定义虚拟网段 CIDR
初始化网络时指定 `--cidr` 即可（如 `10.66.0.0/16`、`172.22.0.0/16`），后续所有邀请码、证书、Unraid NAT 规则都会自动适配该网段。

#### 4. 与 Clash / Mihomo / Surge 等代理软件共存
若本机开启了代理软件的 TUN + Fake-IP 模式，请在代理配置中添加以下分流（避免代理劫持 `.hypha` 解析）：
```yaml
dns:
  fake-ip-filter:
    - '*.hypha'
  nameserver-policy:
    '+.hypha': '127.0.0.1:15353'   # Windows 改为 '100.64.0.1:53' 或本机虚拟IP:53
```

#### 5. 使用自己的公网域名 + HTTPS 绿锁（可选）
如果你有自己的域名（如 `example.com`），可在云解析直接添加 **A 记录指向 Hypha 虚拟 IP**（如 `unraid.example.com → 100.64.0.4`），再配合 Caddy / Nginx Proxy Manager 使用 DNS-01 申请免费泛域名 SSL 证书，实现公网不可见、内网绿锁 HTTPS 访问。

---

### 4.3 Hypha 桌面主界面

在托盘选择「打开 Hypha 主界面」。桌面程序通过 `hypha.sock` 与本机后台通信，Windows 使用由相同路径派生的本机命名管道。

- **设备**显示本机 MagicDNS、虚拟 IP、CA 状态，以及各设备的连接方式、延迟和 IPv4 NAT 类型。设备行上的“本机接收”和“本机发送”从本机 Hypha 服务启动起累计，只统计与该设备交换的隧道 IP 流量。设备行上的 Ping 会在底部显示结果。CA 节点可生成邀请码或复制 CLI 入网命令。
- **IPv4 NAT**使用公网对端反射和节点配置中的 `stun_servers`。默认探测小米和哔哩哔哩的 STUN 服务器。将 `stun_servers` 设为 `[]` 可仅使用公网对端反射。一个探测目标可确认是否观察到地址或端口转换。不同公网 IP 的探测结果可区分端点无关与端点相关映射。探测结果不足时会显示“未知”或“类型待确认”。节点发布自己的探测结果，支持此功能的节点会沿 Mesh 传播，供设备列表和 `hyphactl status` 显示。
- **路由与出口**可热切换全局出口和 `accept-routes`，查看远端子网并编辑本机通告。全局出口启用时会显示关闭按钮。
- **拓扑与诊断**可从下拉框或拓扑节点切换视角，查看连线和 Dijkstra 路径。全网矩阵由用户按需加载，点击可达单元格可从行设备发起实测 Ping。
- **设置与安全**可管理登录自启和托盘复制偏好，导入 CA 签名 ACL 文件、查看后台日志和复制诊断包。在侧栏「网络」中选择一个配置，即可查看该网络的设备、路由、拓扑和安全策略；连接或断开某个配置时，其他网络继续运行。

---

### 4.4 离线根 CA 与设备吊销（`hypha-ca`）

如果希望公网服务器不保存根 CA 私钥（零特权中继），或需要紧急踢出丢失设备：

```bash
# 1) 从现有节点剥离出离线根 CA 文件 ca.toml（加 --strip-source 会清除原节点的 CA 私钥）
hypha-ca extract --from /etc/hypha/node.toml --out ca.toml --strip-source

# 2) 使用离线 CA 直接签发新节点配置文件（无需联网）
hypha-ca issue --ca ca.toml --name ipad --ip 100.64.0.9 \
  --bootstrap-node /etc/hypha/node.toml --bootstrap-addr 203.0.113.10:51820 \
  --out ipad.toml

# 3) 生成签名吊销列表。每份 CRL 的序列号必须大于已生效版本。
hypha-ca revoke --ca ca.toml --node-id 12cf23a7 --out crl.b64
hyphactl crl apply crl.b64
hyphactl crl status --json
```

本机 IPC 应用 CRL 后，经 Gossip 在 Mesh 中传播。可从桌面「设置与安全」导入签名 CRL。一天内多次生成 CRL 时，请用 `hyphactl crl status` 确认序列号；如需在同一秒连续签发，显式传入更大的 `--seq`。

### 4.5 去中心化 ACL

从 [ACL 示例](acl.example.toml) 复制一份策略，第一轮设置 `mode = "audit"`。按设备名、组、目的地址、协议和端口检查管理员、基础设施和访客的访问行为。验证通过后改用 `mode = "enforce"`，用离线 CA 签发更高序列号的新策略，再通过 IPC 导入。

```bash
hypha-ca acl test --policy acl.toml --from friend-pc --to unraid:443
hypha-ca acl test --policy acl.toml --from friend-pc --to 192.0.2.1:22
hypha-ca acl sign --ca ca.toml --policy acl.toml --out acl.b64
hyphactl acl apply acl.b64
hyphactl acl status --json
```

### 4.6 同时连接多个网络

桌面端与系统服务升级后，原有 `node.toml` 会作为 `default` 网络继续使用。额外配置保存在同一目录下的 `profiles/<名称>.toml`。每个启用的网络都由同一个 `hyphad` 进程管理，并拥有独立的隧道、传输端口、路由和网络身份。后台启动时自动连接 `default`，并恢复上次主动启用的命名网络。主动断开或删除的命名配置会从自动恢复列表移除。

在桌面主界面的「网络」列表选择「添加」，可以粘贴邀请码、导入节点配置，或创建新网络。填写独立的配置名称后保存，再点击该行的「连接」。点击名称可切换查看的网络，点击「断开」只关闭该行对应的隧道。旧后台若只支持单网，请先更新并重新注册系统服务。

要替换默认网络，在「系统设置」中选择「切换默认网络」。后台服务会在启用新身份时重启，激活失败时会恢复原配置。要删除命名网络，先在侧栏断开并选中该网络，再到「系统设置」选择「删除网络」并确认。删除后会切回默认网络。

以下示例假设默认网络已完成服务安装，且新网络使用独立的虚拟网段与 MagicDNS 后缀。

```bash
hyphactl profile add office ~/Downloads/office-node.toml
# 也可以直接用邀请码保存一个新配置
hyphactl --profile lab join '<邀请码>' --domain lab.internal

hyphactl profile list
hyphactl profile up office
hyphactl profile up lab
hyphactl --profile office status
hyphactl --profile lab ping gateway
hyphactl profile status --json
hyphactl profile down office
hyphactl profile remove office
```

也可用 `hyphactl --profile lab init --name gateway --network lab --cidr 10.66.0.0/16 --domain lab.internal` 创建命名网络。若默认网络使用自定义路径或 IPC 地址，各命令统一传入 `--config <默认配置>` 和 `--socket <IPC 路径>`。直接运行 `hyphad --config node.toml` 仍以旧单网模式启动，加上 `--profiles` 即可在前台托管多个配置。

切换 Wi-Fi、热点或从休眠唤醒后，后台会检测地址变化，刷新传输和打洞状态，并重新寻找对端。TCP 回退会关闭长时间收不到帧的连接，在后台按退避间隔重拨。仍处于启用状态的隧道若意外退出，后台会先清理旧资源再尝试恢复。可在桌面网络列表点「取消重连」，或用 CLI 停止该配置。Windows 后台计划任务也会在进程崩溃后按一分钟间隔尝试重启。

**并行连接规则**

- 虚拟 CIDR、通告子网及已启用的远端子网不能与另一条活跃隧道的网段重叠。启动时发现重叠会拒绝启动。运行中通过 Gossip 新发现的冲突子网会跳过，并在路由状态中标出冲突配置。
- 不同网络须采用不同的 MagicDNS 后缀。macOS 为新增网络分配独立的本地端口和 `/etc/resolver/<后缀>` 配置，Linux 的 systemd-resolved 按隧道接口设置后缀，Windows 使用按后缀配置的 NRPT 规则。若系统 DNS 配置失败，后台会报告原因，仍可用虚拟 IP 访问已连接的设备。
- 固定 UDP 或 TCP 监听地址不能与另一条隧道抢占同一个端口。普通客户端可使用默认的 `0.0.0.0:0`，由操作系统分配端口。需要固定入口的中继可显式设置 `--listen` 或 `tcp_listen`。
- 同一时刻只有一个 Profile 可以选用 Exit Node。切换前，在原网络运行 `hyphactl --profile <名称> set --exit-node none`，待系统确认拆分路由和 underlay 旁路清理完成，再在新网络启用出口。macOS 和 Windows 的自动路由管理限于 IPv4，「路由与出口」和 `hyphactl status` 会为可手动添加的远端子网提供参考命令。

静态记录可以在网络连接时即时修改。修改命名网络的 DNS 后缀前，先断开该网络。

```bash
hyphactl --profile lab dns list
hyphactl --profile lab dns add printer 192.168.16.25
hyphactl --profile lab dns remove printer
hyphactl profile down lab
hyphactl --profile lab dns domain lab.example.test
hyphactl profile up lab
```

使用管理员权限运行 `hyphactl init --name gateway --install` 或 `hyphactl join '<邀请码>' --install`，可以在创建或保存默认网络后直接安装并激活系统服务。后台支持签发邀请时，`hyphactl invite --name phone --qr` 会在终端显示可供 Android 客户端扫描的二维码。入网超时请核对邀请方是否在线、UDP 防火墙和入口地址，必要时使用 `--tcp-fallback`。邀请码明确过期或已被兑换时，请向管理员索取新邀请码。若邀请方已经重启，尚未兑换的旧邀请码也可能需要重新签发。

---

## 5. 配置文件 `node.toml` 参考

主 TOML 保存节点身份和基础配置。旧文件缺省的 schema 版本按 1 处理，仍可作为单文件导入。接收路由、通告、出口和静态 DNS 等运行偏好单独写入 `node.state.toml`，命名网络使用 `profiles/<名称>.state.toml`。后台加载主文件后只应用证书指纹匹配的旁路配置。替换身份时会忽略旧偏好，回滚恢复旧身份时可继续读取。备份当前网络及其偏好时，请同时保留这两份文件。

`hyphactl config show` 可查看生效配置，支持 `--profile <名称>` 和 `--json`。节点私钥、CA 私钥和 HTTP Bearer Token 均显示为 `<redacted>`。桌面诊断报告使用同样的脱敏规则，原始后台日志可在日志页单独查看。

Windows 新保存的身份文件和新建的命名配置目录使用受限 DACL。可显式运行 `hyphactl config seal`，使用本机 DPAPI 封装密钥，SYSTEM 后台服务可在用户未登录时读取。封装后的配置只能在原机器解密，跨机器迁移前可在原机器运行 `hyphactl config unseal`，再通过安全渠道拷贝恢复为明文的备份。其他平台依赖文件权限和离线 CA 存储。

```toml
network_name = "main"                     # Mesh 网络名称
cidr = "100.64.0.0/10"                    # 虚拟网段（可自定义，如 10.66.0.0/16）
dns_domain = "hypha"                      # MagicDNS 后缀（可随时自定义，如 home.lan）
listen_addr = "0.0.0.0:51820"             # 本地 UDP 监听地址（普通节点可用 0.0.0.0:0）
public_endpoints = ["203.0.113.10:51820"]# 公网中继可达地址（非公网节点留空 []）
stun_servers = ["stun.miwifi.com:3478", "stun.chat.bilibili.com:3478"]
mtu = 1380                                # TUN 虚拟网卡 MTU
control_socket = "/run/hypha/hypha.sock"  # 本地 IPC 控制套接字路径

# 子网路由配置
advertise_routes = ["192.0.2.0/24"]    # 本机对外通告的局域网段
accept_routes = true                      # 是否自动学习并安装远端通告的子网路由

# 可选 TCP 回退设置
# tcp_listen = "0.0.0.0:443"
# tcp_public_endpoints = ["203.0.113.10:443"] # 公网入口与监听地址不同时填写
# tcp_fallback = ["203.0.113.10:443"]         # TCP 入网成功后会记住可达端点

# 身份与密钥（由 init/join 自动生成，权限 0600，请勿泄露）
ca_pub_hex = "..."
ca_secret_hex = "..."                     # 仅 CA 持有节点包含，普通节点为省略
x25519_secret_hex = "..."
ed25519_secret_hex = "..."
cert_b64 = "..."

# 自定义静态 MagicDNS 记录（可选）
[dns_records]
router = "192.0.2.1"
nas = "192.0.2.20"

# 初始引导节点列表（由 join 自动写入）
[[bootstrap_peers]]
cert_b64 = "..."
endpoints = ["203.0.113.10:51820"]
```

---

## 6. 命令行速查表

### `hyphactl` 常用命令

`--config` 和 `--socket` 可使用环境变量 `HYPHA_CONFIG`、`HYPHA_SOCKET`。为已有身份运行 `init` 或 `join` 会被拒绝，确认备份后才可使用 `--force`。下列表格中的特权操作以 Unix 的 `sudo` 为例，Windows 请在管理员终端运行。

| 用途 | 命令 |
|---|---|
| 建网、入网 | `hyphactl init --name gateway`、`hyphactl join <邀请码> --name laptop` |
| 邀请设备 | `hyphactl invite --name laptop --token-only`、`hyphactl invite --name phone --qr` |
| 多网络 | `hyphactl profile list`、`hyphactl profile add office office.toml`、`hyphactl profile up office`、`hyphactl profile down office`、`hyphactl --profile office status` |
| 静态 DNS | `hyphactl dns list`、`hyphactl dns add printer 192.168.16.25`、`hyphactl dns remove printer` |
| 查看身份与状态 | `hyphactl whoami --json`、`hyphactl status -v --watch 2` |
| 路由与连通矩阵 | `hyphactl routes --json`、`hyphactl matrix` |
| 本机或跨节点 Ping | `hyphactl ping laptop -c 4`、`hyphactl ping laptop --from gateway --json` |
| 临时暂停与恢复 | `hyphactl disconnect`、`hyphactl connect` |
| 实时路由配置 | `hyphactl set --accept-routes true`、`hyphactl set --advertise-routes 192.0.2.0/24` |
| 出口节点 | `hyphactl set --advertise-exit-node true`、`hyphactl set --exit-node gateway` |
| ACL 与 CRL | `hyphactl acl apply acl.b64`、`hyphactl acl status --json`、`hyphactl crl apply crl.b64`、`hyphactl crl status` |
| 系统服务 | `sudo hyphactl service install`、`sudo hyphactl service start`、`sudo hyphactl service stop`、`sudo hyphactl service restart`、`sudo hyphactl service uninstall` |
| 运维排障 | `hyphactl service status --json`、`hyphactl doctor --json`、`hyphactl logs -n 100 -f` |
| 软件更新 | `hyphactl update check`、`hyphactl update apply --dry-run` |
| Shell 补全 | `hyphactl completions bash`，也支持 `zsh`、`fish`、`powershell` |

### `hyphad` 后台参数
```bash
hyphad --config <node.toml> --socket <hypha.sock> \
       [--api-listen 100.64.0.1:8081] \
       [--dns-listen 100.64.0.1:53] \
       [--tcp-listen 0.0.0.0:51820] \
       [--tcp-fallback 203.0.113.10:51820] \
       [--advertise-routes 192.0.2.0/24] \
       [--accept-routes] [--no-tun]
```

---

## 7. 常见问题排查（FAQ）

| 现象 | 排查与解决方法 |
|---|---|
| **两台设备一直显示 Relay 中继，没有 Direct 直连** | 常见于双端均在对称 NAT / 运营商多出口 CGNAT 后且无双端公网 IPv6。这是正常的 NAT 物理限制，Hypha 会自动通过中继提供端到端加密转发（中继无法解密流量）；若双端开通公网 IPv6 或处于同一局域网，会自动无感升级为直连。 |
| **域名 `*.hypha` 无法解析，但 IP 可以通** | 1) 检查服务日志确认 MagicDNS 监听成功；<br>2) macOS 检查 `/etc/resolver/hypha` 是否指向 `127.0.0.1` 与 `15353`；<br>3) Windows 在 PowerShell 执行 `Get-DnsClientNrptRule` 确认存在 `.hypha` 规则；<br>4) 若开启了 Clash/Mihomo TUN，请按第 4.2 节添加 `fake-ip-filter` 与 `nameserver-policy`。 |
| **能 Ping 通网关节点，但访问不到网关背后的局域网设备（如 `192.0.2.x`）** | 1) 确认客户端已开启 `--accept-routes`（或在托盘勾选）；<br>2) 确认网关已开启 `net.ipv4.ip_forward=1` 与 `iptables MASQUERADE`（Unraid 插件已自动处理）；<br>3) 确认本机当前物理局域网段没有与目标网段冲突（冲突时会自动跳过防断网）。 |
| **公司网络封禁了全部 UDP 端口** | 邀请签发节点用 `hyphactl service install --tcp-listen 0.0.0.0:443` 启用 TCP 监听，必要时用 `--tcp-public` 填写公网入口。新版客户端使用新生成的邀请码会自动尝试 TCP。旧邀请码可在命令末尾加 `--tcp-fallback <签发节点公网IP>:443`。 |
| **如何查看运行日志** | macOS：`/var/log/hypha.log`；Linux：`journalctl -u hypha.service -n 50`；Unraid：`/var/log/hypha.log`（或直接在 Unraid 插件设置页底部查看）。 |

---

## 8. 从源码编译与全平台打包

```bash
cargo test --workspace --locked
cargo test --manifest-path bins/hypha-desktop/Cargo.toml --locked
python3 packaging/unraid/test_rc.py
cargo build --workspace --release --locked
```

macOS 分别安装两个 Rust 目标，构建独立架构的应用、DMG 和更新 ZIP。正式签名、公证可通过 `HYPHA_SIGNING_IDENTITY` 和 `HYPHA_NOTARY_PROFILE` 启用。

```bash
rustup target add aarch64-apple-darwin x86_64-apple-darwin
bash packaging/macos/build_app.sh --arch arm64 --dmg out/hypha-macos-arm64.dmg --zip out/hypha-macos-arm64.zip
bash packaging/macos/build_app.sh --arch x64 --dmg out/hypha-macos-x64.dmg --zip out/hypha-macos-x64.zip
```

Windows 使用 Rust MSVC 工具链、Windows SDK、Python 和 Inno Setup 6。提前下载 Wintun 0.14.1 归档即可在依赖已缓存的环境中离线打包。`HYPHA_SIGNTOOL` 可指向接收待签名单个路径的签名脚本。

```powershell
./packaging/windows/build_zip.ps1 -Output out/hypha-windows-x64.zip `
  -InstallerOutput out/hypha-windows-x64-setup.exe -WintunArchive C:/cache/wintun-0.14.1.zip
```

Linux 无头发布包用静态 musl 构建；桌面端独立构建，需要系统图形库。在安装开发依赖的 Linux 上运行 `cargo build --release --locked --manifest-path bins/hypha-desktop/Cargo.toml`。全平台归档与签名清单的打包流程见仓库的 `Package Hypha` 工作流和 `AGENTS.md`。
