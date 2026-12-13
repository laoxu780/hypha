# Hypha Mesh VPN 用户手册

> **Hypha** 是一款使用 Rust 编写的去中心化自愈 Mesh VPN，融合了 **Tailscale 的零配置易用性 / NAT 穿透 / 子网路由 / MagicDNS** 与 **tinc 的多跳自愈 Mesh 拓扑 / 无单点依赖架构**。

---

## 目录

1. [核心特性与组件架构](#1-核心特性与组件架构)
2. [快速开始：从零搭建你的 Mesh 网络](#2-快速开始从零搭建你的-mesh-网络)
3. [多平台客户端安装与使用](#3-多平台客户端安装与使用)
   - [3.1 macOS（Hypha.app 菜单栏客户端）](#31-macoshyphaapp-菜单栏客户端)
   - [3.2 Windows（hypha-tray.exe 系统托盘客户端）](#32-windowshypha-trayexe-系统托盘客户端)
   - [3.3 Linux 服务器 / 第二个公网中继节点](#33-linux-服务器--第二个公网中继节点)
   - [3.4 Unraid 原生插件](#34-unraid-原生插件)
4. [核心进阶功能](#4-核心进阶功能)
   - [4.1 Subnet Router（访问远端局域网）](#41-subnet-router访问远端局域网)
   - [4.2 MagicDNS 与自定义域名 / 自定义 CIDR](#42-magicdns-与自定义域名--自定义-cidr)
   - [4.3 全网拓扑控制台（hypha-console）](#43-全网拓扑控制台hypha-console)
   - [4.4 离线根 CA 与设备吊销（hypha-ca）](#44-离线根-ca-与设备吊销hypha-ca)
5. [配置文件 `node.toml` 参考](#5-配置文件-nodetoml-参考)
6. [命令行速查表](#6-命令行速查表)
7. [常见问题排查（FAQ）](#7-常见问题排查faq)
8. [从源码编译与全平台打包](#8-从源码编译与全平台打包)

---

## 1. 核心特性与组件架构

### 核心特性
- **端到端加密（Noise IK + ChaCha20-Poly1305）**：所有业务流量均在源节点与目标节点之间端到端加密，即使经过中继节点转发，中继也无法解密任何数据。
- **去中心化自愈路由（Signed Gossip + Dijkstra）**：无中心控制面单点故障；全网节点通过 Ed25519 签名的链路状态 Gossip 实时同步拓扑，基于延迟与跳数自动计算最短路径，任一中继故障数秒内自动切换。
- **中继优先，静默升级直连（Relay-First, Upgrade-to-Direct）**：支持 IPv4/IPv6 双栈、局域网直连发现、Peer 反射 NAT 穿透（默认零第三方 STUN 依赖）以及 UDP 被封锁时的 TCP 回退通道。
- **子网路由（Subnet Router）**：支持通告本地局域网段（如 `192.168.16.0/24`）、最长前缀匹配（LPM）、多出口网关自动高可用切换与本机局域网冲突保护。
- **全自动 MagicDNS**：内置 RFC 标准 DNS 解析器，支持自定义域名后缀（如 `*.hypha`、`*.home.lan`）与静态内网设备别名。

### 解耦组件一览

| 组件 | 作用 | 运行场景 |
|---|---|---|
| `hyphad` | 极简无头后台引擎（TUN 数据面 + Gossip/Dijkstra + MagicDNS + JSON API） | 服务器、NAS、桌面端后台服务 |
| `hypha` | 命令行工具（初始化网络、入网、邀请、状态/路由/Ping、系统服务安装） | 运维与 CLI 控制 |
| `hypha-tray` | 纯 Rust 原生系统托盘 / 菜单栏应用（macOS `Hypha.app` / Windows `hypha-tray.exe`） | macOS / Windows 桌面用户 |
| `hypha-console` | 独立 Web 全网管理控制台（4 套炫酷主题、任意视角拓扑、N×N 矩阵、跨节点 Ping） | 任意节点或浏览器单文件打开 |
| `hypha-ca` | 离线根 CA 工具（剥离公网私钥、离线签发节点配置、全网 CRL 吊销） | 高安全零特权部署 |

```text
  [macOS Hypha.app / Windows hypha-tray] ──本地 IPC──▶ [hyphad 后台系统服务 (TUN + Noise)]
                                                                 │
                                                      UDP/IPv6 + TCP 回退
                                                                 ▼
  [Web 控制台 hypha-console] ──JSON API──▶ [任意 Mesh 接入点节点 (如 ECS / Unraid)]
```

---

## 2. 快速开始：从零搭建你的 Mesh 网络

### 第 1 步：在首台公网服务器初始化网络
在公网服务器（需在安全组/防火墙放行 **UDP 51820**，可选放行 **TCP 51820**）上执行：

```bash
# 使用默认网段 100.64.0.0/10 与默认域名 *.hypha
sudo hypha --config /etc/hypha/node.toml --socket /run/hypha/hypha.sock \
  init --name ecs --network main --relay --public <你的公网IP>:51820

# 如需自定义网段 CIDR 和自定义域名后缀（例如 10.66.0.0/16 与 *.home.lan）：
sudo hypha --config /etc/hypha/node.toml --socket /run/hypha/hypha.sock \
  init --name ecs --network main --cidr 10.66.0.0/16 --domain home.lan \
  --relay --public <你的公网IP>:51820
```

### 第 2 步：启动首台服务器后台服务与 Web 控制台
```bash
# 注册开机自启后台服务（监听 VPN 私网 JSON API 与 MagicDNS 53 端口）
sudo hypha --config /etc/hypha/node.toml --socket /run/hypha/hypha.sock \
  service install --api-listen 100.64.0.1:8081 --dns-listen 100.64.0.1:53 --accept-routes

# （可选）启动独立全网拓扑控制台（仅监听在 VPN 私网，不暴露公网）
hypha-console --listen 100.64.0.1:8080 --endpoint http://100.64.0.1:8081
```

### 第 3 步：生成一次性邀请码
在控制台右侧表单点击生成，或在服务器终端执行：
```bash
# 普通设备（如 mac / win / unraid）
hypha --config /etc/hypha/node.toml --socket /run/hypha/hypha.sock \
  invite --name laptop --ttl 86400

# 指定固定虚拟 IP
hypha --config /etc/hypha/node.toml --socket /run/hypha/hypha.sock \
  invite --name unraid --ip 100.64.0.4 --ttl 86400

# 签发第二个公网中继节点（需加 --relay）
hypha --config /etc/hypha/node.toml --socket /run/hypha/hypha.sock \
  invite --name ecs2 --relay --ttl 86400
```
命令会输出一次性签名邀请码。启用 `--tcp-listen` 的签发节点会生成带 TCP 引导地址的 `hypha2_...`，其余节点生成 `hypha1_...`。批量签发时，有效且待兑换的邀请会占用各自的虚拟 IP。要给已登记设备换机，使用 `hypha invite --name <设备名> --ip <原虚拟IP> --replace`。

新版客户端会从入网响应继承网络的 MagicDNS 后缀。`hypha join --domain` 可覆盖该设置。旧版签发节点默认下发 `hypha`。

---

## 3. 多平台客户端安装与使用

### 3.1 macOS（`Hypha.app` 菜单栏客户端）

产物位置：`dist/Hypha.app`（Apple Silicon 和 Intel 通用，含 `hypha-tray`、`hyphad`、`hypha`）。正式发布包走 Developer ID 签名与公证流程。

1. **零命令行首次启用**：
   - 双击打开 `Hypha.app`（不会占用 Dock 栏，仅常驻右上角菜单栏）。
   - **新设备**：自动弹出输入框，粘贴 `hypha1_...` 或 `hypha2_...` 邀请码（也支持整条 `hypha join ...` 命令）→ 确认一次系统密码/指纹授权 → 自动安装开机系统服务、配置 `/etc/resolver/<域名>` 分流 DNS 并开启托盘开机自启。
   - **已有配置**：直接弹窗提示「立即安装并连接」，授权一次即可。
2. **图标状态含义**：
   - **绿芯图标**：已连接且存在直连（Direct）链路
   - **橙芯图标**：已连接，当前全部经中继转发（Relay）
   - **灰芯图标**：隧道未启用，包括手动断开或后台服务未运行。服务安装完成后，托盘会等待守护进程报告隧道已就绪。MagicDNS 失败时菜单会单独显示。
3. **托盘常用功能**：
   - **一键连接 / 断开**（无需重新输密码，断开时自动清理已安装的远端局域网路由）
   - **我的设备**：显示每个节点实时状态（`🟢 Direct` / `🟡 Relay` + 延迟），**点击任意设备直接复制虚拟 IP**
   - **局域网子网路由**：一键勾选/取消「接收远端局域网路由（Accept Routes）」，实时生效并自动保存
   - **打开全网拓扑控制台**：直接唤起本地内置 4 主题控制台页面

> **配置路径**：macOS 图形客户端默认使用 `~/Library/Application Support/hypha/node.toml`（CLI 手动指定时亦可用 `~/.config/hypha/node.toml`），系统后台日志位于 `/var/log/hypha.log`。

---

### 3.2 Windows（`hypha-tray.exe` 系统托盘客户端）

产物位置：`dist/hypha-windows-x64.zip`（含 `hypha-tray.exe`、`hyphad.exe`、`hypha.exe`、`hypha-console.exe`、`hypha-ca.exe`、`wintun.dll`、`hypha-console.html`）。

1. 将压缩包解压到固定目录（例如 `C:\hypha\`，**请保持 `wintun.dll` 与可执行文件在同一目录**）。
2. 直接双击 **`hypha-tray.exe`**（无黑色命令行窗口，静默常驻右下角托盘）：
   - 首次运行自动弹出邀请码输入框（如未入网）与 1 次 Windows UAC 权限确认；
   - 自动注册 `SYSTEM` 权限开机后台任务 `HyphaDaemon`，自动绑定本机虚拟 IP 的 `53` 端口并添加 Windows 原生 NRPT 域名分流规则（`.hypha`），自动加入登录开机自启。
3. 之后日常使用与 macOS 一致：右键/左键点击托盘图标即可开关 VPN、一键复制节点 IP、勾选远端局域网路由、打开全网控制台。

> **如需命令行卸载 Windows 后台服务**：管理员 PowerShell 执行 `C:\hypha\hypha.exe service uninstall`（自动停止任务并清理 NRPT 规则）。

---

### 3.3 Linux 服务器 / 第二个公网中继节点

将编译好的 `hyphad` 与 `hypha`（或 `dist/hypha-unraid` 里的静态 `musl` 版）放到 `/usr/local/bin/` 并赋予执行权限：

```bash
# 1) 放行防火墙 UDP 51820（以及可选 TCP 51820）
# 2) 使用固定端口 51820 入网（邀请码需带 --relay）
sudo hypha --config /etc/hypha/node.toml --socket /run/hypha/hypha.sock \
  join <带--relay的邀请码> --listen 0.0.0.0:51820

# 3) 写入公网端点地址（确保启动首包即广播公网 IP）
sudo sed -i 's|^public_endpoints = \[\]|public_endpoints = ["<公网IP>:51820"]|' /etc/hypha/node.toml

# 4) 安装并启动 systemd 服务（把 <本机虚拟IP> 替换为如 100.64.0.4）
sudo hypha --config /etc/hypha/node.toml --socket /run/hypha/hypha.sock \
  service install --api-listen <本机虚拟IP>:8081 --dns-listen <本机虚拟IP>:53 --accept-routes
```

加入第二个公网节点后：
- 所有节点 3 秒内自动发现并测速，自动选延迟最低的中继；
- 任意一台公网节点重启或宕机时，流量自动无缝切换到另一台，无需人工干预。

---

### 3.4 Unraid 原生插件

产物位置：`dist/hypha-unraid.zip`（静态 `x86_64-musl` 打包，总大小仅 ~2 MB，零 glibc 依赖，兼容 Unraid 6.10 / 6.12 / 7.x）。

**优势**：开机早于阵列（Array）和 Docker 启动，即使阵列未挂载或 Docker 崩溃，仍可通过 Hypha 远程访问 Unraid WebUI 与 SSH，且配置持久化存放在 U 盘 `/boot/config/plugins/hypha/`。

**安装步骤**：
```bash
# 从 Mac/PC 传到 Unraid 并一键安装
scp -r dist/hypha-unraid root@<Unraid局域网IP>:/tmp/
ssh root@<Unraid局域网IP> 'bash /tmp/hypha-unraid/install-unraid.sh'
```

**图形化配置**：
1. 打开 Unraid 后台 → **Settings（设置） → Network Services（网络服务） → Hypha Mesh VPN**。
2. 在「一键粘贴邀请码加入 Mesh 网络」填入邀请码，点击 **「加入网络并自动启动」**。
3. 如需把 Unraid 当作家庭局域网出口网关：
   - 在 **「通告本机局域网子网」** 填入页面自动检测到的家庭网段（如 `192.168.16.0/24`）；
   - 保持 **「自动开启出口 NAT 伪装」** 为启用（插件自动开启 `ip_forward=1` 并维护带 `hypha-subnet-router` 标签的 `iptables MASQUERADE` 规则，停止/卸载自动精准清理）；
   - 点击 **「保存配置并应用」**。

---

## 4. 核心进阶功能

### 4.1 Subnet Router（访问远端局域网）

让身处公司/外出的设备像在家一样直接访问家里局域网的路由器、NAS、PVE、摄像头等设备。

1. **在局域网出口网关节点通告网段**：
   - Unraid：直接在插件设置页填写 `192.168.16.0/24`。
   - Linux 网关：
     ```bash
     # 开启转发与 NAT 伪装（让内网设备免配回程路由）
     sudo sysctl -w net.ipv4.ip_forward=1
     sudo iptables -t nat -A POSTROUTING -s 100.64.0.0/10 -d 192.168.16.0/24 -j MASQUERADE

     # 启动或热更新通告子网
     hypha set --advertise-routes 192.168.16.0/24
     ```
2. **在客户端节点接收路由**：
   - 桌面托盘：直接勾选「局域网子网路由 → **接收远端局域网路由 (Accept Routes)**」；
   - CLI：`hypha set --accept-routes true`（或启动参数加 `--accept-routes`）。
3. **内置安全与高可用机制**：
   - **本地局域网冲突保护**：如果本机物理网卡已经位于 `192.168.16.0/24`（比如你人就在家里），客户端会自动跳过下发该内核路由，绝不劫持本机局域网。
   - **最长前缀匹配（LPM）与多网关自愈**：`/26` 自动优先于 `/24`；两台设备同时通告同一网段时自动按 Dijkstra 最低开销选路，主网关离线自动切换备网关。

Linux 支持自动安装远端子网路由和 Exit Node 的 IPv4 全局路由。用 `hypha status` 查看请求的出口、实际转发的出口和清理进度。如果关闭或切换时只撤回了一个 `/1`，剩余半边仍可经可达且获 ACL 允许的旧出口转发。旧出口失效或被拒绝时，该半边的公网流量会中断，直到路由撤回或接管完成。

macOS 和 Windows 的删除 API 无法在内核执行时核验 Hypha 的路由所有权。这两种平台停用自动安装远端子网路由和 Exit Node 的 IPv4 全局接管，Mesh 虚拟 IP 仍可直达。由管理员单独配置到 Hypha TUN 的子网路由仍可配合「接收远端局域网路由」使用，安装与清理由管理员负责。`hypha status` 会说明请求的出口无法接管。升级前由旧版本安装的遗留路由也由管理员核实后处理。

---

### 4.2 MagicDNS 与自定义域名 / 自定义 CIDR

#### 1. 自动域名访问
安装服务后，各系统自动配置分流 DNS（不影响公网正常上网）：
- **macOS**：自动写入 `/etc/resolver/<域名>` → 本机 `127.0.0.1:15353`
- **Windows**：自动创建 NRPT 规则 `.<域名>` → 本机虚拟 IP `:53`
- **Linux / ECS**：通过 `systemd-resolved` 将 `~<域名>` 分流至本机虚拟 IP `:53`
- **RouterOS 路由器（全家无感）**：`IP → DNS → Static` 添加正则 `.*\.hypha$` 转发至 `100.64.0.1`（或 Unraid 虚拟 IP）。

直接即可使用：`ping ecs.hypha`、`ssh root@unraid.hypha`、浏览器打开 `http://ecs.hypha:8080`。

#### 2. 自定义域名后缀与局域网设备别名
修改各节点 `node.toml` 即可（无需重签证书，改完重启服务或重跑 `service install` 自动刷新系统分流规则）：
```toml
dns_domain = "home.lan"   # 任意自定义后缀，如 home.lan / my.vpn / corp.internal

[dns_records]
router = "192.168.16.1"   # 解析 router.home.lan -> 192.168.16.1
pve    = "192.168.16.10"  # 解析 pve.home.lan    -> 192.168.16.10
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

### 4.3 全网拓扑控制台（`hypha-console`）

- **访问方式**：
  1. 点击托盘菜单 **「🌐 打开全网拓扑控制台」**；
  2. 或直接访问已部署的控制台地址（如 `http://100.64.0.1:8080` / `http://ecs.hypha:8080`）；
  3. 或直接用浏览器打开纯静态单文件 `dist/hypha-console.html`（支持通过 `?ap=http://100.64.0.1:8081` 或页面右上角指定多个接入点，逗号分隔自动主备容灾）。
- **核心能力**：
  - **4 套主题一键切换**：赛博菌丝（Cyber）、极光玻璃（Aurora）、黑客终端（Matrix）、极简白瓷（Porcelain），自动持久化记忆。
  - **任意节点视角切换**：点击顶部节点标签或拓扑图节点，切换从任意设备视角查看直连/中继状态、延迟、Dijkstra 路由表与子网路由表。
  - **全网 N × N 连通性矩阵 + 跨节点实测 Ping**：点击「加载矩阵」查看全网快照，可手动刷新。点击可达的节点对会从起点节点发出探测，返回实测 RTT 和路径。页面平时每 2 秒更新摘要；较旧的接入点会回退到兼容接口。

---

### 4.4 离线根 CA 与设备吊销（`hypha-ca`）

如果希望公网服务器不保存根 CA 私钥（零特权中继），或需要紧急踢出丢失设备：

```bash
# 1) 从现有节点剥离出离线根 CA 文件 ca.toml（加 --strip-source 会清除原节点的 CA 私钥）
hypha-ca extract --from /etc/hypha/node.toml --out ca.toml --strip-source

# 2) 使用离线 CA 直接签发新节点配置文件（无需联网）
hypha-ca issue --ca ca.toml --name ipad --ip 100.64.0.9 \
  --bootstrap-node /etc/hypha/node.toml --bootstrap-addr 8.138.205.144:51820 \
  --out ipad.toml

# 3) 生成签名吊销列表 CRL（seq 每次吊销需严格递增），并通过任意接入点全网 Gossip 实时踢除
hypha-ca revoke --ca ca.toml --seq 2 --node-id 12cf23a7
curl -X POST -H "Content-Type: application/json" \
  -d '{"crl_b64":"<上一步输出的Base64>"}' http://100.64.0.1:8081/api/crl
```

---

## 5. 配置文件 `node.toml` 参考

```toml
network_name = "main"                     # Mesh 网络名称
cidr = "100.64.0.0/10"                    # 虚拟网段（可自定义，如 10.66.0.0/16）
dns_domain = "hypha"                      # MagicDNS 后缀（可随时自定义，如 home.lan）
listen_addr = "0.0.0.0:51820"             # 本地 UDP 监听地址（普通节点可用 0.0.0.0:0）
public_endpoints = ["8.138.205.144:51820"]# 公网中继可达地址（非公网节点留空 []）
stun_servers = []                         # 默认空（零第三方依赖，使用对端反射）
mtu = 1380                                # TUN 虚拟网卡 MTU
control_socket = "/run/hypha/hypha.sock"  # 本地 IPC 控制套接字路径

# 子网路由配置
advertise_routes = ["192.168.16.0/24"]    # 本机对外通告的局域网段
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
router = "192.168.16.1"
nas = "192.168.16.20"

# 初始引导节点列表（由 join 自动写入）
[[bootstrap_peers]]
cert_b64 = "..."
endpoints = ["8.138.205.144:51820"]
```

---

## 6. 命令行速查表

### `hypha` 常用命令
```bash
# 网络生命周期
hypha init --name <名> --cidr <网段> --domain <域名> --relay --public <IP:端口>
hypha invite --name <名> [--ip <IP>] [--replace] [--relay] [--ttl 86400]
hypha join <邀请码> [--name <名>] [--domain <域名>] [--listen 0.0.0.0:0] [--tcp-fallback <中继IP:端口>]

# 前台手动运行（调试用）
sudo hypha up [--accept-routes] [--advertise-routes 192.168.16.0/24] \
              [--dns-listen 127.0.0.1:15353] [--api-listen 127.0.0.1:8081]

# 实时查看与热控制（无需重启后台服务）
hypha status [--json]                     # 查看节点状态、直连/中继、子网路由
hypha routes                              # 查看 Dijkstra 最短路径路由表
hypha ping <节点名或IP> [-c 4]             # 经 Mesh 发送实时延迟探测
hypha connect / hypha disconnect          # 热重连 / 热断开（自动清理内核路由）
hypha set --accept-routes true            # 热开启/关闭远端局域网路由
hypha set --advertise-routes 192.168.16.0/24

# 系统服务管理
sudo hypha service install [--accept-routes] [--advertise-routes ...] [--api-listen ...] [--dns-listen ...] [--tcp-listen ...]
sudo hypha service status
sudo hypha service uninstall
```

### `hyphad` 后台参数
```bash
hyphad --config <node.toml> --socket <hypha.sock> \
       [--api-listen 100.64.0.1:8081] \
       [--dns-listen 100.64.0.1:53] \
       [--tcp-listen 0.0.0.0:51820] \
       [--tcp-fallback 8.138.205.144:51820] \
       [--advertise-routes 192.168.16.0/24] \
       [--accept-routes] [--no-tun]
```

---

## 7. 常见问题排查（FAQ）

| 现象 | 排查与解决方法 |
|---|---|
| **两台设备一直显示 Relay 中继，没有 Direct 直连** | 常见于双端均在对称 NAT / 运营商多出口 CGNAT 后且无双端公网 IPv6。这是正常的 NAT 物理限制，Hypha 会自动通过中继提供端到端加密转发（中继无法解密流量）；若双端开通公网 IPv6 或处于同一局域网，会自动无感升级为直连。 |
| **域名 `*.hypha` 无法解析，但 IP 可以通** | 1) 检查服务日志确认 MagicDNS 监听成功；<br>2) macOS 检查 `/etc/resolver/hypha` 是否指向 `127.0.0.1` 与 `15353`；<br>3) Windows 在 PowerShell 执行 `Get-DnsClientNrptRule` 确认存在 `.hypha` 规则；<br>4) 若开启了 Clash/Mihomo TUN，请按第 4.2 节添加 `fake-ip-filter` 与 `nameserver-policy`。 |
| **能 Ping 通网关节点，但访问不到网关背后的局域网设备（如 `192.168.16.x`）** | 1) 确认客户端已开启 `--accept-routes`（或在托盘勾选）；<br>2) 确认网关已开启 `net.ipv4.ip_forward=1` 与 `iptables MASQUERADE`（Unraid 插件已自动处理）；<br>3) 确认本机当前物理局域网段没有与目标网段冲突（冲突时会自动跳过防断网）。 |
| **公司网络封禁了全部 UDP 端口** | 邀请签发节点用 `hypha service install --tcp-listen 0.0.0.0:443` 启用 TCP 监听，必要时用 `--tcp-public` 填写公网入口。新版客户端使用新生成的邀请码会自动尝试 TCP。旧邀请码可在命令末尾加 `--tcp-fallback <签发节点公网IP>:443`。 |
| **如何查看运行日志** | macOS：`/var/log/hypha.log`；Linux：`journalctl -u hypha.service -n 50`；Unraid：`/var/log/hypha.log`（或直接在 Unraid 插件设置页底部查看）。 |

---

## 8. 从源码编译与全平台打包

```bash
# 运行全套单元测试与多节点仿真测试
cargo test --workspace --locked
cargo test --locked --manifest-path bins/hypha-tray/Cargo.toml

# 编译本机 Release 套件（hyphad / hypha / hypha-console / hypha-ca）
cargo build --release --workspace

# 编译桌面托盘客户端（macOS / Windows / Linux 桌面）
cargo build --release --manifest-path bins/hypha-tray/Cargo.toml

# macOS 交叉编译 Windows 64 位套件（需安装 mingw-w64 与 x86_64-pc-windows-gnu）
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
  cargo +1.100.1 build --release --target x86_64-pc-windows-gnu --workspace
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
  cargo +1.100.1 build --release --target x86_64-pc-windows-gnu --manifest-path bins/hypha-tray/Cargo.toml

# Linux 编译全静态 musl 二进制并打包 Unraid 原生插件（.txz + .plg）
cargo build --release --target x86_64-unknown-linux-musl -p hyphad -p hypha
bash packaging/unraid/build_unraid_pkg.sh 2026.12.13 \
  target/x86_64-unknown-linux-musl/release/hyphad \
  target/x86_64-unknown-linux-musl/release/hypha \
  dist/hypha-unraid
```

### macOS 通用包与发布验证

```bash
rustup target add aarch64-apple-darwin x86_64-apple-darwin
bash packaging/macos/build_app.sh
```

脚本为三个可执行文件合并 arm64 和 x86_64 架构，并校验应用签名。默认使用本地临时签名。正式发布时设置 `HYPHA_SIGNING_IDENTITY` 为钥匙串中的 Developer ID Application 身份，设置 `HYPHA_NOTARY_PROFILE` 为 `notarytool` 凭证配置名称。脚本会提交公证、附加公证票据，并用 Gatekeeper 校验。发布前在干净的 macOS 环境中验证首次入网、系统授权、DNS 和卸载。

升级已有的系统服务后，重新执行原来的 `service install` 命令，并保留所用的配置路径、IPC 和监听选项。新版安装器会把路由设置写进 `node.toml`，后续 `hypha set` 和托盘更改可以在重启后继续生效。Windows 和 Linux 的实际系统服务及路由安装需要在对应系统上验证。

已有的 HTTP 客户端可以继续使用 `/api/mesh`。控制台使用 `/api/mesh/summary` 更新日常视图，并在用户请求时读取 `/api/mesh/matrix`。`/health` 的 `ok` 表示守护进程的 HTTP 端点可用，`tunnel_ready`、`dns_addr`、`dns_error` 和 `degraded` 可用于监控各组件。
