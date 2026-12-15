# Hypha Mesh VPN 用户手册

> **Hypha** 是一款使用 Rust 编写的去中心化自愈 Mesh VPN，融合了 **Tailscale 的零配置易用性 / NAT 穿透 / 子网路由 / MagicDNS** 与 **tinc 的多跳自愈 Mesh 拓扑 / 无单点依赖架构**。

---

## 目录

1. [核心特性与组件架构](#1-核心特性与组件架构)
2. [快速开始：从零搭建你的 Mesh 网络](#2-快速开始从零搭建你的-mesh-网络)
3. [多平台客户端安装与使用](#3-多平台客户端安装与使用)
   - [3.1 macOS（Hypha.app 菜单栏客户端）](#31-macoshyphaapp-菜单栏客户端)
   - [3.2 Windows（Hypha.exe 系统托盘客户端）](#32-windowshyphaexe-系统托盘客户端)
   - [3.3 Linux 服务器 / 第二个公网中继节点](#33-linux-服务器--第二个公网中继节点)
   - [3.4 Unraid 原生插件](#34-unraid-原生插件)
4. [核心进阶功能](#4-核心进阶功能)
   - [4.1 Subnet Router（访问远端局域网）](#41-subnet-router访问远端局域网)
   - [4.2 MagicDNS 与自定义域名 / 自定义 CIDR](#42-magicdns-与自定义域名--自定义-cidr)
   - [4.3 Hypha 桌面主界面](#43-hypha-桌面主界面)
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

从 0.1.x 升级到 0.2.0 时，请先覆盖安装一次对应平台的发行包，并保留现有 `node.toml`。升级后用 `hyphactl` 执行管理命令。之前生成且仍有效的邀请码仍可使用。

### 3.1 macOS（`Hypha.app` 菜单栏客户端）

产物位置：`dist/hypha-macos-arm64/Hypha.app`（Apple Silicon）与 `dist/hypha-macos-x64/Hypha.app`（Intel），均支持 macOS 12.3 及以上，内含对应单架构的 `Hypha`、`hyphad`、`hyphactl`。正式发布包走 Developer ID 签名与公证流程。

1. 双击 `Hypha.app`。尚未入网时，首次启动会打开独立入网窗，也可以从菜单栏手动打开。粘贴 `hypha1_…`、`hypha2_…` 或完整 `hyphactl join` 命令，即可本地查看网络、虚拟 IP、有效期和 TCP 回退信息。已有离线签发的 `node.toml` 可直接导入。
2. 确认一次管理员授权后，桌面端会依次写入配置、启动后台服务并检查 TUN 与 MagicDNS。授权取消时可用保存的 `node.toml` 重试。若域名分流失败，入网窗会显示隧道状态，本机仍可用 IP 访问。
3. 菜单栏图标显示直连、中继或出口、异常、连接中以及离线五种状态。托盘可暂停或恢复、复制地址、切换出口与子网路由。通过「打开 Hypha 主界面」管理其他功能，通过「设置与安全」启用登录自启。

> **配置路径**：macOS 图形客户端默认使用 `~/Library/Application Support/hypha/node.toml`（CLI 手动指定时亦可用 `~/.config/hypha/node.toml`），系统后台日志位于 `/var/log/hypha.log`。

---

### 3.2 Windows（`Hypha.exe` 系统托盘客户端）

将 `dist/hypha-windows-x64.zip` 解压到固定目录，保持 `Hypha.exe`、`hyphad.exe`、`hyphactl.exe` 与 64 位 `wintun.dll` 同目录。桌面窗口需要 Microsoft Edge WebView2 Runtime。

1. 双击 `Hypha.exe`，在独立入网窗中粘贴邀请码或导入签发配置。
2. 确认一次 UAC 后，安装器注册 `HyphaDaemon` 后台任务，配置虚拟 IP 的 MagicDNS 监听与 Windows NRPT 分流规则。桌面和新后台之间使用本机命名管道。升级后旧桌面/CLI 用户需要更新客户端才能连接命名管道。
3. 从系统托盘进入主界面，或在「设置与安全」开启托盘登录自启、查看运行日志与复制诊断包。

> **如需命令行卸载 Windows 后台服务**：管理员 PowerShell 执行 `C:\hypha\hyphactl.exe service uninstall`（自动停止任务并清理 NRPT 规则）。

---

### 3.3 Linux 服务器 / 第二个公网中继节点

Linux 桌面需要 GTK 3、WebKitGTK 4.1、AppIndicator 或 Ayatana AppIndicator 和 `pkexec` 授权代理。安装到固定位置后运行 `hypha --open`。系统托盘依赖桌面环境提供状态图标支持。MagicDNS 的系统解析可由 systemd-resolved 或本机 DNS 配置分流，入网窗会检查当前系统的实际解析结果。

将编译好的 `hyphad` 与 `hyphactl`（或 `dist/hypha-unraid` 里的静态 `musl` 版）放到 `/usr/local/bin/` 并赋予执行权限：

```bash
# 1) 放行防火墙 UDP 51820（以及可选 TCP 51820）
# 2) 使用固定端口 51820 入网（邀请码需带 --relay）
sudo hyphactl --config /etc/hypha/node.toml --socket /run/hypha/hypha.sock \
  join <带--relay的邀请码> --listen 0.0.0.0:51820

# 3) 写入公网端点地址（确保启动首包即广播公网 IP）
sudo sed -i 's|^public_endpoints = \[\]|public_endpoints = ["<公网IP>:51820"]|' /etc/hypha/node.toml

# 4) 安装并启动 systemd 服务（把 <本机虚拟IP> 替换为如 100.64.0.4）
sudo hyphactl --config /etc/hypha/node.toml --socket /run/hypha/hypha.sock \
  service install --dns-listen <本机虚拟IP>:53 --accept-routes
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
     hyphactl set --advertise-routes 192.168.16.0/24
     ```
2. **在客户端节点接收路由**：
   - 桌面托盘：直接勾选「局域网子网路由 → **接收远端局域网路由 (Accept Routes)**」；
   - CLI：`hyphactl set --accept-routes true`（或启动参数加 `--accept-routes`）。
3. **内置安全与高可用机制**：
   - **本地局域网冲突保护**：如果本机物理网卡已经位于 `192.168.16.0/24`（比如你人就在家里），客户端会自动跳过下发该内核路由，绝不劫持本机局域网。
   - **最长前缀匹配（LPM）与多网关自愈**：`/26` 自动优先于 `/24`；两台设备同时通告同一网段时自动按 Dijkstra 最低开销选路，主网关离线自动切换备网关。

Linux 支持自动安装远端子网路由和 Exit Node 的 IPv4 全局路由。用 `hyphactl status` 查看请求的出口、实际转发的出口和清理进度。如果关闭或切换时只撤回了一个 `/1`，剩余半边仍可经可达且获 ACL 允许的旧出口转发。旧出口失效或被拒绝时，该半边的公网流量会中断，直到路由撤回或接管完成。

macOS 和 Windows 的删除 API 无法在内核执行时核验 Hypha 的路由所有权。这两种平台停用自动安装远端子网路由和 Exit Node 的 IPv4 全局接管，Mesh 虚拟 IP 仍可直达。由管理员单独配置到 Hypha TUN 的子网路由仍可配合「接收远端局域网路由」使用，安装与清理由管理员负责。`hyphactl status` 会说明请求的出口无法接管。升级前由旧版本安装的遗留路由也由管理员核实后处理。

---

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

### 4.3 Hypha 桌面主界面

在托盘选择「打开 Hypha 主界面」。桌面程序通过 `hypha.sock` 与本机后台通信，Windows 使用由相同路径派生的本机命名管道。

- **设备**显示本机 MagicDNS、虚拟 IP、CA 状态，以及各设备的连接方式、延迟和 IPv4 NAT 类型。设备行上的“本机接收”和“本机发送”从本机 Hypha 服务启动起累计，只统计与该设备交换的隧道 IP 流量。设备行上的 Ping 会在底部显示结果。CA 节点可生成邀请码或复制 CLI 入网命令。
- **IPv4 NAT**使用公网对端反射或节点配置中的 `stun_servers`。一个探测目标可确认是否观察到地址或端口转换。不同公网 IP 的探测结果可区分端点无关与端点相关映射。探测结果不足时会显示“未知”或“类型待确认”。节点发布自己的探测结果，支持此功能的节点会沿 Mesh 传播，供设备列表和 `hyphactl status` 显示。
- **路由与出口**可热切换全局出口和 `accept-routes`，查看远端子网并编辑本机通告。全局出口启用时会显示关闭按钮。
- **拓扑与诊断**可从下拉框或拓扑节点切换视角，查看连线和 Dijkstra 路径。全网矩阵由用户按需加载，点击可达单元格可从行设备发起实测 Ping。
- **设置与安全**可管理登录自启和托盘复制偏好，导入 CA 签名 ACL 文件、查看后台日志和复制诊断包。切换网络会先把当前配置备份为 `node.toml.bak`。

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

# 3) 生成签名吊销列表 CRL（seq 每次吊销需严格递增），并提交到显式启用旧管理 API 的可信节点，之后经 Gossip 传播
hypha-ca revoke --ca ca.toml --seq 2 --node-id 12cf23a7
curl -X POST -H "Content-Type: application/json" \
  -d '{"crl_b64":"<上一步输出的Base64>"}' http://<管理地址>/api/crl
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

### `hyphactl` 常用命令
```bash
# 网络生命周期
hyphactl init --name <名> --cidr <网段> --domain <域名> --relay --public <IP:端口>
hyphactl invite --name <名> [--ip <IP>] [--replace] [--relay] [--ttl 86400]
hyphactl join <邀请码> [--name <名>] [--domain <域名>] [--listen 0.0.0.0:0] [--tcp-fallback <中继IP:端口>]

# 前台手动运行（调试用）
sudo hyphactl up [--accept-routes] [--advertise-routes 192.168.16.0/24] \
              [--dns-listen 127.0.0.1:15353] [--api-listen 127.0.0.1:8081]

# 实时查看与热控制（无需重启后台服务）
hyphactl status [--json]                     # 查看节点状态、直连/中继、子网路由
hyphactl routes                              # 查看 Dijkstra 最短路径路由表
hyphactl ping <节点名或IP> [-c 4]             # 经 Mesh 发送实时延迟探测
hyphactl connect / hyphactl disconnect          # 热重连 / 热断开（自动清理内核路由）
hyphactl set --accept-routes true            # 热开启/关闭远端局域网路由
hyphactl set --advertise-routes 192.168.16.0/24

# 系统服务管理
sudo hyphactl service install [--accept-routes] [--advertise-routes ...] [--api-listen ...] [--dns-listen ...] [--tcp-listen ...]
sudo hyphactl service status
sudo hyphactl service uninstall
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
| **公司网络封禁了全部 UDP 端口** | 邀请签发节点用 `hyphactl service install --tcp-listen 0.0.0.0:443` 启用 TCP 监听，必要时用 `--tcp-public` 填写公网入口。新版客户端使用新生成的邀请码会自动尝试 TCP。旧邀请码可在命令末尾加 `--tcp-fallback <签发节点公网IP>:443`。 |
| **如何查看运行日志** | macOS：`/var/log/hypha.log`；Linux：`journalctl -u hypha.service -n 50`；Unraid：`/var/log/hypha.log`（或直接在 Unraid 插件设置页底部查看）。 |

---

## 8. 从源码编译与全平台打包

```bash
# 运行全套单元测试与多节点仿真测试
cargo test --workspace --locked
cargo test --locked --manifest-path bins/hypha-desktop/Cargo.toml

# 编译本机 Release 套件（hyphad / hyphactl / hypha-ca）
cargo build --release --workspace

# 编译桌面托盘客户端（macOS / Windows / Linux 桌面）
cargo build --release --manifest-path bins/hypha-desktop/Cargo.toml

# macOS 交叉编译 Windows 64 位套件（需安装 mingw-w64 与 x86_64-pc-windows-gnu）
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
  cargo +1.100.1 build --release --target x86_64-pc-windows-gnu --workspace
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
  cargo +1.100.1 build --release --target x86_64-pc-windows-gnu --manifest-path bins/hypha-desktop/Cargo.toml

# Linux 编译全静态 musl 二进制并打包 Unraid 原生插件（.txz + .plg）
cargo build --release --target x86_64-unknown-linux-musl -p hyphad -p hyphactl
bash packaging/unraid/build_unraid_pkg.sh 2026.12.13 \
  target/x86_64-unknown-linux-musl/release/hyphad \
  target/x86_64-unknown-linux-musl/release/hyphactl \
  dist/hypha-unraid
```

### macOS 分架构打包与发布验证

```bash
rustup target add aarch64-apple-darwin x86_64-apple-darwin
bash packaging/macos/build_app.sh --arch arm64
bash packaging/macos/build_app.sh --arch x86_64
```

脚本按指定架构（默认本机架构）分别为三个可执行文件构建单架构 `Hypha.app`（`arm64` 或 `x86_64`），并校验单架构与代码签名。默认使用本地临时签名。正式发布时设置 `HYPHA_SIGNING_IDENTITY` 为钥匙串中的 Developer ID Application 身份，设置 `HYPHA_NOTARY_PROFILE` 为 `notarytool` 凭证配置名称。脚本会提交公证、附加公证票据，并用 Gatekeeper 校验。发布前在干净的 macOS 环境中验证首次入网、系统授权、DNS 和卸载。

在 Windows x64 上运行 `./packaging/windows/build_zip.ps1` 可构建发布 ZIP。脚本会校验随包分发的 Wintun 下载 SHA-256。后台任务把日志写入 `node.toml` 同目录的 `hyphad.log`。

升级已有的系统服务后，重新执行原来的 `service install` 命令，并保留所用的配置路径、IPC 和监听选项。新版安装器会把路由设置写进 `node.toml`，后续 `hyphactl set` 和托盘更改可以在重启后继续生效。Windows 和 Linux 的实际系统服务及路由安装需要在对应系统上验证。

`hyphad` 和 `hyphactl service install` 默认关闭旧 JSON 管理 API。现有集成可显式传入 `--api-listen <管理地址>` 继续使用 `/api/mesh`、`/api/mesh/summary`、`/api/mesh/matrix`、`/api/crl` 和 `/health` 等 API。`/health` 的 `tunnel_ready`、`dns_addr`、`dns_error` 和 `degraded` 可用于监控。迁移已有服务时，重新安装服务并省略 `--api-listen` 即可去掉旧监听。Unraid 插件通过本机 CLI 读取后台状态。
