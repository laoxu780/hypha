# ==============================================================================
# MikroTik RouterOS 7 — Hypha Mesh VPN + Subnet Router (192.168.16.0/24) + Exit Node
# ==============================================================================
# 前置条件（RouterOS 7 需已安装 container.npk 并启用容器模式）：
#   /system/device-mode/update container=yes   (按提示冷重启一次)
#
# 第 1 步：把 hypha-routeros-amd64.tar（或 arm64 版）上传到 RouterOS 的 Files 根目录
# 第 2 步：在 RouterOS Terminal 粘贴执行以下命令（可根据需要调整 bridge 名称或 IP）:

# 1. 创建供 Hypha 容器使用的虚拟网卡 veth（挂入家庭 LAN bridge，IP 取未占用的 192.168.16.250）
/interface/veth/add name=veth-hypha address=192.168.16.250/24 gateway=192.168.16.1
/interface/bridge/port/add bridge=bridge interface=veth-hypha

# 2. 创建持久化挂载点（保存 /config/node.toml，重启不丢）
/container/mounts/add name=hypha_config src=hypha-config dst=/config

# 3. 写入环境变量（宣告 192.168.16.0/24 子网 + 可选作为全局出口节点 Exit Node）
/container/envs/add name=hypha_env key=HYPHA_JOIN_TOKEN value="<粘贴新生成的邀请码>"
/container/envs/add name=hypha_env key=HYPHA_ADVERTISE_ROUTES value="192.168.16.0/24"
/container/envs/add name=hypha_env key=HYPHA_ADVERTISE_EXIT_NODE value="1"
/container/envs/add name=hypha_env key=HYPHA_ACCEPT_ROUTES value="0"
/container/envs/add name=hypha_env key=HYPHA_DNS_LISTEN value="100.64.0.4:53"

# 4. 导入并启动容器（自动开机启动 + 开启日志）
/container/add file=hypha-routeros-amd64.tar interface=veth-hypha envlist=hypha_env mounts=hypha_config root-dir=hypha-root start-on-boot=yes logging=yes
# 等待状态变为 stopped（解压完成）后启动：
/container/start 0

# 5. RouterOS 原生路由与 NAT 规则（让 100.64.0.0/10 访问 192.168.16.0/24 与公网出口无缝回包）
/ip/route/add dst-address=100.64.0.0/10 gateway=192.168.16.250 comment="Hypha Mesh return route"
/ip/firewall/nat/add chain=srcnat src-address=100.64.0.0/10 out-interface=bridge action=masquerade comment="Hypha Subnet Router NAT"

# 6. （可选）全家无感 MagicDNS：把 *.hypha 转发到 Hypha DNS，全屋设备免装客户端用域名
/ip/dns/static/add regexp=".*\\.hypha\$" type=FWD forward-to=100.64.0.4 comment="Hypha MagicDNS"

# 7. 检查更新与升级容器镜像（持久化挂载 /config 中的 node.toml 不会丢失）：
#    - 检查版本：进入容器 shell 执行 `hyphactl update check` 或访问：
#      https://github.com/laoxu780/hypha/releases/latest
#    - 升级步骤：上传新版 hypha-routeros-<arch>.tar 到 RouterOS Files 后执行：
#      /container/stop 0
#      /container/remove 0
#      /container/add file=hypha-routeros-amd64.tar interface=veth-hypha envlist=hypha_env mounts=hypha_config root-dir=hypha-root start-on-boot=yes logging=yes
#      /container/start 0
