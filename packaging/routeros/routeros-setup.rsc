# RouterOS 7 已启用容器模式。先上传对应架构的 Hypha 镜像到 Files。
# 替换尖括号中的值后，将整个命令块粘贴到 Terminal。
{
    :local image "<hypha-routeros-amd64.tar 或 hypha-routeros-arm64.tar>"
    :local hyphaIp "<节点虚拟IP>"
    :local meshSubnet "<Hypha 虚拟网段 CIDR>"
    :local lanSubnet "<局域网网段 CIDR>"
    :local containerIp "<未占用的容器 LAN IP>"
    :local containerAddress "<容器 LAN IP/前缀>"
    :local gateway "<RouterOS LAN IP>"
    :local lanBridge "<LAN bridge 名称>"
    :local wanList "<WAN 接口列表名称>"
    :local invite "<一次性邀请码>"
    :local dnsSuffix "hypha"

    :if ([:len [/container find comment="hypha"]] > 0) do={ :error "已存在 Hypha 容器，请按升级步骤操作" }
    /interface/veth/add name=veth-hypha address=$containerAddress gateway=$gateway
    /interface/bridge/port/add bridge=$lanBridge interface=veth-hypha
    /container/mounts/add name=hypha_config src=hypha-config dst=/config
    /container/envs/add name=hypha_env key=HYPHA_JOIN_TOKEN value=$invite
    /container/envs/add name=hypha_env key=HYPHA_ADVERTISE_ROUTES value=$lanSubnet
    /container/envs/add name=hypha_env key=HYPHA_ADVERTISE_EXIT_NODE value="1"
    /container/envs/add name=hypha_env key=HYPHA_ACCEPT_ROUTES value="0"
    /container/envs/add name=hypha_env key=HYPHA_DNS_LISTEN value="auto"
    /container/envs/add name=hypha_env key=HYPHA_MASQUERADE value="0"
    /container/add file=$image interface=veth-hypha envlist=hypha_env mounts=hypha_config root-dir=hypha-root start-on-boot=yes logging=yes comment="hypha"

    /ip/route/add dst-address=$meshSubnet gateway=$containerIp comment="Hypha Mesh return route"
    /ip/firewall/nat/add chain=srcnat src-address=$meshSubnet dst-address=$lanSubnet out-interface=$lanBridge action=masquerade comment="Hypha LAN NAT"
    /ip/firewall/nat/add chain=srcnat src-address=$meshSubnet out-interface-list=$wanList action=masquerade comment="Hypha WAN NAT"
    # 可选：将 MagicDNS 后缀转发给容器中的 Hypha。
    # /ip/dns/static/add name=$dnsSuffix match-subdomain=yes type=FWD forward-to=$hyphaIp comment="Hypha MagicDNS"
}
# 等待镜像导入完成，再启动。首次入网成功后可从环境变量列表移除已兑换的邀请码。
{
    :local ids [/container find comment="hypha"]
    :if ([:len $ids] != 1) do={ :error "必须恰好有一个 comment=hypha 的容器" }
    /container/start [find comment="hypha"]
}
# 若防火墙默认拒绝转发，请在相应拒绝规则前允许 Mesh 网段与 LAN/WAN 所需转发。
# 同一 LAN bridge 内的主机应将 RouterOS 配为默认网关以便回程。若需要路由器对
# 同一 bridge 的 LAN 流量执行 NAT，请让容器使用独立的桥或 VLAN 并配置相应路由。
# 升级前备份 hypha-config，并确认只有一个 comment=hypha 的容器。
# /container/stop [find comment="hypha"]
# 等待容器完全停止。保留 hypha_config 挂载与源目录。
# /container/remove [find comment="hypha"]
# /container/add file=<新版容器镜像.tar> interface=veth-hypha envlist=hypha_env mounts=hypha_config root-dir=<新版根目录> start-on-boot=yes logging=yes comment="hypha"
# 导入完成后使用上方带唯一性检查的启动命令。
