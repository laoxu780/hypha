use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use getifaddrs::{getifaddrs, InterfaceFlags};

/// Returns true if the IPv4 address falls in RFC 2544 `198.18.0.0/15`,
/// commonly used as Fake-IP by local transparent proxies (Clash / Surge / mihomo).
pub fn is_fake_ip_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 198 && (o[1] == 18 || o[1] == 19)
}

/// Returns true if the IPv4 address falls in CGNAT `100.64.0.0/10` (Hypha's virtual overlay range).
pub fn is_cgnat_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (o[1] & 0xC0) == 64
}

/// Returns true if an IPv6 address is globally routable unicast (`2000::/3`).
pub fn is_global_unicast_v6(ip: Ipv6Addr) -> bool {
    let first = ip.segments()[0];
    (first & 0xE000) == 0x2000
}

/// Samples physical interface addresses without truncating the snapshot used for change detection.
pub fn physical_addresses(
    exclude: impl Fn(Ipv4Addr) -> bool,
) -> std::io::Result<std::collections::BTreeSet<IpAddr>> {
    Ok(getifaddrs()?
        .filter_map(|iface| {
            if !iface.flags.contains(InterfaceFlags::UP)
                || iface
                    .flags
                    .intersects(InterfaceFlags::LOOPBACK | InterfaceFlags::POINTTOPOINT)
            {
                return None;
            }
            let ip = iface.address.ip_addr()?;
            match ip {
                IpAddr::V4(ip)
                    if !ip.is_loopback()
                        && !ip.is_link_local()
                        && !ip.is_unspecified()
                        && !ip.is_multicast()
                        && !ip.is_broadcast()
                        && !is_cgnat_v4(ip)
                        && !is_fake_ip_v4(ip)
                        && !exclude(ip) =>
                {
                    Some(IpAddr::V4(ip))
                }
                IpAddr::V6(ip)
                    if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast() =>
                {
                    Some(IpAddr::V6(ip))
                }
                _ => None,
            }
        })
        .collect())
}

/// Discovers local direct-connect candidates with bounded IPv4 and global IPv6 lists.
pub fn discover_local_endpoints(
    v4_port: u16,
    v6_port: Option<u16>,
    exclude_virtual_ip: Option<Ipv4Addr>,
) -> Vec<SocketAddr> {
    physical_addresses(|ip| exclude_virtual_ip == Some(ip)).map_or_else(
        |_| Vec::new(),
        |addresses| endpoints_for_addresses(&addresses, v4_port, v6_port),
    )
}

pub fn endpoints_for_addresses(
    addresses: &std::collections::BTreeSet<IpAddr>,
    v4_port: u16,
    v6_port: Option<u16>,
) -> Vec<SocketAddr> {
    let v6 = addresses
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V6(ip) if is_global_unicast_v6(*ip) => v6_port
                .filter(|port| *port != 0)
                .map(|port| SocketAddr::new(IpAddr::V6(*ip), port)),
            _ => None,
        })
        .take(4);
    let v4 = addresses
        .iter()
        .filter_map(|&ip| (ip.is_ipv4() && v4_port != 0).then(|| SocketAddr::new(ip, v4_port)))
        .take(4);
    v6.chain(v4).collect()
}

/// Returns true if an active local IPv4 LAN overlaps `network/prefix`.
/// Used by `--accept-routes` to avoid installing an OS route that would hijack the local LAN!
pub fn local_lan_overlaps_cidr(
    network: Ipv4Addr,
    prefix: u8,
    exclude_virtual_ip: Option<Ipv4Addr>,
) -> bool {
    if prefix == 0 || prefix > 32 {
        return false;
    }
    let mask = !0u32 << (32 - prefix);
    let Ok(ifaces) = getifaddrs() else {
        return false;
    };
    for iface in ifaces {
        if !iface.flags.contains(InterfaceFlags::UP)
            || iface.flags.contains(InterfaceFlags::LOOPBACK)
        {
            continue;
        }
        if let Some(IpAddr::V4(v4)) = iface.address.ip_addr() {
            if v4.is_loopback()
                || v4.is_link_local()
                || is_cgnat_v4(v4)
                || is_fake_ip_v4(v4)
                || exclude_virtual_ip == Some(v4)
            {
                continue;
            }
            let local_mask = match iface.address.netmask() {
                Some(IpAddr::V4(netmask)) => u32::from(netmask),
                _ => u32::MAX,
            };
            if subnet_overlaps(network, mask, v4, local_mask) {
                return true;
            }
        }
    }
    false
}

fn subnet_overlaps(remote: Ipv4Addr, remote_mask: u32, local: Ipv4Addr, local_mask: u32) -> bool {
    let shared = remote_mask & local_mask;
    u32::from(remote) & shared == u32::from(local) & shared
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_remote_subnet_inside_local_network_without_local_address_in_it() {
        let local = "192.168.12.2".parse().unwrap();
        let remote_mask = 0xffff_ff00;
        let local_mask = 0xffff_fc00;
        assert!(subnet_overlaps(
            "192.168.14.0".parse().unwrap(),
            remote_mask,
            local,
            local_mask
        ));
        assert!(!subnet_overlaps(
            "192.168.16.0".parse().unwrap(),
            remote_mask,
            local,
            local_mask
        ));
    }

    #[test]
    fn ip_classifiers_work() {
        assert!(is_fake_ip_v4(Ipv4Addr::new(198, 18, 0, 147)));
        assert!(is_fake_ip_v4(Ipv4Addr::new(198, 19, 255, 1)));
        assert!(!is_fake_ip_v4(Ipv4Addr::new(192, 168, 1, 10)));

        assert!(is_cgnat_v4(Ipv4Addr::new(100, 64, 0, 2)));
        assert!(is_cgnat_v4(Ipv4Addr::new(100, 127, 255, 254)));
        assert!(!is_cgnat_v4(Ipv4Addr::new(100, 128, 0, 1)));

        assert!(is_global_unicast_v6("240e:3b1:1234::1".parse().unwrap()));
        assert!(!is_global_unicast_v6("fe80::1".parse().unwrap()));
        assert!(!is_global_unicast_v6("fd00::1".parse().unwrap()));
        assert!(!is_global_unicast_v6("::1".parse().unwrap()));
    }
}
