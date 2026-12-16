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

/// Discovers usable local direct-connect candidates from host network interfaces:
/// 1. Global public IPv6 unicast addresses (`2000::/3`) paired with `v6_port` (bypasses IPv4 CGNAT!)
/// 2. Local LAN / physical IPv4 addresses (e.g. `192.168.x.x`, `10.x.x.x`) paired with `v4_port`
///
/// Automatically filters out loopback, link-local, Hypha's own CGNAT TUN subnet (`100.64.0.0/10`),
/// and Fake-IP proxy ranges (`198.18.0.0/15`).
pub fn discover_local_endpoints(
    v4_port: u16,
    v6_port: Option<u16>,
    exclude_virtual_ip: Option<Ipv4Addr>,
) -> Vec<SocketAddr> {
    let Ok(ifaces) = getifaddrs() else {
        return Vec::new();
    };

    let mut v6_candidates = Vec::new();
    let mut v4_candidates = Vec::new();

    for iface in ifaces {
        if !iface.flags.contains(InterfaceFlags::UP)
            || iface.flags.contains(InterfaceFlags::LOOPBACK)
        {
            continue;
        }
        let Some(ip) = iface.address.ip_addr() else {
            continue;
        };

        match ip {
            IpAddr::V6(v6) => {
                if let Some(port) = v6_port {
                    if port != 0 && is_global_unicast_v6(v6) {
                        let ep = SocketAddr::new(IpAddr::V6(v6), port);
                        if !v6_candidates.contains(&ep) {
                            v6_candidates.push(ep);
                        }
                    }
                }
            }
            IpAddr::V4(v4) => {
                if v4_port == 0
                    || v4.is_loopback()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_multicast()
                    || v4.is_broadcast()
                    || is_cgnat_v4(v4)
                    || is_fake_ip_v4(v4)
                    || exclude_virtual_ip == Some(v4)
                {
                    continue;
                }
                let ep = SocketAddr::new(IpAddr::V4(v4), v4_port);
                if !v4_candidates.contains(&ep) {
                    v4_candidates.push(ep);
                }
            }
        }
    }

    // Prioritize Global IPv6 first, then LAN IPv4 (capped to keep PunchCoord compact).
    let mut out = Vec::new();
    out.extend(v6_candidates.into_iter().take(4));
    out.extend(v4_candidates.into_iter().take(4));
    out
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
