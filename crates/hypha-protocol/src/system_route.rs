use std::net::Ipv4Addr;

/// A reference command for routing an IPv4 subnet through an existing TUN.
pub fn manual_route_command(
    os: &str,
    cidr: &str,
    interface: &str,
    local: Ipv4Addr,
) -> Option<String> {
    let (network, prefix, mask) = crate::parse_ipv4_cidr(cidr)?;
    if prefix == 0 {
        return None;
    }
    let valid_interface = !interface.is_empty()
        && interface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
    match os {
        "windows" => Some(format!(
            "route add {network} mask {} {local}",
            Ipv4Addr::from(mask)
        )),
        "macos" if valid_interface => Some(format!(
            "sudo route -n add -net {network}/{prefix} -interface {interface}"
        )),
        "linux" if valid_interface => Some(format!(
            "sudo ip route add {network}/{prefix} dev {interface}"
        )),
        _ => None,
    }
}
