use std::{collections::BTreeMap, net::Ipv4Addr};

use anyhow::{ensure, Context, Result};

use super::{check_output, cidr, run_command, Entry, Path, Prefix, RouteBackend, SelectedRoute};

pub(crate) struct SystemRoutes {
    interface: String,
    index: u32,
    owned: BTreeMap<Prefix, (Path, u32)>,
}

impl SystemRoutes {
    pub(super) fn new(interface: String, index: Option<u32>) -> Result<Self> {
        ensure!(
            interface
                .strip_prefix("utun")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())),
            "not a Hypha utun interface"
        );
        Ok(Self {
            interface,
            index: index
                .filter(|&index| index != 0)
                .context("missing utun interface index")?,
            owned: BTreeMap::new(),
        })
    }

    fn tun(&self) -> Path {
        Path {
            interface: self.interface.clone(),
            gateway: None,
        }
    }

    fn verify_interface(&self) -> Result<()> {
        ensure!(
            interface_index(&self.interface)? == self.index,
            "Hypha utun interface changed"
        );
        Ok(())
    }

    fn owns(&self, prefix: Prefix, path: &Path) -> bool {
        self.owned.get(&prefix).is_some_and(|(owned, index)| {
            owned == path && interface_index(&path.interface).ok() == Some(*index)
        })
    }
}

fn interface_index(interface: &str) -> Result<u32> {
    let name = std::ffi::CString::new(interface)?;
    // SAFETY: name points to a valid NUL-terminated interface name.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    ensure!(index != 0, "route interface {interface} no longer exists");
    Ok(index)
}

fn route_args(op: &str, prefix: Prefix, path: &Path) -> Vec<String> {
    let mut args: Vec<String> = [
        "-n",
        op,
        "-inet",
        if prefix.1 == 32 { "-host" } else { "-net" },
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    args.push(if prefix.1 == 32 {
        prefix.0.to_string()
    } else {
        cidr(prefix)
    });
    match path.gateway {
        Some(gateway) => args.push(gateway.to_string()),
        None => args.extend(["-interface".into(), path.interface.clone()]),
    }
    args.extend(["-ifp".into(), path.interface.clone(), "-proto1".into()]);
    args
}

fn modify(op: &str, prefix: Prefix, path: &Path) -> Result<()> {
    let args = route_args(op, prefix, path);
    command(
        "/sbin/route",
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    )?;
    Ok(())
}

fn command(path: &str, args: &[&str]) -> Result<String> {
    check_output(path, args, run_command(path, args)?)
}

fn prefix(destination: &str) -> Option<Prefix> {
    if destination == "default" {
        return Some((Ipv4Addr::UNSPECIFIED, 0));
    }
    let (address, len) = match destination.split_once('/') {
        Some((address, len)) => (address, Some(len.parse::<u8>().ok()?)),
        None => (destination, None),
    };
    let mut octets = [0; 4];
    let mut bits = 0;
    for (index, octet) in address.split('.').enumerate() {
        *octets.get_mut(index)? = octet.parse().ok()?;
        bits += 8;
    }
    let len = len.unwrap_or(bits);
    if len > 32 {
        return None;
    }
    let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
    Some((
        Ipv4Addr::from(u32::from(Ipv4Addr::from(octets)) & mask),
        len,
    ))
}

impl RouteBackend for SystemRoutes {
    fn delete_matches_owner(&self) -> bool {
        true
    }

    fn tun_path(&mut self) -> Result<Path> {
        self.verify_interface()?;
        Ok(self.tun())
    }

    fn exact(&mut self, key: Prefix) -> Result<Vec<Entry>> {
        let table = command("/usr/sbin/netstat", &["-rnW", "-f", "inet"])?;
        parse_exact(&table, key, |path| self.owns(key, path))
    }

    fn best_route(&mut self, ip: Ipv4Addr) -> Result<SelectedRoute> {
        let output = command("/sbin/route", &["-n", "get", "-inet", &ip.to_string()])?;
        parse_selected(&output).with_context(|| format!("invalid Darwin route to {ip}"))
    }

    fn add(&mut self, key: Prefix, path: &Path) -> Result<()> {
        self.verify_interface()?;
        ensure!(
            *path == self.tun() || (key.1 == 32 && path.interface != self.interface),
            "only host bypasses can use a non-Hypha interface"
        );
        let index = interface_index(&path.interface)?;
        modify("add", key, path)?;
        self.owned.insert(key, (path.clone(), index));
        Ok(())
    }

    fn verify_egress(&mut self, prefix: Prefix, path: &Path) -> Result<()> {
        let sample = if prefix.1 == 32 {
            prefix.0
        } else {
            let host_bits = u32::MAX >> prefix.1;
            Ipv4Addr::from(u32::from(prefix.0) | (host_bits >> 1))
        };
        let selected = self.best_route(sample)?;
        ensure!(
            selected.path == *path && selected.prefix_len == prefix.1,
            "Darwin did not select Hypha's route for {}",
            cidr(prefix)
        );
        Ok(())
    }

    fn delete_owned(&mut self, key: Prefix, path: &Path) -> Result<()> {
        let entries = self.exact(key)?;
        if matches!(entries.as_slice(), [entry] if entry.marked && entry.path.as_ref() == Some(path))
        {
            // XNU matches an unscoped delete by destination and mask. Verify the
            // marker and full path immediately before issuing the qualified command.
            modify("delete", key, path)?;
        } else {
            ensure!(
                !entries
                    .iter()
                    .any(|entry| entry.marked && entry.path.as_ref() == Some(path)),
                "cannot safely identify the sole Darwin route for {}",
                cidr(key)
            );
        }
        self.owned.remove(&key);
        Ok(())
    }
}

fn parse_exact(table: &str, key: Prefix, owns: impl Fn(&Path) -> bool) -> Result<Vec<Entry>> {
    let (_, rows) = table
        .split_once("Destination")
        .context("missing Darwin IPv4 route table header")?;
    let mut entries = Vec::new();
    for row in rows.lines().skip(1).filter(|row| !row.trim().is_empty()) {
        let mut fields = row.split_whitespace();
        let destination = fields.next().context("missing Darwin route destination")?;
        if prefix(destination) != Some(key) {
            continue;
        }
        let gateway = fields.next().context("missing Darwin route gateway")?;
        let flags = fields.next().context("missing Darwin route flags")?;
        let interface = fields.next().context("missing Darwin route interface")?;
        let path = if flags.contains('G') {
            gateway.parse().ok().map(|gateway| Path {
                interface: interface.into(),
                gateway: Some(gateway),
            })
        } else {
            Some(Path {
                interface: interface.into(),
                gateway: None,
            })
        };
        let marked =
            flags.contains('1') && !flags.contains('I') && path.as_ref().is_some_and(&owns);
        entries.push(Entry {
            marked,
            usable: path.is_some() && flags.contains('U') && !flags.contains(['R', 'B']),
            path,
        });
    }
    Ok(entries)
}

fn parse_selected(output: &str) -> Result<SelectedRoute> {
    let field = |name: &str| {
        output.lines().find_map(|line| {
            let (key, value) = line.trim().split_once(':')?;
            (key == name).then(|| value.trim())
        })
    };
    let flags = field("flags").context("missing Darwin route flags")?;
    let has_flag = |flag| {
        flags
            .trim_matches(['<', '>'])
            .split(',')
            .any(|value| value == flag)
    };
    ensure!(
        has_flag("UP") && !has_flag("REJECT") && !has_flag("BLACKHOLE"),
        "route is unusable"
    );
    let gateway = if has_flag("GATEWAY") {
        Some(
            field("gateway")
                .context("missing Darwin gateway")?
                .parse()
                .context("invalid IPv4 gateway")?,
        )
    } else {
        None
    };
    let prefix_len = if has_flag("HOST") {
        32
    } else if let Some(mask) = field("mask").and_then(|mask| mask.parse::<Ipv4Addr>().ok()) {
        u32::from(mask).leading_ones() as u8
    } else {
        field("destination")
            .and_then(prefix)
            .context("missing Darwin route destination")?
            .1
    };
    Ok(SelectedRoute {
        path: Path {
            interface: field("interface")
                .context("Darwin route has no interface")?
                .into(),
            gateway,
        },
        prefix_len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_global_tun_and_matches_only_exact_owned_bypass() {
        let tun = Path {
            interface: "utun7".into(),
            gateway: None,
        };
        let physical = Path {
            interface: "en0".into(),
            gateway: Some("192.0.2.1".parse().unwrap()),
        };
        let table = "Routing tables\nInternet:\nDestination Gateway Flags Netif Expire\n10.8/16 link#17 US1 utun7\n10.8/16 link#17 USI1 utun7\n10.8/16 link#9 US1 en0\n203.0.113.7 192.0.2.1 UGHS1 en0\n203.0.113.7 192.0.2.2 UGHS1 en0\n203.0.113.7 192.0.2.1 UGHS en0\n";
        let found = parse_exact(table, prefix("10.8/16").unwrap(), |path| path == &tun).unwrap();
        assert_eq!(
            found.iter().map(|entry| entry.marked).collect::<Vec<_>>(),
            [true, false, false]
        );
        let found = parse_exact(table, prefix("203.0.113.7").unwrap(), |path| {
            path == &physical
        })
        .unwrap();
        assert_eq!(
            found.iter().map(|entry| entry.marked).collect::<Vec<_>>(),
            [true, false, false]
        );
        assert!(parse_exact(
            "Destination Gateway Flags Netif\n203.0.113.7",
            prefix("203.0.113.7").unwrap(),
            |_| true
        )
        .is_err());
        assert_eq!(
            route_args("add", prefix("10.8/16").unwrap(), &tun),
            [
                "-n",
                "add",
                "-inet",
                "-net",
                "10.8.0.0/16",
                "-interface",
                "utun7",
                "-ifp",
                "utun7",
                "-proto1"
            ]
        );
        assert_eq!(
            route_args("delete", prefix("203.0.113.7").unwrap(), &physical),
            [
                "-n",
                "delete",
                "-inet",
                "-host",
                "203.0.113.7",
                "192.0.2.1",
                "-ifp",
                "en0",
                "-proto1"
            ]
        );
    }

    #[test]
    fn parses_selected_tun_gateway_and_on_link_routes() {
        let tun = parse_selected("destination: 10.8.0.0\nmask: 255.255.0.0\ngateway: link#17\ninterface: utun7\nflags: <UP,DONE,STATIC,PROTO1>").unwrap();
        assert_eq!(tun.prefix_len, 16);
        assert_eq!(
            tun.path,
            Path {
                interface: "utun7".into(),
                gateway: None
            }
        );
        let via = parse_selected("destination: 203.0.113.7\ngateway: 192.0.2.1\ninterface: en0\nflags: <UP,GATEWAY,HOST,STATIC,PROTO1>").unwrap();
        assert_eq!(via.prefix_len, 32);
        assert_eq!(via.path.gateway, Some("192.0.2.1".parse().unwrap()));
        let direct = parse_selected("destination: 203.0.113.7\ngateway: c:0:0:0:0:1\ninterface: en0\nflags: <UP,HOST,LLINFO>").unwrap();
        assert_eq!(direct.path.gateway, None);
        assert!(parse_selected(
            "destination: default\ngateway: link#17\ninterface: en0\nflags: <UP,GATEWAY>"
        )
        .is_err());
        assert!(
            parse_selected("destination: default\ninterface: en0\nflags: <UP,REJECT>").is_err()
        );
    }

    #[test]
    fn parses_darwin_abbreviated_network_and_host_keys() {
        assert_eq!(prefix("10.66/24"), Some((Ipv4Addr::new(10, 66, 0, 0), 24)));
        assert_eq!(
            prefix("192.168.12"),
            Some((Ipv4Addr::new(192, 168, 12, 0), 24))
        );
        assert_eq!(prefix("127.0.0.1"), Some((Ipv4Addr::LOCALHOST, 32)));
        assert_eq!(prefix("default"), Some((Ipv4Addr::UNSPECIFIED, 0)));
    }
}
