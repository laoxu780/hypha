use std::net::Ipv4Addr;

use anyhow::{ensure, Context, Result};

use super::{check_output, cidr, run_command, Entry, Path, Prefix, RouteBackend, SelectedRoute};

pub(super) type Interface = String;

pub(crate) struct SystemRoutes(Option<String>);

impl SystemRoutes {
    pub(super) fn new(if_name: Option<String>, _if_index: Option<u32>) -> Self {
        Self(if_name)
    }
}

fn route(args: &[&str]) -> Result<String> {
    let output = run_command("/sbin/route", args)?;
    // Darwin route(8) can return zero after a routing-socket error.
    ensure!(
        output.stderr.is_empty(),
        "route {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    check_output("/sbin/route", args, output)
}

fn modify(op: &str, prefix: Prefix, path: &Path) -> Result<()> {
    let args = modification_args(op, prefix, path);
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    route(&args)?;
    Ok(())
}

fn modification_args(op: &str, prefix: Prefix, path: &Path) -> Vec<String> {
    let destination = if prefix.1 == 32 {
        prefix.0.to_string()
    } else {
        cidr(prefix)
    };
    let kind = if prefix.1 == 32 { "-host" } else { "-net" };
    let mut args: Vec<_> = [
        "-n",
        op,
        "-inet",
        "-static",
        "-proto1",
        "-proto2",
        kind,
        &destination,
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    if let Some(gateway) = path.gateway {
        args.extend([gateway.to_string(), "-ifp".into(), path.interface.clone()]);
    } else {
        args.extend(["-interface".into(), path.interface.clone()]);
    }
    args
}

fn table_prefix(destination: &str, host: bool) -> Result<Prefix> {
    if destination == "default" {
        return Ok((Ipv4Addr::UNSPECIFIED, 0));
    }
    let (address, len) = match destination.split_once('/') {
        Some((address, len)) => (address, Some(len.parse::<u8>()?)),
        None => (destination, None),
    };
    let mut octets = [0; 4];
    for (index, byte) in address.split('.').enumerate() {
        *octets
            .get_mut(index)
            .context("invalid IPv4 route address")? = byte.parse()?;
    }
    // netstat omits the mask when it equals the classful mask, even for a full-width address.
    let len = len.unwrap_or(if host {
        32
    } else if octets[0] < 128 {
        8
    } else if octets[0] < 192 {
        16
    } else {
        24
    });
    ensure!(len <= 32, "invalid IPv4 route prefix length");
    Ok((Ipv4Addr::from(octets), len))
}

fn exact_entries(table: &str, prefix: Prefix) -> Result<Vec<Entry>> {
    let mut lines = table.lines();
    ensure!(
        lines.any(|line| line.starts_with("Destination") && line.contains("Netif")),
        "missing IPv4 route table header in netstat output"
    );
    let mut entries = Vec::new();
    for line in lines.filter(|line| !line.trim().is_empty()) {
        let mut fields = line.split_whitespace();
        let destination = fields.next().context("missing route destination")?;
        // A non-contiguous mask cannot equal any CIDR we manage.
        if destination.contains('&') {
            continue;
        }
        let gateway = fields.next().context("missing route gateway")?;
        let flags = fields.next().context("missing route flags")?;
        if table_prefix(destination, flags.contains('H'))? != prefix {
            continue;
        }
        let interface = fields.next().context("missing route interface")?;
        let marked = flags.contains('S')
            && flags.contains('1')
            && flags.contains('2')
            && !flags.contains(['I', 'R', 'B', 'W']);
        let gateway = if flags.contains('G') {
            gateway.parse().ok().map(Some)
        } else {
            Some(None)
        };
        let path = gateway.map(|gateway| Path {
            interface: interface.to_owned(),
            gateway,
        });
        // Darwin's scoped clones for remote destinations can disappear when a
        // more specific parent is added. On-link ARP entries can still be used.
        let usable = path.is_some()
            && flags.contains('U')
            && !flags.contains(['R', 'B', 'b', 'm', 'Y'])
            && !(flags.contains('W') && flags.contains('G'));
        let cached = flags.contains('W') && flags.contains('G') && !flags.contains('S');
        entries.push(Entry {
            path,
            marked,
            usable,
            cached,
        });
    }
    Ok(entries)
}

impl RouteBackend for SystemRoutes {
    fn tun_path(&mut self) -> Result<Path> {
        Ok(Path {
            interface: self.0.clone().context("missing macOS TUN interface name")?,
            gateway: None,
        })
    }

    fn exact(&mut self, prefix: Prefix) -> Result<Vec<Entry>> {
        let args = ["-ranW", "-f", "inet"];
        let table = check_output(
            "/usr/sbin/netstat",
            &args,
            run_command("/usr/sbin/netstat", &args)?,
        )?;
        exact_entries(&table, prefix)
    }

    fn best_route(&mut self, host: Ipv4Addr) -> Result<SelectedRoute> {
        let output = route(&["-n", "get", "-inet", &host.to_string()])?;
        let field = |name| {
            output
                .lines()
                .find_map(|line| line.trim().strip_prefix(name))
                .map(str::trim)
        };
        let flags = field("flags:").context("missing flags in macOS route lookup")?;
        let has = |flag| {
            flags
                .trim_matches(['<', '>'])
                .split(',')
                .any(|part| part == flag)
        };
        ensure!(
            has("UP") && !has("REJECT") && !has("BLACKHOLE"),
            "no usable IPv4 route to {host}"
        );
        let prefix_len = match field("mask:") {
            Some("default") => 0,
            Some(mask) => u32::from(mask.parse::<Ipv4Addr>()?).leading_ones() as u8,
            None if has("HOST") => 32,
            None => 0,
        };
        // Cloned gateway routes cannot be relied on as persistent host bypasses.
        let prefix_len = if has("WASCLONED") && has("GATEWAY") {
            0
        } else {
            prefix_len
        };
        Ok(SelectedRoute {
            prefix_len,
            path: Path {
                interface: field("interface:")
                    .context("missing interface in macOS route lookup")?
                    .to_owned(),
                gateway: field("gateway:").map(str::parse).transpose()?,
            },
        })
    }

    fn add(&mut self, prefix: Prefix, path: &Path) -> Result<()> {
        modify("add", prefix, path)
    }

    fn delete(&mut self, prefix: Prefix, path: &Path) -> Result<()> {
        // RTM_DELETE keys on destination, mask, and scope. The caller verifies the
        // flags, interface and gateway of the unscoped route immediately beforehand.
        modify("delete", prefix, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_commands_use_matching_host_and_split_selectors() {
        let direct = Path {
            interface: "lo0".into(),
            gateway: None,
        };
        let via = Path {
            interface: "lo0".into(),
            gateway: Some(Ipv4Addr::LOCALHOST),
        };
        for op in ["add", "delete"] {
            let host = modification_args(op, (Ipv4Addr::new(192, 0, 2, 20), 32), &via);
            assert_eq!(
                host[3..],
                [
                    "-static",
                    "-proto1",
                    "-proto2",
                    "-host",
                    "192.0.2.20",
                    "127.0.0.1",
                    "-ifp",
                    "lo0"
                ]
            );
            let split = modification_args(op, (Ipv4Addr::UNSPECIFIED, 1), &direct);
            assert_eq!(
                split[3..],
                [
                    "-static",
                    "-proto1",
                    "-proto2",
                    "-net",
                    "0.0.0.0/1",
                    "-interface",
                    "lo0"
                ]
            );
        }
    }

    #[test]
    fn netstat_distinguishes_scoped_and_marked_routes() {
        let table = "Destination Gateway Flags Netif Expire\n\
            default 192.0.2.1 UGScg en0\n\
            128.0/1 link#9 US12 utun9\n\
            192.0.2.20 192.0.2.1 UGHS12I en0\n\
            192.0.2.20 192.0.2.1 UGHS12 en0\n\
            198.51.100 link#9 UCS en0\n";
        let split = exact_entries(table, (Ipv4Addr::new(128, 0, 0, 0), 1)).unwrap();
        assert_eq!(split.len(), 1);
        assert!(split[0].marked);
        let host = exact_entries(table, (Ipv4Addr::new(192, 0, 2, 20), 32)).unwrap();
        assert_eq!(host.len(), 2);
        assert!(!host[0].marked);
        assert!(host[1].marked);
        assert_eq!(
            host[1].path.as_ref().unwrap().gateway,
            Some(Ipv4Addr::new(192, 0, 2, 1))
        );
        assert_eq!(
            exact_entries(table, (Ipv4Addr::new(198, 51, 100, 0), 24))
                .unwrap()
                .len(),
            1
        );
        assert!(exact_entries(table, (Ipv4Addr::UNSPECIFIED, 1))
            .unwrap()
            .is_empty());
    }
}
