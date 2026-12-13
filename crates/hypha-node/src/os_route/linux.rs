use std::net::Ipv4Addr;

use anyhow::{ensure, Context, Result};
use serde::Deserialize;

use super::{check_output, cidr, run_command, Entry, Path, Prefix, RouteBackend, SelectedRoute};

pub(super) type Interface = String;

// Use a dedicated protocol and metric so the kernel can match both on delete.
const PROTOCOL: &str = "242";
pub(crate) struct SystemRoutes {
    if_name: Option<String>,
    metric: u32,
}

impl SystemRoutes {
    pub(super) fn new(if_name: Option<String>, _if_index: Option<u32>) -> Self {
        Self {
            if_name,
            metric: 0x4000_0000 | (rand::random::<u32>() & 0x3fff_ffff),
        }
    }
}

#[derive(Deserialize)]
struct IpRoute {
    dst: String,
    dev: Option<String>,
    gateway: Option<Ipv4Addr>,
    #[serde(rename = "type")]
    kind: Option<String>,
    protocol: Option<String>,
    metric: Option<u32>,
    table: Option<String>,
    scope: Option<String>,
    #[serde(default)]
    flags: Vec<String>,
}

impl IpRoute {
    fn usable(&self) -> bool {
        self.dev.is_some()
            && self
                .kind
                .as_deref()
                .is_none_or(|kind| kind == "unicast" || kind == "local")
            && !self
                .flags
                .iter()
                .any(|flag| flag == "linkdown" || flag == "dead")
    }

    fn path(self) -> Option<Path> {
        Some(Path {
            interface: self.dev?,
            gateway: self.gateway,
        })
    }
}

fn ip(args: &[&str]) -> Result<String> {
    check_output("ip", args, run_command("ip", args)?)
}

fn lookup(args: &[&str]) -> Result<Vec<IpRoute>> {
    serde_json::from_str(&ip(args)?).context("could not parse IPv4 route data from ip")
}

fn modify(op: &str, prefix: Prefix, path: &Path, metric: u32) -> Result<()> {
    let destination = cidr(prefix);
    let metric = metric.to_string();
    let gateway = path.gateway.map(|ip| ip.to_string());
    let mut args = vec![
        "-4",
        "route",
        op,
        "unicast",
        &destination,
        "table",
        "main",
        "proto",
        PROTOCOL,
        "metric",
        &metric,
    ];
    if let Some(gateway) = &gateway {
        args.extend(["via", gateway, "scope", "global"]);
    } else {
        args.extend(["scope", "link"]);
    }
    args.extend(["dev", &path.interface]);
    ip(&args)?;
    Ok(())
}

impl RouteBackend for SystemRoutes {
    fn tun_path(&mut self) -> Result<Path> {
        Ok(Path {
            interface: self
                .if_name
                .clone()
                .context("missing Linux TUN interface name")?,
            gateway: None,
        })
    }

    fn exact(&mut self, prefix: Prefix) -> Result<Vec<Entry>> {
        Ok(lookup(&[
            "-4",
            "-j",
            "-N",
            "route",
            "show",
            "table",
            "all",
            "exact",
            &cidr(prefix),
        ])?
        .into_iter()
        .map(|route| {
            let marked = matches!(route.table.as_deref(), None | Some("254" | "main"))
                && route.protocol.as_deref() == Some(PROTOCOL)
                && route.metric == Some(self.metric)
                && route.kind.as_deref().is_none_or(|kind| kind == "unicast")
                && match route.gateway {
                    Some(_) => matches!(route.scope.as_deref(), None | Some("0" | "global")),
                    None => matches!(route.scope.as_deref(), Some("253" | "link")),
                };
            Entry {
                usable: route.usable(),
                path: route.path(),
                marked,
                cached: false,
            }
        })
        .collect())
    }

    fn best_route(&mut self, host: Ipv4Addr) -> Result<SelectedRoute> {
        let host = host.to_string();
        let matched = lookup(&["-4", "-j", "route", "get", "fibmatch", &host])?
            .into_iter()
            .next()
            .context("missing Linux FIB match")?;
        let prefix_len = match matched.dst.split_once('/') {
            Some((_, len)) => len.parse()?,
            None if matched.dst == "default" => 0,
            None => 32,
        };
        if matched.kind.as_deref() == Some("local") {
            // The resolved query reports dev lo for locally assigned addresses,
            // while the local table keeps the address's own interface.
            let path = matched.path().context("local Linux route has no device")?;
            return Ok(SelectedRoute { path, prefix_len });
        }
        // A normal lookup identifies the actual next hop, including for ECMP routes.
        let path = lookup(&["-4", "-j", "route", "get", &host])?
            .into_iter()
            .next()
            .filter(IpRoute::usable)
            .and_then(IpRoute::path)
            .with_context(|| format!("no usable IPv4 route to {host}"))?;
        Ok(SelectedRoute { path, prefix_len })
    }

    fn add(&mut self, prefix: Prefix, path: &Path) -> Result<()> {
        modify("add", prefix, path, self.metric)
    }

    fn delete(&mut self, prefix: Prefix, path: &Path) -> Result<()> {
        // Route deletion without a next hop would also match a gateway route. Restrict
        // on-link deletes to link scope and keep the device, protocol and metric in the key.
        ensure!(!path.interface.is_empty(), "missing Linux route interface");
        modify("del", prefix, path, self.metric)
    }
}
