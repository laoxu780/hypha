use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use anyhow::Result;
use tokio::net::UdpSocket;
use tokio::sync::{watch, RwLock};

use crate::state::ControlPlaneState;

/// Lightweight built-in MagicDNS server resolving `<node-name>.<domain>` (e.g. `laptop.hypha`)
/// directly to peers' virtual IPv4 addresses from the live MeshRouter table.
pub struct MiniDnsServer {
    socket: UdpSocket,
    domain: String,
    control: Arc<RwLock<ControlPlaneState>>,
}

impl MiniDnsServer {
    pub(crate) async fn bind(
        listen_addr: SocketAddr,
        domain: String,
        control: Arc<RwLock<ControlPlaneState>>,
    ) -> Result<Self> {
        // Retry briefly when binding directly to a freshly created TUN virtual IP (e.g. Windows Wintun)
        let mut last_err = None;
        for attempt in 0..12 {
            match UdpSocket::bind(listen_addr).await {
                Ok(socket) => {
                    return Ok(Self {
                        socket,
                        domain: domain.trim_matches('.').to_lowercase(),
                        control,
                    });
                }
                Err(e) => {
                    last_err = Some(e);
                    if attempt < 11 {
                        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    }
                }
            }
        }
        Err(last_err.unwrap().into())
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub async fn run(self, mut shutdown: watch::Receiver<bool>) {
        let mut buf = [0u8; 512];
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                res = self.socket.recv_from(&mut buf) => {
                    let Ok((n, from)) = res else { continue };
                    let req = &buf[..n];
                    let Some((qname, qtype, q_end)) = parse_dns_question(req) else {
                        continue;
                    };
                    let resolved = self.lookup_domain(&qname).await;
                    let resp = match resolved {
                        // Name exists: return A record for A/ANY queries, and RFC 4074 NOERROR
                        // (empty answer) for AAAA / HTTPS / SVCB so dual-stack resolvers never
                        // negative-cache NXDOMAIN on macOS/Windows/Chrome!
                        Some(ip) if qtype == 1 || qtype == 255 => {
                            build_dns_response(req, q_end, DnsLookupOutcome::Answer(ip))
                        }
                        Some(_) => build_dns_response(req, q_end, DnsLookupOutcome::NoData),
                        None => build_dns_response(req, q_end, DnsLookupOutcome::NxDomain),
                    };
                    let _ = self.socket.send_to(&resp, from).await;
                }
            }
        }
    }

    async fn lookup_domain(&self, qname: &str) -> Option<Ipv4Addr> {
        let lower = qname.trim_end_matches('.').to_lowercase();
        let suffix = format!(".{}", self.domain);
        let short_name = lower.strip_suffix(&suffix).unwrap_or(&lower);
        let ctrl = self.control.read().await;
        // 1. Check custom static DNS aliases (matches either full FQDN or short host under dns_domain)
        if let Some(&ip) = ctrl
            .config
            .dns_records
            .get(&lower)
            .or_else(|| ctrl.config.dns_records.get(short_name))
        {
            return Some(ip);
        }
        // 2. Live mesh node lookup
        ctrl.router.resolve_name(short_name)
    }
}

/// Parses a single-question RFC 1035 DNS query, returning `(qname, qtype, question_end_offset)`.
pub fn parse_dns_question(buf: &[u8]) -> Option<(String, u16, usize)> {
    if buf.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    if qdcount < 1 {
        return None;
    }
    let mut labels = Vec::new();
    let mut pos = 12;
    while pos < buf.len() {
        let len = buf[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 || pos + len > buf.len() {
            return None;
        }
        let label = std::str::from_utf8(&buf[pos..pos + len]).ok()?;
        labels.push(label.to_string());
        pos += len;
    }
    if pos + 4 > buf.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    let q_end = pos + 4;
    Some((labels.join("."), qtype, q_end))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsLookupOutcome {
    Answer(Ipv4Addr),
    NoData,
    NxDomain,
}

/// Builds a minimal RFC 1035 DNS response (A record, NOERROR empty NODATA, or NXDOMAIN).
pub fn build_dns_response(req: &[u8], q_end: usize, outcome: DnsLookupOutcome) -> Vec<u8> {
    let mut out = Vec::with_capacity(q_end + 16);
    out.extend_from_slice(&req[0..2]); // Transaction ID
    let rd = req[2] & 0x01;
    out.push(0x84 | rd); // QR=1, AA=1, copy RD
    match outcome {
        DnsLookupOutcome::Answer(_) | DnsLookupOutcome::NoData => out.push(0x80), // RA=1, NOERROR
        DnsLookupOutcome::NxDomain => out.push(0x83),                             // RA=1, NXDOMAIN
    }
    let ancount: u16 = matches!(outcome, DnsLookupOutcome::Answer(_)) as u16;
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());

    out.extend_from_slice(&req[12..q_end]);

    if let DnsLookupOutcome::Answer(ip) = outcome {
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&30u32.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&ip.octets());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_query_parse_and_response() {
        let mut q = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        q.push(6);
        q.extend_from_slice(b"laptop");
        q.push(5);
        q.extend_from_slice(b"hypha");
        q.push(0);
        q.extend_from_slice(&1u16.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());

        let (name, qtype, q_end) = parse_dns_question(&q).unwrap();
        assert_eq!(name, "laptop.hypha");
        assert_eq!(qtype, 1);

        let resp = build_dns_response(
            &q,
            q_end,
            DnsLookupOutcome::Answer(Ipv4Addr::new(100, 64, 0, 2)),
        );
        assert_eq!(&resp[0..2], &[0x12, 0x34]);
        assert_eq!(resp[3] & 0x0F, 0); // NOERROR
        assert_eq!(&resp[resp.len() - 4..], &[100, 64, 0, 2]);

        // NODATA (e.g. AAAA for existing host) must return NOERROR with 0 answers, NOT NXDOMAIN
        let nodata = build_dns_response(&q, q_end, DnsLookupOutcome::NoData);
        assert_eq!(nodata[3] & 0x0F, 0);
        assert_eq!(&nodata[6..8], &[0, 0]);
    }
}
