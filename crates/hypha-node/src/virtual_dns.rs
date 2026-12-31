use hypha_protocol::recover_lock;

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, RwLock},
    time::Duration,
};

use tokio::{net::UdpSocket, sync::Semaphore};

use crate::{
    dns::{build_dns_response, lookup_magic_dns, parse_dns_question, DnsLookupOutcome},
    state::SharedNode,
    tun_dev::TunDevice,
};

pub(crate) const ADDRESS: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);

pub(crate) struct VirtualDns {
    upstreams: RwLock<Vec<IpAddr>>,
    permits: Arc<Semaphore>,
}

impl VirtualDns {
    pub(crate) fn new(upstreams: Vec<IpAddr>) -> Self {
        let dns = Self {
            upstreams: RwLock::default(),
            permits: Arc::new(Semaphore::new(16)),
        };
        dns.set_upstreams(upstreams);
        dns
    }

    pub(crate) fn set_upstreams(&self, mut upstreams: Vec<IpAddr>) {
        upstreams.retain(|addr| {
            !addr.is_unspecified()
                && !addr.is_loopback()
                && !addr.is_multicast()
                && *addr != ADDRESS
        });
        upstreams.dedup();
        if upstreams.is_empty() {
            upstreams.extend([
                IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            ]);
        }
        *recover_lock(self.upstreams.write()) = upstreams;
    }

    pub(crate) fn intercept(
        &self,
        shared: &SharedNode,
        tun: &Arc<dyn TunDevice>,
        packet: &[u8],
    ) -> bool {
        let Some((source, port, bytes)) = udp_request(packet) else {
            return false;
        };
        if bytes.len() > 4096 {
            return true;
        }
        let Ok(permit) = self.permits.clone().try_acquire_owned() else {
            return true;
        };
        let Some((name, qtype, question_end)) = parse_dns_question(bytes) else {
            return true;
        };
        let request = bytes.to_vec();
        let upstreams = recover_lock(self.upstreams.read()).clone();
        let control = shared.control.clone();
        let tun = Arc::downgrade(tun);
        tokio::spawn(async move {
            let _permit = permit;
            let domain = control.read().await.config.dns_domain.clone();
            let short = !name.contains('.');
            let mesh = name.eq_ignore_ascii_case(&domain)
                || name.to_ascii_lowercase().ends_with(&format!(".{domain}"));
            let local = if mesh || short {
                lookup_magic_dns(&control, &domain, &name).await
            } else {
                None
            };
            let reply = match (mesh, local) {
                (_, Some(ip)) if qtype == 1 || qtype == 255 => {
                    build_dns_response(&request, question_end, DnsLookupOutcome::Answer(ip))
                }
                (_, Some(_)) => {
                    build_dns_response(&request, question_end, DnsLookupOutcome::NoData)
                }
                (true, None) => {
                    build_dns_response(&request, question_end, DnsLookupOutcome::NxDomain)
                }
                _ => lookup_upstream(&upstreams, &request)
                    .await
                    .unwrap_or_else(|| {
                        let mut response =
                            build_dns_response(&request, question_end, DnsLookupOutcome::NoData);
                        response[2] &= !0x04;
                        response[3] |= 2; // SERVFAIL
                        response
                    }),
            };
            if let Some(tun) = tun.upgrade() {
                let _ = tun.send(&udp_response(source, port, &reply)).await;
            }
        });
        true
    }
}

fn udp_request(packet: &[u8]) -> Option<(Ipv4Addr, u16, &[u8])> {
    if packet.len() < 28
        || packet[0] >> 4 != 4
        || packet[9] != 17
        || packet[16..20] != ADDRESS.octets()
        || u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0
    {
        return None;
    }
    let header = usize::from(packet[0] & 15) * 4;
    if header < 20 {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    let udp = packet.get(header..len)?;
    let bytes = udp.get(..8)?;
    if u16::from_be_bytes([bytes[2], bytes[3]]) != 53 {
        return None;
    }
    let udp_len = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
    Some((
        Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        u16::from_be_bytes([bytes[0], bytes[1]]),
        udp.get(8..udp_len)?,
    ))
}

fn udp_response(target: Ipv4Addr, port: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let mut packet = vec![0; 20 + usize::from(udp_len)];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(20 + udp_len).to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&ADDRESS.octets());
    packet[16..20].copy_from_slice(&target.octets());
    let mut sum = packet[..20]
        .chunks_exact(2)
        .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
        .sum::<u32>();
    while sum > 0xffff {
        sum = (sum >> 16) + (sum & 0xffff);
    }
    packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    packet[20..22].copy_from_slice(&53u16.to_be_bytes());
    packet[22..24].copy_from_slice(&port.to_be_bytes());
    packet[24..26].copy_from_slice(&udp_len.to_be_bytes());
    // A zero UDP checksum is permitted on IPv4.
    packet[28..].copy_from_slice(payload);
    packet
}

async fn lookup_upstream(upstreams: &[IpAddr], request: &[u8]) -> Option<Vec<u8>> {
    for &address in upstreams.iter().take(3) {
        let lookup = async {
            let socket = UdpSocket::bind(if address.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            })
            .await
            .ok()?;
            socket.connect(SocketAddr::new(address, 53)).await.ok()?;
            socket.send(request).await.ok()?;
            let mut response = vec![0; 4096];
            let len = socket.recv(&mut response).await.ok()?;
            if len < 12 || response[..2] != request[..2] || response[2] & 0x80 == 0 {
                return None;
            }
            response.truncate(len);
            Some(response)
        };
        if let Ok(Some(response)) = tokio::time::timeout(Duration::from_millis(900), lookup).await {
            return Some(response);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HyphaNode, MockTunDevice, NodeConfig, NodeOptions};
    use hypha_transport::{NatBehavior, SimNetwork};

    #[tokio::test]
    async fn mock_tun_resolves_magicdns_and_survives_hot_replacement() {
        let address = "192.0.2.1:51820".parse().unwrap();
        let config = NodeConfig::init_network(
            "test".into(),
            "android".into(),
            "10.66.0.0/24".into(),
            address,
            vec![],
            false,
            None,
        )
        .unwrap();
        let local = config.cert().unwrap().virtual_ip;
        let mut query = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7];
        query.extend_from_slice(b"android\x05hypha\x00\x00\x01\x00\x01");
        let mut request = udp_response(ADDRESS, 53, &query);
        request[12..16].copy_from_slice(&local.octets());
        request[20..22].copy_from_slice(&36812u16.to_be_bytes());
        let net = SimNetwork::new();
        let (first_tun, first_os) = MockTunDevice::pair(1280);
        let original_tun = Arc::downgrade(&first_tun);
        let node = HyphaNode::new(
            config,
            net.add_node(address, NatBehavior::Public),
            Some(first_tun),
            NodeOptions {
                virtual_dns: Some(vec![]),
                ..NodeOptions::fast_for_tests()
            },
        )
        .unwrap()
        .spawn()
        .await
        .unwrap();
        let (second_tun, second_os) = MockTunDevice::pair(1280);
        for (index, os) in [&first_os, &second_os].into_iter().enumerate() {
            if index == 1 {
                node.swap_tun(second_tun.clone()).await.unwrap();
            }
            os.inject_outbound_ip(request.clone());
            let response = tokio::time::timeout(Duration::from_secs(1), os.recv_delivered_ip())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&response[12..16], &ADDRESS.octets());
            assert_eq!(&response[16..20], &local.octets());
            assert_eq!(&response[22..24], &36812u16.to_be_bytes());
            assert_eq!(&response[28..30], &[0x12, 0x34]);
            assert_eq!(&response[response.len() - 4..], &local.octets());
        }
        tokio::time::timeout(Duration::from_secs(1), async {
            while original_tun.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the first TUN must close before the node stops");
        node.shutdown();
        node.wait_stopped().await.unwrap();
    }
}
