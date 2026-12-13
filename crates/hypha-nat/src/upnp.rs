use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::time::Duration;

/// Successful automatic NAT port mapping result (NAT-PMP or UPnP IGD).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortMappingResult {
    pub external_addr: SocketAddr,
    pub protocol: &'static str,
    pub lease_secs: u32,
}

/// Attempts automatic UDP port forwarding on the local residential/office NAT gateway:
/// 1. RFC 6886 NAT-PMP (`gateway:5351`, ultra-fast ~50ms on Apple/BSD/RouterOS/pfSense)
/// 2. UPnP IGD v1/v2 SSDP M-SEARCH (`239.255.255.250:1900` + SOAP `AddPortMapping`)
///
/// Always best-effort with strict short timeouts so it never blocks node startup.
pub fn discover_and_map_port(
    local_v4: Ipv4Addr,
    local_port: u16,
    lease_secs: u32,
) -> Option<PortMappingResult> {
    if local_port == 0 || local_v4.is_loopback() || local_v4.is_unspecified() {
        return None;
    }

    // 1. Try NAT-PMP against likely gateway (`x.x.x.1`)
    let octets = local_v4.octets();
    let candidate_gw = Ipv4Addr::new(octets[0], octets[1], octets[2], 1);
    if candidate_gw != local_v4 {
        if let Some(res) = try_nat_pmp_map(candidate_gw, local_port, lease_secs) {
            return Some(res);
        }
    }

    // 2. Fallback to UPnP IGD SSDP discovery
    try_upnp_igd_map(local_v4, local_port, lease_secs)
}

/// RFC 6886 NAT-PMP UDP mapping against `gateway:5351`.
pub fn try_nat_pmp_map(
    gateway: Ipv4Addr,
    local_port: u16,
    lease_secs: u32,
) -> Option<PortMappingResult> {
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    sock.set_read_timeout(Some(Duration::from_millis(250)))
        .ok()?;
    sock.set_write_timeout(Some(Duration::from_millis(250)))
        .ok()?;
    let gw_addr = SocketAddrV4::new(gateway, 5351);

    // Step 1: Request external IPv4 address (version=0, opcode=0)
    sock.send_to(&[0u8, 0u8], gw_addr).ok()?;
    let mut buf = [0u8; 32];
    let (n, _) = sock.recv_from(&mut buf).ok()?;
    let ext_ip = parse_nat_pmp_external_ip(&buf[..n])?;
    if ext_ip.is_private() || ext_ip.is_loopback() || ext_ip.is_unspecified() {
        return None;
    }

    // Step 2: Request UDP port mapping (version=0, opcode=1)
    let req = build_nat_pmp_udp_map_request(local_port, local_port, lease_secs);
    sock.send_to(&req, gw_addr).ok()?;
    let (n2, _) = sock.recv_from(&mut buf).ok()?;
    let (ext_port, granted_lease) = parse_nat_pmp_map_response(&buf[..n2])?;

    Some(PortMappingResult {
        external_addr: SocketAddr::new(IpAddr::V4(ext_ip), ext_port),
        protocol: "NAT-PMP",
        lease_secs: granted_lease,
    })
}

pub fn build_nat_pmp_udp_map_request(
    internal_port: u16,
    suggested_external_port: u16,
    lease_secs: u32,
) -> [u8; 12] {
    let mut req = [0u8; 12];
    req[0] = 0; // version 0
    req[1] = 1; // opcode 1 = map UDP
    req[4..6].copy_from_slice(&internal_port.to_be_bytes());
    req[6..8].copy_from_slice(&suggested_external_port.to_be_bytes());
    req[8..12].copy_from_slice(&lease_secs.to_be_bytes());
    req
}

pub fn parse_nat_pmp_external_ip(resp: &[u8]) -> Option<Ipv4Addr> {
    if resp.len() < 12 || resp[0] != 0 || resp[1] != 128 {
        return None;
    }
    let result_code = u16::from_be_bytes([resp[2], resp[3]]);
    if result_code != 0 {
        return None;
    }
    Some(Ipv4Addr::new(resp[8], resp[9], resp[10], resp[11]))
}

pub fn parse_nat_pmp_map_response(resp: &[u8]) -> Option<(u16, u32)> {
    if resp.len() < 16 || resp[0] != 0 || resp[1] != 129 {
        return None;
    }
    let result_code = u16::from_be_bytes([resp[2], resp[3]]);
    if result_code != 0 {
        return None;
    }
    let ext_port = u16::from_be_bytes([resp[10], resp[11]]);
    let lease = u32::from_be_bytes([resp[12], resp[13], resp[14], resp[15]]);
    if ext_port == 0 {
        return None;
    }
    Some((ext_port, lease))
}

/// UPnP IGD SSDP M-SEARCH + SOAP `AddPortMapping` + `GetExternalIPAddress`.
pub fn try_upnp_igd_map(
    local_v4: Ipv4Addr,
    local_port: u16,
    lease_secs: u32,
) -> Option<PortMappingResult> {
    let sock = UdpSocket::bind(SocketAddrV4::new(local_v4, 0)).ok()?;
    sock.set_read_timeout(Some(Duration::from_millis(800)))
        .ok()?;
    sock.set_write_timeout(Some(Duration::from_millis(400)))
        .ok()?;

    let targets = [
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
    ];
    let multicast = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900);
    for st in targets {
        let msearch = format!(
            "M-SEARCH * HTTP/1.1\r\n\
             HOST: 239.255.255.250:1900\r\n\
             MAN: \"ssdp:discover\"\r\n\
             MX: 1\r\n\
             ST: {st}\r\n\r\n"
        );
        let _ = sock.send_to(msearch.as_bytes(), multicast);
    }

    let mut buf = [0u8; 4096];
    let (n, _) = sock.recv_from(&mut buf).ok()?;
    let resp_str = String::from_utf8_lossy(&buf[..n]);
    let location = parse_ssdp_location(&resp_str)?;
    let (host, port, desc_path) = parse_http_url(&location)?;

    let xml = http_get(&host, port, &desc_path)?;
    let (service_type, control_url) = parse_igd_control_url(&xml)?;
    let control_path = resolve_control_path(&control_url, &host, port);

    // 1. AddPortMapping
    let add_body = format!(
        "<?xml version=\"1.0\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body><u:AddPortMapping xmlns:u=\"{service_type}\">\
         <NewRemoteHost></NewRemoteHost>\
         <NewExternalPort>{local_port}</NewExternalPort>\
         <NewProtocol>UDP</NewProtocol>\
         <NewInternalPort>{local_port}</NewInternalPort>\
         <NewInternalClient>{local_v4}</NewInternalClient>\
         <NewEnabled>1</NewEnabled>\
         <NewPortMappingDescription>Hypha Mesh VPN</NewPortMappingDescription>\
         <NewLeaseDuration>{lease_secs}</NewLeaseDuration>\
         </u:AddPortMapping></s:Body></s:Envelope>"
    );
    let add_resp = http_soap_post(
        &host,
        port,
        &control_path,
        &format!("\"{service_type}#AddPortMapping\""),
        &add_body,
    )?;
    if !add_resp.contains("200 OK") {
        return None;
    }

    // 2. GetExternalIPAddress
    let ip_body = format!(
        "<?xml version=\"1.0\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body><u:GetExternalIPAddress xmlns:u=\"{service_type}\">\
         </u:GetExternalIPAddress></s:Body></s:Envelope>"
    );
    let ip_resp = http_soap_post(
        &host,
        port,
        &control_path,
        &format!("\"{service_type}#GetExternalIPAddress\""),
        &ip_body,
    )?;
    let ext_ip = parse_xml_tag(&ip_resp, "NewExternalIPAddress")
        .and_then(|s| s.trim().parse::<Ipv4Addr>().ok())?;
    if ext_ip.is_private() || ext_ip.is_loopback() || ext_ip.is_unspecified() {
        return None;
    }

    Some(PortMappingResult {
        external_addr: SocketAddr::new(IpAddr::V4(ext_ip), local_port),
        protocol: "UPnP-IGD",
        lease_secs,
    })
}

pub fn parse_ssdp_location(ssdp_resp: &str) -> Option<String> {
    for line in ssdp_resp.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("location") {
                let url = v.trim();
                if url.starts_with("http://") {
                    return Some(url.to_string());
                }
            }
        }
    }
    None
}

pub fn parse_http_url(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (host_port, path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().ok()?),
        None => (host_port.to_string(), 80),
    };
    Some((host, port, path))
}

pub fn parse_igd_control_url(xml: &str) -> Option<(String, String)> {
    let candidates = [
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANIPConnection:2",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ];
    for service in candidates {
        if let Some(pos) = xml.find(service) {
            let tail = &xml[pos..];
            let end = tail.find("</service>").unwrap_or(tail.len());
            let service_block = &tail[..end];
            if let Some(ctrl) = parse_xml_tag(service_block, "controlURL") {
                return Some((service.to_string(), ctrl.trim().to_string()));
            }
        }
    }
    None
}

pub fn parse_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(xml[start..start + end].to_string())
}

fn resolve_control_path(control_url: &str, _host: &str, _port: u16) -> String {
    if let Some((_, _, path)) = parse_http_url(control_url) {
        path
    } else if control_url.starts_with('/') {
        control_url.to_string()
    } else {
        format!("/{control_url}")
    }
}

fn http_get(host: &str, port: u16, path: &str) -> Option<String> {
    let addr: SocketAddr = format!("{host}:{port}").parse().ok()?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(600)).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_millis(800)))
        .ok()?;
    stream
        .set_write_timeout(Some(Duration::from_millis(500)))
        .ok()?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    let mut out = Vec::new();
    let _ = stream.take(65536).read_to_end(&mut out);
    Some(String::from_utf8_lossy(&out).to_string())
}

fn http_soap_post(
    host: &str,
    port: u16,
    path: &str,
    soap_action: &str,
    body: &str,
) -> Option<String> {
    let addr: SocketAddr = format!("{host}:{port}").parse().ok()?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(600)).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_millis(800)))
        .ok()?;
    stream
        .set_write_timeout(Some(Duration::from_millis(500)))
        .ok()?;
    let req = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host}:{port}\r\n\
         Content-Type: text/xml; charset=\"utf-8\"\r\n\
         Content-Length: {}\r\n\
         SOAPAction: {soap_action}\r\n\
         Connection: close\r\n\r\n\
         {body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut out = Vec::new();
    let _ = stream.take(32768).read_to_end(&mut out);
    Some(String::from_utf8_lossy(&out).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nat_pmp_packet_roundtrip_parsing() {
        let req = build_nat_pmp_udp_map_request(51820, 51820, 3600);
        assert_eq!(req[0], 0);
        assert_eq!(req[1], 1);
        assert_eq!(u16::from_be_bytes([req[4], req[5]]), 51820);
        assert_eq!(u32::from_be_bytes([req[8], req[9], req[10], req[11]]), 3600);

        let ext_ip_resp = [0, 128, 0, 0, 0, 0, 1, 0, 8, 138, 205, 144];
        assert_eq!(
            parse_nat_pmp_external_ip(&ext_ip_resp),
            Some(Ipv4Addr::new(8, 138, 205, 144))
        );

        let map_resp = [
            0, 129, 0, 0, 0, 0, 1, 0, 0xCA, 0x6C, 0xCA, 0x6C, 0, 0, 0x0E, 0x10,
        ];
        assert_eq!(parse_nat_pmp_map_response(&map_resp), Some((51820, 3600)));
    }

    #[test]
    fn upnp_ssdp_and_igd_xml_parsing() {
        let ssdp = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nLOCATION: http://192.168.16.1:2828/gateway.xml\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
        let loc = parse_ssdp_location(ssdp).unwrap();
        assert_eq!(loc, "http://192.168.16.1:2828/gateway.xml");
        assert_eq!(
            parse_http_url(&loc),
            Some(("192.168.16.1".into(), 2828, "/gateway.xml".into()))
        );

        let xml = r#"
        <serviceList>
          <service>
            <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
            <controlURL>/upnp/control/WANIPConn1</controlURL>
          </service>
        </serviceList>
        "#;
        let (st, ctrl) = parse_igd_control_url(xml).unwrap();
        assert_eq!(st, "urn:schemas-upnp-org:service:WANIPConnection:1");
        assert_eq!(ctrl, "/upnp/control/WANIPConn1");

        let soap =
            "HTTP/1.1 200 OK\r\n\r\n<NewExternalIPAddress>113.108.1.2</NewExternalIPAddress>";
        assert_eq!(
            parse_xml_tag(soap, "NewExternalIPAddress"),
            Some("113.108.1.2".into())
        );
    }
}
