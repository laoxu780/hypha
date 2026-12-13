/// Clamps the TCP Maximum Segment Size (MSS) option in an IPv4 TCP SYN packet
/// to `max_mss` (typically `tun_mtu - 40`), updating the TCP checksum incrementally
/// per RFC 1624 to prevent PMTUD / PPPoE black-hole stalls over VPN tunnels.
///
/// Returns `true` if the packet's MSS option was modified.
pub fn clamp_ipv4_tcp_mss(packet: &mut [u8], max_mss: u16) -> bool {
    if packet.len() < 40 || max_mss < 536 {
        return false;
    }
    // IPv4 check
    if (packet[0] >> 4) != 4 {
        return false;
    }
    // Protocol == TCP (6)
    if packet[9] != 6 {
        return false;
    }
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if ihl < 20 || packet.len() < ihl + 20 {
        return false;
    }
    // Ignore non-initial IP fragments (fragment offset != 0)
    let frag_off = u16::from_be_bytes([packet[6], packet[7]]) & 0x1FFF;
    if frag_off != 0 {
        return false;
    }

    let tcp_len = ((packet[ihl + 12] >> 4) as usize) * 4;
    if tcp_len <= 20 || packet.len() < ihl + tcp_len {
        return false;
    }
    // TCP SYN flag (0x02) must be set
    if (packet[ihl + 13] & 0x02) == 0 {
        return false;
    }

    let opt_start = ihl + 20;
    let opt_end = ihl + tcp_len;
    let mut pos = opt_start;
    while pos < opt_end {
        let kind = packet[pos];
        match kind {
            0 => break, // End of Option List
            1 => {
                pos += 1; // NOP
            }
            2 => {
                // MSS option: [kind=2, len=4, mss_hi, mss_lo]
                if pos + 4 > opt_end || packet[pos + 1] != 4 {
                    break;
                }
                let old_mss = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
                if old_mss <= max_mss {
                    return false;
                }
                packet[pos + 2..pos + 4].copy_from_slice(&max_mss.to_be_bytes());

                // Incremental TCP checksum update (RFC 1624):
                // HC' = ~(~HC + ~m + m')
                let csum_off = ihl + 16;
                let old_csum = u16::from_be_bytes([packet[csum_off], packet[csum_off + 1]]);
                let mut sum = (!old_csum as u32) + ((!old_mss) as u32) + (max_mss as u32);
                while (sum >> 16) != 0 {
                    sum = (sum & 0xFFFF) + (sum >> 16);
                }
                let new_csum = !(sum as u16);
                packet[csum_off..csum_off + 2].copy_from_slice(&new_csum.to_be_bytes());
                return true;
            }
            _ => {
                if pos + 1 >= opt_end {
                    break;
                }
                let len = packet[pos + 1] as usize;
                if len < 2 || pos + len > opt_end {
                    break;
                }
                pos += len;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compute_tcp_checksum(pkt: &[u8]) -> u16 {
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        let tcp = &pkt[ihl..];
        let tcp_len = tcp.len() as u16;
        let mut sum: u32 = 0;

        // IPv4 pseudo-header
        for chunk in pkt[12..20].chunks(2) {
            sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
        sum += 6u32; // TCP protocol
        sum += tcp_len as u32;

        // TCP header + payload (skip checksum field at offset 16..18)
        let mut i = 0;
        while i + 1 < tcp.len() {
            if i != 16 {
                sum += u16::from_be_bytes([tcp[i], tcp[i + 1]]) as u32;
            }
            i += 2;
        }
        if i < tcp.len() {
            sum += (tcp[i] as u32) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn clamps_syn_mss_and_preserves_valid_checksum() {
        // 20B IPv4 + 24B TCP (20B base + 4B MSS option)
        let mut pkt = vec![0u8; 44];
        pkt[0] = 0x45; // IPv4, IHL=20
        pkt[2..4].copy_from_slice(&44u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[100, 64, 0, 2]);
        pkt[16..20].copy_from_slice(&[192, 168, 16, 1]);

        // TCP header
        pkt[20..22].copy_from_slice(&54321u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[32] = 6 << 4; // data offset = 6 words = 24 bytes
        pkt[33] = 0x02; // SYN
                        // MSS option: 1460
        pkt[40] = 2;
        pkt[41] = 4;
        pkt[42..44].copy_from_slice(&1460u16.to_be_bytes());

        let orig_csum = compute_tcp_checksum(&pkt);
        pkt[36..38].copy_from_slice(&orig_csum.to_be_bytes());

        assert!(clamp_ipv4_tcp_mss(&mut pkt, 1340));
        assert_eq!(u16::from_be_bytes([pkt[42], pkt[43]]), 1340);

        // Checksum must match a freshly computed full TCP checksum!
        let updated_csum = u16::from_be_bytes([pkt[36], pkt[37]]);
        assert_eq!(updated_csum, compute_tcp_checksum(&pkt));

        // Second clamp with higher limit must be a no-op
        assert!(!clamp_ipv4_tcp_mss(&mut pkt, 1340));
    }
}
