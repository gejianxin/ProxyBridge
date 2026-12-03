use std::net::Ipv4Addr;

pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Meta {
    pub ihl: usize,
    pub total_len: usize,
    pub proto: u8,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_flags: u8,
    pub payload_offset: usize,
}

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_ACK: u8 = 0x10;

/// Parses an IPv4 TCP or UDP packet header without allocating.
pub fn parse_ipv4_packet(pkt: &[u8]) -> Option<Ipv4Meta> {
    if pkt.len() < 20 {
        return None;
    }
    if (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return None;
    }
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if total_len < ihl || total_len > pkt.len() {
        return None;
    }
    let proto = pkt[9];
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);

    match proto {
        PROTO_TCP => {
            if total_len < ihl + 20 {
                return None;
            }
            let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
            let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
            let data_off = ((pkt[ihl + 12] >> 4) as usize) * 4;
            if data_off < 20 || total_len < ihl + data_off {
                return None;
            }
            let tcp_flags = pkt[ihl + 13];
            Some(Ipv4Meta {
                ihl,
                total_len,
                proto,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                tcp_flags,
                payload_offset: ihl + data_off,
            })
        }
        PROTO_UDP => {
            if total_len < ihl + 8 {
                return None;
            }
            let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
            let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
            Some(Ipv4Meta {
                ihl,
                total_len,
                proto,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                tcp_flags: 0,
                payload_offset: ihl + 8,
            })
        }
        _ => None,
    }
}

pub fn is_broadcast_or_multicast_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_link_local()
        || ip.is_unspecified()
        || o[3] == 255
}

/// Computes RFC 1071 one's-complement checksum over `data` with an initial accumulator.
fn checksum_acc(mut sum: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
    }
    sum
}

fn finalize_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Recomputes IPv4 header checksum and TCP/UDP transport checksum in place.
pub fn recalc_ipv4_checksums(pkt: &mut [u8]) {
    let Some(meta) = parse_ipv4_packet(pkt) else {
        return;
    };
    // 1. IPv4 header checksum
    pkt[10] = 0;
    pkt[11] = 0;
    let ip_cksum = finalize_checksum(checksum_acc(0, &pkt[..meta.ihl]));
    pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    // 2. Transport pseudo-header + segment checksum
    let l4_len = (meta.total_len - meta.ihl) as u16;
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&pkt[12..16]);
    pseudo[4..8].copy_from_slice(&pkt[16..20]);
    pseudo[8] = 0;
    pseudo[9] = meta.proto;
    pseudo[10..12].copy_from_slice(&l4_len.to_be_bytes());

    let cksum_off = match meta.proto {
        PROTO_TCP => meta.ihl + 16,
        PROTO_UDP => meta.ihl + 6,
        _ => return,
    };
    pkt[cksum_off] = 0;
    pkt[cksum_off + 1] = 0;

    let sum = checksum_acc(checksum_acc(0, &pseudo), &pkt[meta.ihl..meta.total_len]);
    let mut cksum = finalize_checksum(sum);
    if meta.proto == PROTO_UDP && cksum == 0 {
        cksum = 0xFFFF; // RFC 768
    }
    pkt[cksum_off..cksum_off + 2].copy_from_slice(&cksum.to_be_bytes());
}

/// Rewrites IPv4 src/dst IP and src/dst port in place and recalculates checksums.
pub fn rewrite_ipv4_nat(
    pkt: &mut [u8],
    new_src_ip: Ipv4Addr,
    new_dst_ip: Ipv4Addr,
    new_src_port: u16,
    new_dst_port: u16,
) -> bool {
    let Some(meta) = parse_ipv4_packet(pkt) else {
        return false;
    };
    pkt[12..16].copy_from_slice(&new_src_ip.octets());
    pkt[16..20].copy_from_slice(&new_dst_ip.octets());
    pkt[meta.ihl..meta.ihl + 2].copy_from_slice(&new_src_port.to_be_bytes());
    pkt[meta.ihl + 2..meta.ihl + 4].copy_from_slice(&new_dst_port.to_be_bytes());
    recalc_ipv4_checksums(pkt);
    true
}

/// Returns `Some(qtype)` for a standard DNS query, allowing callers to block non-A/AAAA types
/// (e.g. HTTPS=65, SVCB=64, TXT=16, SRV=33) when `block_non_a_aaaa_dns` is enabled.
pub fn parse_dns_query_qtype(dns: &[u8]) -> Option<u16> {
    if dns.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([dns[2], dns[3]]);
    if (flags & 0x8000) != 0 || u16::from_be_bytes([dns[4], dns[5]]) == 0 {
        return None;
    }
    let mut pos = 12usize;
    while pos < dns.len() {
        let len = dns[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || pos + len > dns.len() {
            return None;
        }
        pos += len;
    }
    if pos + 4 > dns.len() {
        return None;
    }
    Some(u16::from_be_bytes([dns[pos], dns[pos + 1]]))
}

/// Extracts the first queried domain name (QTYPE=A) from a raw DNS query payload.
pub fn parse_dns_query_a(dns: &[u8]) -> Option<(String, usize)> {
    if dns.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([dns[2], dns[3]]);
    if (flags & 0x8000) != 0 {
        return None; // response, not query
    }
    let qdcount = u16::from_be_bytes([dns[4], dns[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut name = String::new();
    while pos < dns.len() {
        let len = dns[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || pos + len > dns.len() {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(&dns[pos..pos + len]));
        pos += len;
    }
    if pos + 4 > dns.len() || name.is_empty() {
        return None;
    }
    let qtype = u16::from_be_bytes([dns[pos], dns[pos + 1]]);
    let qclass = u16::from_be_bytes([dns[pos + 2], dns[pos + 3]]);
    if qtype != 1 || qclass != 1 {
        return None; // only synthesize A/IN for Fake-IP
    }
    Some((name.to_ascii_lowercase(), pos + 4))
}

/// Builds a complete IPv4+UDP+DNS A-record response packet answering `query_pkt` with `fake_ip`.
pub fn build_fake_ip_dns_reply(query_pkt: &[u8], fake_ip: Ipv4Addr) -> Option<Vec<u8>> {
    let meta = parse_ipv4_packet(query_pkt)?;
    if meta.proto != PROTO_UDP {
        return None;
    }
    let dns_req = &query_pkt[meta.payload_offset..meta.total_len];
    let (_qname, q_end) = parse_dns_query_a(dns_req)?;

    // Synthesize DNS payload: Header (12) + Question (q_end - 12) + Answer RR (16 bytes)
    let mut dns_resp = Vec::with_capacity(q_end + 16);
    dns_resp.extend_from_slice(&dns_req[0..2]); // Transaction ID
    // Flags: QR=1, Opcode=0, AA=0, TC=0, RD=req.RD, RA=1, RCODE=0
    let rd = dns_req[2] & 0x01;
    dns_resp.push(0x81 | rd);
    dns_resp.push(0x80);
    dns_resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    dns_resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
    dns_resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    dns_resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    dns_resp.extend_from_slice(&dns_req[12..q_end]); // Question section

    // Answer RR: pointer to offset 12 (0xC00C), TYPE=A(1), CLASS=IN(1), TTL=1s, RDLENGTH=4, IP
    dns_resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
    dns_resp.extend_from_slice(&1u32.to_be_bytes()); // short 1s TTL for Fake-IP
    dns_resp.extend_from_slice(&4u16.to_be_bytes());
    dns_resp.extend_from_slice(&fake_ip.octets());

    // Wrap in IPv4 + UDP (swapping src/dst from the query)
    Some(build_ipv4_udp_packet(
        meta.dst_ip,
        meta.src_ip,
        meta.dst_port,
        meta.src_port,
        &dns_resp,
    ))
}

/// Builds a complete IPv4+UDP packet with valid IPv4 and UDP checksums.
pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len as usize];

    // IPv4 header
    pkt[0] = 0x45; // v4, IHL=5 (20 bytes)
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = PROTO_UDP;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());

    // UDP header
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);

    recalc_ipv4_checksums(&mut pkt);
    pkt
}

#[cfg(test)]
mod tests {
    use super::*;
    use pb_core::dns::MultiDomainDnsCache;

    #[test]
    fn test_nat_rewrite_and_checksums() {
        let mut pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(8, 8, 8, 8),
            54321,
            53,
            b"hello",
        );
        let m1 = parse_ipv4_packet(&pkt).unwrap();
        assert_eq!(m1.src_port, 54321);
        assert_eq!(m1.dst_port, 53);

        assert!(rewrite_ipv4_nat(
            &mut pkt,
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(192, 168, 1, 10),
            54321,
            34011
        ));
        let m2 = parse_ipv4_packet(&pkt).unwrap();
        assert_eq!(m2.src_ip, Ipv4Addr::new(8, 8, 8, 8));
        assert_eq!(m2.dst_ip, Ipv4Addr::new(192, 168, 1, 10));
        assert_eq!(m2.dst_port, 34011);
        // Verify IPv4 header checksum validates to 0
        assert_eq!(finalize_checksum(checksum_acc(0, &pkt[..20])), 0);
    }

    #[test]
    fn test_fake_ip_dns_reply_roundtrip() {
        // Build a minimal DNS query for "api.claude.ai"
        let mut dns_q = vec![
            0x12, 0x34, // ID
            0x01, 0x00, // Standard query, RD=1
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        dns_q.extend_from_slice(&[3]);
        dns_q.extend_from_slice(b"api");
        dns_q.extend_from_slice(&[6]);
        dns_q.extend_from_slice(b"claude");
        dns_q.extend_from_slice(&[2]);
        dns_q.extend_from_slice(b"ai");
        dns_q.extend_from_slice(&[0, 0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN

        let q_pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            40000,
            53,
            &dns_q,
        );
        let fake_ip = Ipv4Addr::new(198, 18, 0, 42);
        let reply_pkt = build_fake_ip_dns_reply(&q_pkt, fake_ip).expect("synthesize reply");
        let rm = parse_ipv4_packet(&reply_pkt).unwrap();
        assert_eq!(rm.src_ip, Ipv4Addr::new(1, 1, 1, 1));
        assert_eq!(rm.dst_ip, Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(rm.src_port, 53);
        assert_eq!(rm.dst_port, 40000);

        // Verify the synthesized DNS response parses cleanly with pb-core's DNS snooper!
        let cache = MultiDomainDnsCache::default();
        let stored = cache.snoop_dns_response(&reply_pkt[rm.payload_offset..rm.total_len]);
        assert_eq!(stored, 1);
        assert_eq!(
            cache.lookup_latest(std::net::IpAddr::V4(fake_ip)).as_deref(),
            Some("api.claude.ai")
        );
    }
}
