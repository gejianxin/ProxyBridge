use parking_lot::RwLock;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

pub const DEFAULT_DNS_TTL: Duration = Duration::from_secs(300);
pub const MAX_DOMAINS_PER_IP: usize = 8;

#[derive(Debug, Clone)]
struct DnsEntry {
    domains: VecDeque<String>, // back = most recent
    expires_at: Instant,
}

/// Thread-safe multi-domain DNS snoop cache (IP -> up to 8 domains).
/// Prevents CDN shared-IP overwrites where multiple hostnames resolve to the same edge IP.
#[derive(Debug)]
pub struct MultiDomainDnsCache {
    inner: RwLock<HashMap<IpAddr, DnsEntry>>,
    ttl: Duration,
}

impl Default for MultiDomainDnsCache {
    fn default() -> Self {
        Self::new(DEFAULT_DNS_TTL)
    }
}

/// Canonicalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to their IPv4 form
/// so dual-stack connections reliably match snooped IPv4 DNS entries.
pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Validates that a hostname extracted from untrusted DNS/SNI data is safe to forward
/// to upstream SOCKS5/HTTP CONNECT proxies (rejects CRLF, spaces, control chars, and IP literals).
pub fn is_safe_hostname(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    if name.parse::<IpAddr>().is_ok() {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

impl MultiDomainDnsCache {
    pub fn new(ttl: Duration) -> Self {
        Self {
            inner: RwLock::new(HashMap::with_capacity(1024)),
            ttl,
        }
    }

    pub fn store(&self, ip: IpAddr, domain: &str) {
        let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if !is_safe_hostname(&clean) {
            return;
        }
        let key = canonicalize_ip(ip);
        let now = Instant::now();
        let mut map = self.inner.write();
        let entry = map.entry(key).or_insert_with(|| DnsEntry {
            domains: VecDeque::with_capacity(MAX_DOMAINS_PER_IP),
            expires_at: now + self.ttl,
        });
        if entry.expires_at <= now {
            entry.domains.clear();
        }
        if let Some(pos) = entry.domains.iter().position(|d| d == &clean) {
            entry.domains.remove(pos);
        } else if entry.domains.len() >= MAX_DOMAINS_PER_IP {
            entry.domains.pop_front();
        }
        entry.domains.push_back(clean);
        entry.expires_at = now + self.ttl;
    }

    /// Returns the most recently resolved hostname for `ip` (for SOCKS5 ATYP_DOMAIN).
    pub fn lookup_latest(&self, ip: IpAddr) -> Option<String> {
        let key = canonicalize_ip(ip);
        let now = Instant::now();
        let map = self.inner.read();
        let entry = map.get(&key)?;
        if entry.expires_at <= now {
            return None;
        }
        entry.domains.back().cloned()
    }

    /// Returns all non-expired hostnames for `ip` (most recent first) for rule evaluation.
    pub fn lookup_all(&self, ip: IpAddr) -> Vec<String> {
        let key = canonicalize_ip(ip);
        let now = Instant::now();
        let map = self.inner.read();
        match map.get(&key) {
            Some(entry) if entry.expires_at > now => entry.domains.iter().rev().cloned().collect(),
            _ => Vec::new(),
        }
    }

    pub fn prune_expired(&self) {
        let now = Instant::now();
        self.inner.write().retain(|_, e| e.expires_at > now);
    }

    /// Snoops a raw UDP DNS response packet (starting at the 12-byte DNS header)
    /// and stores all A (IPv4) and AAAA (IPv6) answers mapped to the queried hostname.
    pub fn snoop_dns_response(&self, payload: &[u8]) -> usize {
        if payload.len() < 12 {
            return 0;
        }
        let flags = u16::from_be_bytes([payload[2], payload[3]]);
        if (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
            return 0; // not a NOERROR response
        }
        let qdcount = u16::from_be_bytes([payload[4], payload[5]]) as usize;
        let ancount = u16::from_be_bytes([payload[6], payload[7]]) as usize;
        if qdcount == 0 || ancount == 0 {
            return 0;
        }

        let mut offset = 12usize;
        let Some(qname) = parse_dns_name(payload, &mut offset) else {
            return 0;
        };
        if offset + 4 > payload.len() {
            return 0;
        }
        offset += 4; // QTYPE + QCLASS

        for _ in 1..qdcount {
            if parse_dns_name(payload, &mut offset).is_none() || offset + 4 > payload.len() {
                return 0;
            }
            offset += 4;
        }

        let mut stored = 0usize;
        for _ in 0..ancount {
            if parse_dns_name(payload, &mut offset).is_none() || offset + 10 > payload.len() {
                break;
            }
            let rtype = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
            let rclass = u16::from_be_bytes([payload[offset + 2], payload[offset + 3]]);
            let rdlen = u16::from_be_bytes([payload[offset + 8], payload[offset + 9]]) as usize;
            offset += 10;
            if offset + rdlen > payload.len() {
                break;
            }
            if rclass == 1 && rtype == 1 && rdlen == 4 {
                let ip = IpAddr::V4(Ipv4Addr::new(
                    payload[offset],
                    payload[offset + 1],
                    payload[offset + 2],
                    payload[offset + 3],
                ));
                self.store(ip, &qname);
                stored += 1;
            } else if rclass == 1 && rtype == 28 && rdlen == 16 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&payload[offset..offset + 16]);
                self.store(IpAddr::V6(Ipv6Addr::from(octets)), &qname);
                stored += 1;
            }
            offset += rdlen;
        }
        stored
    }
}

fn parse_dns_name(msg: &[u8], offset: &mut usize) -> Option<String> {
    let mut pos = *offset;
    let mut out = String::new();
    let mut jumped = false;
    let mut jumped_end = 0usize;
    let mut jumps = 0u8;

    while pos < msg.len() {
        let b = msg[pos];
        if b == 0 {
            *offset = if jumped { jumped_end } else { pos + 1 };
            return Some(out);
        }
        if (b & 0xC0) == 0xC0 {
            if pos + 1 >= msg.len() {
                return None;
            }
            if !jumped {
                jumped_end = pos + 2;
                jumped = true;
            }
            pos = (((b & 0x3F) as usize) << 8) | (msg[pos + 1] as usize);
            jumps += 1;
            if jumps > 10 {
                return None;
            }
            continue;
        }
        let len = b as usize;
        pos += 1;
        if pos + len > msg.len() {
            return None;
        }
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(&String::from_utf8_lossy(&msg[pos..pos + len]));
        pos += len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_multi_domain_shared_cdn_ip() {
        let cache = MultiDomainDnsCache::default();
        let ip = IpAddr::V4(Ipv4Addr::new(104, 18, 1, 1));
        cache.store(ip, "api.openai.com");
        cache.store(ip, "some-cdn-site.org");

        assert_eq!(cache.lookup_latest(ip).as_deref(), Some("some-cdn-site.org"));
        let all = cache.lookup_all(ip);
        assert_eq!(all, vec!["some-cdn-site.org", "api.openai.com"]);
    }

    #[test]
    fn test_ipv4_mapped_ipv6_and_hostname_sanitization() {
        let cache = MultiDomainDnsCache::default();
        let v4 = IpAddr::V4(Ipv4Addr::new(104, 18, 2, 3));
        let v6_mapped = IpAddr::V6(Ipv4Addr::new(104, 18, 2, 3).to_ipv6_mapped());

        cache.store(v4, "api.claude.ai.");
        assert_eq!(cache.lookup_latest(v6_mapped).as_deref(), Some("api.claude.ai"));
        assert_eq!(cache.lookup_all(v6_mapped), vec!["api.claude.ai"]);

        // Reject CRLF/header-injection and IP literal hostnames
        cache.store(v4, "evil.com\r\nX-Injected: 1");
        cache.store(v4, "evil.com HTTP/1.1");
        cache.store(v4, "1.2.3.4");
        assert_eq!(cache.lookup_latest(v4).as_deref(), Some("api.claude.ai"));
    }
}
