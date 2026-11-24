use parking_lot::RwLock;
use std::collections::HashMap;
use std::net::Ipv4Addr;

/// RFC 2544 benchmarking range (198.18.0.0/15) used for TUN-mode Fake-IP DNS resolution.
/// Gives every queried domain a unique virtual IP so domain routing is 100% deterministic.
pub const FAKE_IP_BASE: u32 = 0xC612_0001; // 198.18.0.1
pub const FAKE_IP_COUNT: u32 = 131_070;    // 198.18.0.1 .. 198.19.255.254

#[derive(Debug)]
struct PoolState {
    next_offset: u32,
    domain_to_ip: HashMap<String, Ipv4Addr>,
    ip_to_domain: HashMap<Ipv4Addr, String>,
}

#[derive(Debug)]
pub struct FakeIpPool {
    inner: RwLock<PoolState>,
}

impl Default for FakeIpPool {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeIpPool {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(PoolState {
                next_offset: 0,
                domain_to_ip: HashMap::with_capacity(4096),
                ip_to_domain: HashMap::with_capacity(4096),
            }),
        }
    }

    pub fn is_fake_ip(ip: Ipv4Addr) -> bool {
        let n = u32::from(ip);
        (n & 0xFFFE_0000) == 0xC612_0000
    }

    /// Allocates or retrieves the Fake-IP assigned to `domain`.
    pub fn allocate(&self, domain: &str) -> Ipv4Addr {
        let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        {
            let state = self.inner.read();
            if let Some(&ip) = state.domain_to_ip.get(&clean) {
                return ip;
            }
        }
        let mut state = self.inner.write();
        if let Some(&ip) = state.domain_to_ip.get(&clean) {
            return ip;
        }
        let ip = Ipv4Addr::from(FAKE_IP_BASE + state.next_offset);
        state.next_offset = (state.next_offset + 1) % FAKE_IP_COUNT;

        // Evict old domain if ring wrapped around
        if let Some(old_dom) = state.ip_to_domain.insert(ip, clean.clone()) {
            state.domain_to_ip.remove(&old_dom);
        }
        state.domain_to_ip.insert(clean, ip);
        ip
    }

    pub fn lookup_domain(&self, ip: Ipv4Addr) -> Option<String> {
        self.inner.read().ip_to_domain.get(&ip).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fake_ip_roundtrip() {
        let pool = FakeIpPool::new();
        let ip1 = pool.allocate("api.claude.ai");
        let ip2 = pool.allocate("api.openai.com");
        assert!(FakeIpPool::is_fake_ip(ip1));
        assert!(FakeIpPool::is_fake_ip(ip2));
        assert_ne!(ip1, ip2);
        assert_eq!(pool.allocate("API.CLAUDE.AI."), ip1);
        assert_eq!(pool.lookup_domain(ip1).as_deref(), Some("api.claude.ai"));
    }
}
