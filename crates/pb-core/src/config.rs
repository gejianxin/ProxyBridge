use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ProxyType {
    Socks5,
    Socks4,
    Http,
}

impl Default for ProxyType {
    fn default() -> Self {
        Self::Socks5
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub id: u32,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub proxy_type: ProxyType,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default = "default_true")]
    pub send_domain_to_proxy: bool,
    /// Optional custom User-Agent header for HTTP/HTTPS CONNECT proxies (Proxifier v4 parity)
    #[serde(default)]
    pub custom_user_agent: String,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainType {
    /// Multi-hop tunnel: Proxy 1 -> Proxy 2 -> ... -> Target
    Simple,
    /// Failover: try Proxy 1; if unreachable/failed, fall back to Proxy 2, etc.
    Redundancy,
    /// Round-robin across healthy proxies with automatic failover
    LoadBalancing,
}

impl Default for ChainType {
    fn default() -> Self {
        Self::Simple
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyChain {
    pub id: u32,
    pub name: String,
    #[serde(default)]
    pub chain_type: ChainType,
    pub proxy_ids: Vec<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RuleProtocol {
    Tcp,
    Udp,
    Both,
}

impl Default for RuleProtocol {
    fn default() -> Self {
        Self::Both
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RuleAction {
    Proxy,
    Direct,
    Block,
}

impl Default for RuleAction {
    fn default() -> Self {
        Self::Direct
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    #[serde(default)]
    pub id: u32,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_star")]
    pub process_names: String,
    #[serde(default = "default_star")]
    pub target_hosts: String,
    #[serde(default = "default_star")]
    pub target_domains: String,
    #[serde(default = "default_star")]
    pub target_ports: String,
    #[serde(default)]
    pub protocol: RuleProtocol,
    #[serde(default)]
    pub action: RuleAction,
    /// References either a `ProxyConfig.id` or a `ProxyChain.id` (0 = default proxy)
    #[serde(default)]
    pub proxy_config_id: u32,
    #[serde(default)]
    pub localhost_via_proxy: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_star() -> String {
    "*".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CaptureMode {
    /// Automatically pick best available backend (Transparent first, fallback to TUN)
    Auto,
    /// Native OS transparent process interception (WinDivert / eBPF / NetworkExtension)
    Transparent,
    /// Virtual TUN interface + Fake-IP DNS (Wintun / /dev/net/tun / utun)
    Tun,
}

impl Default for CaptureMode {
    fn default() -> Self {
        Self::Auto
    }
}

/// Resolution result for a rule's `proxy_config_id` (either a single proxy or a chain).
#[derive(Debug, Clone)]
pub enum ProxyTarget<'a> {
    Single(&'a ProxyConfig),
    Chain(&'a ProxyChain),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    #[serde(default)]
    pub proxies: Vec<ProxyConfig>,
    #[serde(default)]
    pub chains: Vec<ProxyChain>,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub default_proxy_id: u32,
    #[serde(default = "default_true")]
    pub dns_via_proxy: bool,
    /// DNS & IP Leak Prevention Mode (Proxifier 4.11+ parity):
    /// strictly drops connections if proxy is unavailable instead of falling back to Direct.
    #[serde(default)]
    pub leak_prevention: bool,
    /// Block non-A/AAAA DNS queries (HTTPS/SVCB/TXT/SRV) to prevent DNS metadata leaks.
    #[serde(default)]
    pub block_non_a_aaaa_dns: bool,
    /// Optional remote URL for one-click Profile Auto-Update (Proxifier 4.14+ parity).
    #[serde(default)]
    pub update_url: String,
    #[serde(default = "default_true")]
    pub traffic_logging: bool,
    #[serde(default)]
    pub capture_mode: CaptureMode,
}

impl Default for Profile {
    fn default() -> Self {
        Self {
            proxies: Vec::new(),
            chains: Vec::new(),
            rules: Vec::new(),
            default_proxy_id: 0,
            dns_via_proxy: true,
            leak_prevention: false,
            block_non_a_aaaa_dns: false,
            update_url: String::new(),
            traffic_logging: true,
            capture_mode: CaptureMode::Auto,
        }
    }
}

/// Parsed result from a pasted proxy URL such as `socks5://user:pass@127.0.0.1:7898`
/// or a bare `host:port`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedProxyUrl {
    pub proxy_type: ProxyType,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

impl ProxyConfig {
    /// Parses `socks5://[user:pass@]host:port`, `socks5h://...`, `socks4://...`, `http://...`,
    /// or a bare `host:port` (using `default_type`). Pure text parsing — performs no network/DNS I/O.
    pub fn parse_url(input: &str, default_type: ProxyType) -> Option<ParsedProxyUrl> {
        const MAX_LEN: usize = 2048;
        let trimmed = input.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_LEN
            || trimmed.bytes().any(|b| b.is_ascii_control() || b == b' ')
        {
            return None;
        }

        let (proxy_type, rest) = if let Some((scheme, after)) = trimmed.split_once("://") {
            let pt = match scheme.to_ascii_lowercase().as_str() {
                "socks5" | "socks5h" => ProxyType::Socks5,
                "socks4" | "socks4a" => ProxyType::Socks4,
                "http" => ProxyType::Http,
                _ => return None,
            };
            (pt, after)
        } else {
            (default_type, trimmed)
        };

        // Strip optional trailing "/" only; reject paths, query strings, and fragments.
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.is_empty()
            || authority.contains('/')
            || authority.contains('?')
            || authority.contains('#')
        {
            return None;
        }

        let (username, password, hostport) = if let Some((userinfo, hp)) = authority.rsplit_once('@')
        {
            if let Some((u, p)) = userinfo.split_once(':') {
                (u.to_string(), p.to_string(), hp)
            } else {
                (userinfo.to_string(), String::new(), hp)
            }
        } else {
            (String::new(), String::new(), authority)
        };

        let (host, port_str) = if let Some(after_open) = hostport.strip_prefix('[') {
            let (v6, after_close) = after_open.split_once(']')?;
            let port_s = after_close.strip_prefix(':')?;
            (v6, port_s)
        } else {
            let (h, p) = hostport.rsplit_once(':')?;
            if h.contains(':') {
                return None; // unbracketed IPv6
            }
            (h, p)
        };

        if host.is_empty() {
            return None;
        }
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }

        Some(ParsedProxyUrl {
            proxy_type,
            host: host.to_string(),
            port,
            username,
            password,
        })
    }
}

impl Profile {
    /// Returns `(rules_referencing, chains_referencing, is_default_proxy)` for `proxy_id`.
    /// Used to warn before deleting a proxy that rules or chains still depend on.
    pub fn proxy_usage_counts(&self, proxy_id: u32) -> (usize, usize, bool) {
        let rules_using = self
            .rules
            .iter()
            .filter(|r| r.action == RuleAction::Proxy && r.proxy_config_id == proxy_id)
            .count();
        let chains_using = self
            .chains
            .iter()
            .filter(|c| c.proxy_ids.contains(&proxy_id))
            .count();
        let is_default = self.default_proxy_id == proxy_id;
        (rules_using, chains_using, is_default)
    }

    pub fn find_proxy(&self, id: u32) -> Option<&ProxyConfig> {
        if id != 0 {
            if let Some(p) = self.proxies.iter().find(|p| p.id == id) {
                return Some(p);
            }
        }
        if self.default_proxy_id != 0 {
            if let Some(p) = self.proxies.iter().find(|p| p.id == self.default_proxy_id) {
                return Some(p);
            }
        }
        self.proxies.first()
    }

    /// Resolves `id` to either a `ProxyChain` or a single `ProxyConfig`.
    pub fn resolve_proxy_target(&self, id: u32) -> Option<ProxyTarget<'_>> {
        if id != 0 {
            if let Some(c) = self.chains.iter().find(|c| c.id == id) {
                return Some(ProxyTarget::Chain(c));
            }
            if let Some(p) = self.proxies.iter().find(|p| p.id == id) {
                return Some(ProxyTarget::Single(p));
            }
        }
        if self.default_proxy_id != 0 {
            if let Some(c) = self.chains.iter().find(|c| c.id == self.default_proxy_id) {
                return Some(ProxyTarget::Chain(c));
            }
            if let Some(p) = self.proxies.iter().find(|p| p.id == self.default_proxy_id) {
                return Some(ProxyTarget::Single(p));
            }
        }
        self.proxies.first().map(ProxyTarget::Single)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_proxy_url() {
        let p = ProxyConfig::parse_url("socks5://alice:s3cr3t@127.0.0.1:1080", ProxyType::Http)
            .unwrap();
        assert_eq!(p.proxy_type, ProxyType::Socks5);
        assert_eq!(p.host, "127.0.0.1");
        assert_eq!(p.port, 1080);
        assert_eq!(p.username, "alice");
        assert_eq!(p.password, "s3cr3t");

        let p2 = ProxyConfig::parse_url("http://[::1]:8080/", ProxyType::Socks5).unwrap();
        assert_eq!(p2.proxy_type, ProxyType::Http);
        assert_eq!(p2.host, "::1");
        assert_eq!(p2.port, 8080);

        let p3 = ProxyConfig::parse_url("127.0.0.1:7898", ProxyType::Socks5).unwrap();
        assert_eq!(p3.proxy_type, ProxyType::Socks5);
        assert_eq!(p3.host, "127.0.0.1");
        assert_eq!(p3.port, 7898);

        assert!(ProxyConfig::parse_url("https://example.com:443", ProxyType::Socks5).is_none());
        assert!(ProxyConfig::parse_url("socks5://host:0", ProxyType::Socks5).is_none());
        assert!(ProxyConfig::parse_url("socks5://host:1080\r\n", ProxyType::Socks5).is_some()); // trimmed
        assert!(ProxyConfig::parse_url("socks5://ho st:1080", ProxyType::Socks5).is_none());
        assert!(ProxyConfig::parse_url("socks5://host:1080/path", ProxyType::Socks5).is_none());
    }

    #[test]
    fn test_proxy_usage_counts() {
        let mut prof = Profile::default();
        prof.default_proxy_id = 100;
        prof.rules.push(Rule {
            id: 1,
            name: "r1".into(),
            process_names: "*".into(),
            target_hosts: "*".into(),
            target_domains: "*.example.com".into(),
            target_ports: "*".into(),
            protocol: RuleProtocol::Both,
            action: RuleAction::Proxy,
            proxy_config_id: 100,
            localhost_via_proxy: false,
            enabled: true,
        });
        prof.chains.push(ProxyChain {
            id: 200,
            name: "c1".into(),
            chain_type: ChainType::Simple,
            proxy_ids: vec![100, 101],
        });
        assert_eq!(prof.proxy_usage_counts(100), (1, 1, true));
        assert_eq!(prof.proxy_usage_counts(101), (0, 1, false));
        assert_eq!(prof.proxy_usage_counts(999), (0, 0, false));
    }
}
