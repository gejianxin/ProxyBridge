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

impl Profile {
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
