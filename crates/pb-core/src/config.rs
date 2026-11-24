use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ProxyType {
    Socks5,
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
}

fn default_true() -> bool {
    true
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    #[serde(default)]
    pub proxies: Vec<ProxyConfig>,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub default_proxy_id: u32,
    #[serde(default = "default_true")]
    pub dns_via_proxy: bool,
    #[serde(default = "default_true")]
    pub traffic_logging: bool,
    #[serde(default)]
    pub capture_mode: CaptureMode,
}

impl Default for Profile {
    fn default() -> Self {
        Self {
            proxies: Vec::new(),
            rules: Vec::new(),
            default_proxy_id: 0,
            dns_via_proxy: true,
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
}
