use crate::config::{Rule, RuleAction, RuleProtocol};
use ipnet::IpNet;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone)]
pub struct MatchDecision {
    pub action: RuleAction,
    pub proxy_config_id: u32,
    pub rule_id: u32,
    pub rule_name: String,
    pub localhost_via_proxy: bool,
}

#[derive(Debug, Clone)]
pub struct DomainMatcher {
    match_all: bool,
    exact: HashSet<String>,
    suffix: HashSet<String>,
    wildcards: Vec<String>,
}

impl DomainMatcher {
    pub fn compile(list: &str) -> Option<Self> {
        let trimmed = list.trim();
        if trimmed.is_empty() || trimmed == "*" {
            return None;
        }
        let mut match_all = false;
        let mut exact = HashSet::new();
        let mut suffix = HashSet::new();
        let mut wildcards = Vec::new();

        for raw in trimmed.split(|c| c == ';' || c == ',') {
            let t = raw.trim().to_ascii_lowercase();
            if t.is_empty() {
                continue;
            }
            if t == "*" {
                match_all = true;
                continue;
            }
            if let Some(rest) = t.strip_prefix("*.") {
                if !rest.is_empty() && !rest.contains('*') && !rest.contains('?') {
                    suffix.insert(rest.to_string());
                } else {
                    wildcards.push(t);
                }
            } else if !t.contains('*') && !t.contains('?') {
                exact.insert(t);
            } else {
                wildcards.push(t);
            }
        }

        Some(Self {
            match_all,
            exact,
            suffix,
            wildcards,
        })
    }

    pub fn is_match(&self, domain: &str) -> bool {
        if self.match_all {
            return true;
        }
        let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty() {
            return false;
        }
        if self.exact.contains(&clean) || self.suffix.contains(&clean) {
            return true;
        }
        if !self.suffix.is_empty() {
            let mut rest = clean.as_str();
            while let Some(dot) = rest.find('.') {
                rest = &rest[dot + 1..];
                if rest.is_empty() {
                    break;
                }
                if self.suffix.contains(rest) {
                    return true;
                }
            }
        }
        for wc in &self.wildcards {
            if glob_match(wc, &clean) {
                return true;
            }
        }
        false
    }

    pub fn entry_count(&self) -> usize {
        self.exact.len() + self.suffix.len() + self.wildcards.len()
    }
}

#[derive(Debug, Clone)]
enum IpPattern {
    Exact(IpAddr),
    Net(IpNet),
    RangeV4(u32, u32),
    WildcardV4([Option<u8>; 4]),
}

#[derive(Debug, Clone)]
struct IpMatcher {
    patterns: Vec<IpPattern>,
}

impl IpMatcher {
    fn compile(list: &str) -> Option<Self> {
        let trimmed = list.trim();
        if trimmed.is_empty() || trimmed == "*" {
            return None;
        }
        let mut patterns = Vec::new();
        for raw in trimmed.split(|c| c == ';' || c == ',') {
            let t = raw.trim();
            if t.is_empty() {
                continue;
            }
            if t == "*" {
                return None;
            }
            if let Ok(net) = t.parse::<IpNet>() {
                patterns.push(IpPattern::Net(net));
            } else if let Ok(ip) = t.parse::<IpAddr>() {
                patterns.push(IpPattern::Exact(ip));
            } else if let Some((a, b)) = t.split_once('-') {
                if let (Ok(start), Ok(end)) = (a.trim().parse::<Ipv4Addr>(), b.trim().parse::<Ipv4Addr>()) {
                    let s = u32::from(start);
                    let e = u32::from(end);
                    if s <= e {
                        patterns.push(IpPattern::RangeV4(s, e));
                    }
                }
            } else if t.contains('*') {
                let parts: Vec<&str> = t.split('.').collect();
                if parts.len() == 4 {
                    let mut octs = [None; 4];
                    let mut ok = true;
                    for (i, p) in parts.iter().enumerate() {
                        if *p == "*" {
                            octs[i] = None;
                        } else if let Ok(v) = p.parse::<u8>() {
                            octs[i] = Some(v);
                        } else {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        patterns.push(IpPattern::WildcardV4(octs));
                    }
                }
            }
        }
        if patterns.is_empty() {
            None
        } else {
            Some(Self { patterns })
        }
    }

    fn is_match(&self, ip: IpAddr) -> bool {
        let ip = crate::dns::canonicalize_ip(ip);
        for p in &self.patterns {
            match p {
                IpPattern::Exact(target) if *target == ip => return true,
                IpPattern::Net(net) if net.contains(&ip) => return true,
                IpPattern::RangeV4(lo, hi) => {
                    if let IpAddr::V4(v4) = ip {
                        let n = u32::from(v4);
                        if n >= *lo && n <= *hi {
                            return true;
                        }
                    }
                }
                IpPattern::WildcardV4(octs) => {
                    if let IpAddr::V4(v4) = ip {
                        let b = v4.octets();
                        if (0..4).all(|i| octs[i].map(|v| v == b[i]).unwrap_or(true)) {
                            return true;
                        }
                    }
                }
                _ => {}
            }
        }
        false
    }
}

#[derive(Debug, Clone)]
struct PortMatcher {
    ranges: Vec<(u16, u16)>,
}

impl PortMatcher {
    fn compile(list: &str) -> Option<Self> {
        let trimmed = list.trim();
        if trimmed.is_empty() || trimmed == "*" {
            return None;
        }
        let mut ranges = Vec::new();
        for raw in trimmed.split(|c| c == ';' || c == ',') {
            let t = raw.trim();
            if t.is_empty() {
                continue;
            }
            if t == "*" {
                return None;
            }
            if let Some((a, b)) = t.split_once('-') {
                if let (Ok(lo), Ok(hi)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                    if lo <= hi {
                        ranges.push((lo, hi));
                    }
                }
            } else if let Ok(p) = t.parse::<u16>() {
                ranges.push((p, p));
            }
        }
        if ranges.is_empty() {
            None
        } else {
            Some(Self { ranges })
        }
    }

    fn is_match(&self, port: u16) -> bool {
        self.ranges.iter().any(|&(lo, hi)| port >= lo && port <= hi)
    }
}

#[derive(Debug, Clone)]
struct ProcessMatcher {
    patterns: Vec<(String, bool)>, // (lowercased pattern, is_full_path)
}

impl ProcessMatcher {
    fn compile(list: &str) -> Option<Self> {
        let trimmed = list.trim();
        if trimmed.is_empty() || trimmed == "*" || trimmed.eq_ignore_ascii_case("ANY") {
            return None;
        }
        let mut patterns = Vec::new();
        for raw in trimmed.split(|c| c == ';' || c == ',') {
            let t = raw.trim().trim_matches('"').trim();
            if t.is_empty() {
                continue;
            }
            if t == "*" || t.eq_ignore_ascii_case("ANY") {
                return None;
            }
            let is_path = t.contains('/') || t.contains('\\');
            patterns.push((t.to_ascii_lowercase(), is_path));
        }
        if patterns.is_empty() {
            None
        } else {
            Some(Self { patterns })
        }
    }

    fn is_match(&self, process_path: &str) -> bool {
        let lower_full = process_path.to_ascii_lowercase();
        let filename = lower_full
            .rsplit(|c| c == '\\' || c == '/')
            .next()
            .unwrap_or(&lower_full);

        for (pat, is_path) in &self.patterns {
            let target = if *is_path { lower_full.as_str() } else { filename };
            if pat.contains('*') || pat.contains('?') {
                if glob_match(pat, target) {
                    return true;
                }
            } else if pat == target {
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Clone)]
struct CompiledRule {
    id: u32,
    name: String,
    enabled: bool,
    protocol: RuleProtocol,
    action: RuleAction,
    proxy_config_id: u32,
    localhost_via_proxy: bool,
    process: Option<ProcessMatcher>,
    ip: Option<IpMatcher>,
    domain: Option<DomainMatcher>,
    port: Option<PortMatcher>,
}

impl CompiledRule {
    fn compile(r: &Rule) -> Self {
        Self {
            id: r.id,
            name: r.name.clone(),
            enabled: r.enabled,
            protocol: r.protocol,
            action: r.action,
            proxy_config_id: r.proxy_config_id,
            localhost_via_proxy: r.localhost_via_proxy,
            process: ProcessMatcher::compile(&r.process_names),
            ip: IpMatcher::compile(&r.target_hosts),
            domain: DomainMatcher::compile(&r.target_domains),
            port: PortMatcher::compile(&r.target_ports),
        }
    }

    fn is_catch_all(&self) -> bool {
        self.process.is_none() && self.ip.is_none() && self.domain.is_none() && self.port.is_none()
    }

    fn host_matches(&self, dest_ip: Option<IpAddr>, domains: &[String]) -> bool {
        match (&self.ip, &self.domain) {
            (None, None) => true,
            (Some(ipm), None) => dest_ip.map(|ip| ipm.is_match(ip)).unwrap_or(false),
            (None, Some(dm)) => domains.iter().any(|d| dm.is_match(d)),
            (Some(ipm), Some(dm)) => {
                dest_ip.map(|ip| ipm.is_match(ip)).unwrap_or(false)
                    || domains.iter().any(|d| dm.is_match(d))
            }
        }
    }
}

/// Pre-compiled, lock-free-readable rule engine for O(L) domain matching across thousands of rules.
#[derive(Debug, Clone)]
pub struct RuleEngine {
    rules: Vec<CompiledRule>,
    has_domain_rules: bool,
}

impl RuleEngine {
    pub fn compile(rules: &[Rule]) -> Self {
        let compiled: Vec<CompiledRule> = rules.iter().map(CompiledRule::compile).collect();
        let has_domain_rules = compiled.iter().any(|r| r.enabled && r.domain.is_some());
        Self {
            rules: compiled,
            has_domain_rules,
        }
    }

    pub fn has_domain_rules(&self) -> bool {
        self.has_domain_rules
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn total_compiled_domains(&self) -> usize {
        self.rules
            .iter()
            .filter_map(|r| r.domain.as_ref())
            .map(DomainMatcher::entry_count)
            .sum()
    }

    /// Evaluates a connection against all enabled rules in order.
    /// `domains` can contain multiple candidate hostnames (from Multi-Domain DNS cache, Fake-IP, or TLS SNI).
    pub fn evaluate(
        &self,
        process_name: Option<&str>,
        dest_ip: Option<IpAddr>,
        domains: &[String],
        dest_port: u16,
        is_udp: bool,
    ) -> MatchDecision {
        let mut catch_all: Option<&CompiledRule> = None;

        for rule in &self.rules {
            if !rule.enabled {
                continue;
            }
            match rule.protocol {
                RuleProtocol::Tcp if is_udp => continue,
                RuleProtocol::Udp if !is_udp => continue,
                _ => {}
            }

            if rule.is_catch_all() {
                if catch_all.is_none() {
                    catch_all = Some(rule);
                }
                continue;
            }

            if let Some(pm) = &rule.process {
                match process_name {
                    Some(p) if pm.is_match(p) => {}
                    _ => continue,
                }
            }

            if let Some(port_m) = &rule.port {
                if !port_m.is_match(dest_port) {
                    continue;
                }
            }

            if !rule.host_matches(dest_ip, domains) {
                continue;
            }

            return MatchDecision {
                action: rule.action,
                proxy_config_id: rule.proxy_config_id,
                rule_id: rule.id,
                rule_name: rule.name.clone(),
                localhost_via_proxy: rule.localhost_via_proxy,
            };
        }

        if let Some(rule) = catch_all {
            return MatchDecision {
                action: rule.action,
                proxy_config_id: rule.proxy_config_id,
                rule_id: rule.id,
                rule_name: rule.name.clone(),
                localhost_via_proxy: rule.localhost_via_proxy,
            };
        }

        MatchDecision {
            action: RuleAction::Direct,
            proxy_config_id: 0,
            rule_id: 0,
            rule_name: "Implicit Default".into(),
            localhost_via_proxy: false,
        }
    }
}

pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let s: Vec<char> = text.chars().collect();
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);

    while si < s.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = si;
            pi += 1;
        } else if let Some(st) = star_idx {
            pi = st + 1;
            match_idx += 1;
            si = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::load_profile_file;
    use std::path::Path;

    #[test]
    fn test_domain_matcher_suffix_exact_wildcard() {
        let m = DomainMatcher::compile("*.openai.com; chatgpt.com; *.google.*").unwrap();
        assert!(m.is_match("openai.com")); // apex covered by *.openai.com
        assert!(m.is_match("api.openai.com"));
        assert!(m.is_match("a.b.openai.com."));
        assert!(m.is_match("chatgpt.com"));
        assert!(!m.is_match("sub.chatgpt.com")); // exact only
        assert!(m.is_match("www.google.co.jp"));
        assert!(!m.is_match("example.org"));
    }

    #[test]
    fn test_load_real_merged_proxy_rules_ppx() {
        let ppx_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../proxy-rules.ppx");
        if !ppx_path.exists() {
            return;
        }
        let profile = load_profile_file(&ppx_path).expect("parse proxy-rules.ppx");
        assert!(!profile.proxies.is_empty());
        assert!(profile.rules.len() >= 10);

        let engine = RuleEngine::compile(&profile.rules);
        assert!(engine.total_compiled_domains() > 4000);

        // AI domain -> Proxy
        let d1 = engine.evaluate(
            Some("curl.exe"),
            None,
            &["api.anthropic.com".into()],
            443,
            false,
        );
        assert_eq!(d1.action, RuleAction::Proxy);
        assert_eq!(d1.rule_name, "AI & LLM");

        // Direct app -> Direct even for proxy domain
        let d2 = engine.evaluate(
            Some("C:\\Program Files\\verge-mihomo.exe"),
            None,
            &["api.openai.com".into()],
            443,
            false,
        );
        assert_eq!(d2.action, RuleAction::Direct);

        // Proxy app -> Proxy even for unknown domain
        let d3 = engine.evaluate(
            Some("antigravity.exe"),
            None,
            &["internal.example.net".into()],
            443,
            false,
        );
        assert_eq!(d3.action, RuleAction::Proxy);

        // Unknown domain + normal app -> Default Direct
        let d4 = engine.evaluate(
            Some("curl.exe"),
            None,
            &["example-china-site.cn".into()],
            443,
            false,
        );
        assert_eq!(d4.action, RuleAction::Direct);
    }

    #[test]
    fn test_ip_matcher_ipv4_mapped_ipv6() {
        let m = IpMatcher::compile("10.0.0.0/8; 192.168.1.*").unwrap();
        let mapped = IpAddr::V6(Ipv4Addr::new(192, 168, 1, 42).to_ipv6_mapped());
        assert!(m.is_match(mapped));
        let other = IpAddr::V6(Ipv4Addr::new(8, 8, 8, 8).to_ipv6_mapped());
        assert!(!m.is_match(other));
    }
}
