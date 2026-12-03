use crate::config::{
    ChainType, Profile, ProxyChain, ProxyConfig, ProxyType, Rule, RuleAction, RuleProtocol,
};
use crate::parser::split_hosts_and_domains;
use crate::Result;
use serde_json::Value;

/// Parses ProxyBridge JSON formats (`.pbprofile`, `.json`, PascalCase or camelCase, or bare rule arrays).
pub fn parse_json(input: &str) -> Result<Profile> {
    let val: Value = serde_json::from_str(input)?;
    let mut profile = Profile::default();

    if let Some(arr) = val.as_array() {
        for (idx, item) in arr.iter().enumerate() {
            profile.rules.push(parse_rule_value(item, (idx + 1) as u32));
        }
        return Ok(profile);
    }

    if let Some(obj) = val.as_object() {
        if let Some(v) = get_ci(obj, "DefaultProxyId").and_then(|v| v.as_u64()) {
            profile.default_proxy_id = v as u32;
        }
        if let Some(v) = get_ci(obj, "DnsViaProxy").and_then(|v| v.as_bool()) {
            profile.dns_via_proxy = v;
        }
        if let Some(v) = get_ci(obj, "LeakPrevention")
            .or_else(|| get_ci(obj, "LeakPreventionMode"))
            .and_then(|v| v.as_bool())
        {
            profile.leak_prevention = v;
        }
        if let Some(v) = get_ci(obj, "BlockNonAAAADns")
            .or_else(|| get_ci(obj, "BlockNonATypes"))
            .and_then(|v| v.as_bool())
        {
            profile.block_non_a_aaaa_dns = v;
        }
        if let Some(s) = get_ci(obj, "UpdateUrl").and_then(|v| v.as_str()) {
            profile.update_url = s.trim().to_string();
        }
        if let Some(v) = get_ci(obj, "TrafficLogging")
            .or_else(|| get_ci(obj, "LogEveryConnection"))
            .and_then(|v| v.as_bool())
        {
            profile.traffic_logging = v;
        }

        if let Some(proxies) = get_ci(obj, "ProxyConfigs")
            .or_else(|| get_ci(obj, "Proxies"))
            .and_then(|v| v.as_array())
        {
            for (idx, p) in proxies.iter().enumerate() {
                if let Some(cfg) = parse_proxy_value(p, (idx + 1) as u32) {
                    profile.proxies.push(cfg);
                }
            }
        }

        if let Some(chains) = get_ci(obj, "ProxyChains")
            .or_else(|| get_ci(obj, "Chains"))
            .and_then(|v| v.as_array())
        {
            for (idx, c) in chains.iter().enumerate() {
                if let Some(chain) = parse_chain_value(c, (1000 + idx + 1) as u32) {
                    profile.chains.push(chain);
                }
            }
        }

        if let Some(rules) = get_ci(obj, "ProxyRules")
            .or_else(|| get_ci(obj, "Rules"))
            .and_then(|v| v.as_array())
        {
            for (idx, r) in rules.iter().enumerate() {
                profile.rules.push(parse_rule_value(r, (idx + 1) as u32));
            }
        }
    }

    Ok(profile)
}

pub fn to_json_pretty(profile: &Profile) -> Result<String> {
    Ok(serde_json::to_string_pretty(profile)?)
}

fn get_ci<'a>(map: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a Value> {
    map.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v)
}

fn str_ci(map: &serde_json::Map<String, Value>, keys: &[&str], default: &str) -> String {
    for k in keys {
        if let Some(s) = get_ci(map, k).and_then(|v| v.as_str()) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    default.to_string()
}

fn parse_proxy_value(v: &Value, fallback_id: u32) -> Option<ProxyConfig> {
    let m = v.as_object()?;
    let host = str_ci(m, &["Host", "ProxyIp", "Address"], "");
    let port = get_ci(m, "Port")
        .or_else(|| get_ci(m, "ProxyPort"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u16;
    if host.is_empty() || port == 0 {
        return None;
    }
    let id = get_ci(m, "Id")
        .or_else(|| get_ci(m, "ConfigId"))
        .and_then(|v| v.as_u64())
        .map(|n| n as u32)
        .unwrap_or(fallback_id);
    let ptype = match str_ci(m, &["Type", "ProxyType"], "SOCKS5")
        .to_uppercase()
        .as_str()
    {
        "HTTP" | "HTTPS" => ProxyType::Http,
        "SOCKS4" | "SOCKS4A" => ProxyType::Socks4,
        _ => ProxyType::Socks5,
    };

    Some(ProxyConfig {
        id,
        name: str_ci(m, &["Name"], &format!("Proxy-{}", id)),
        proxy_type: ptype,
        host,
        port,
        username: str_ci(m, &["Username", "User"], ""),
        password: str_ci(m, &["Password", "Pass"], ""),
        send_domain_to_proxy: get_ci(m, "SendDomainToProxy")
            .and_then(|v| v.as_bool())
            .unwrap_or(true),
        custom_user_agent: str_ci(m, &["CustomUserAgent", "UserAgent"], ""),
    })
}

fn parse_chain_value(v: &Value, fallback_id: u32) -> Option<ProxyChain> {
    let m = v.as_object()?;
    let id = get_ci(m, "Id")
        .and_then(|v| v.as_u64())
        .map(|n| n as u32)
        .unwrap_or(fallback_id);
    let chain_type = match str_ci(m, &["ChainType", "Type"], "simple")
        .to_lowercase()
        .as_str()
    {
        "redundancy" | "failover" => ChainType::Redundancy,
        "load_balancing" | "loadbalancing" => ChainType::LoadBalancing,
        _ => ChainType::Simple,
    };
    let proxy_ids: Vec<u32> = get_ci(m, "ProxyIds")
        .or_else(|| get_ci(m, "Proxies"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_u64().map(|n| n as u32))
                .collect()
        })
        .unwrap_or_default();
    if proxy_ids.is_empty() {
        return None;
    }
    Some(ProxyChain {
        id,
        name: str_ci(m, &["Name"], &format!("Chain-{}", id)),
        chain_type,
        proxy_ids,
    })
}

fn parse_rule_value(v: &Value, fallback_id: u32) -> Rule {
    let Some(m) = v.as_object() else {
        return Rule {
            id: fallback_id,
            name: format!("Rule-{}", fallback_id),
            process_names: "*".into(),
            target_hosts: "*".into(),
            target_domains: "*".into(),
            target_ports: "*".into(),
            protocol: RuleProtocol::Both,
            action: RuleAction::Direct,
            proxy_config_id: 0,
            localhost_via_proxy: false,
            enabled: true,
        };
    };

    let raw_hosts = str_ci(m, &["TargetHosts", "TargetIps"], "*");
    let raw_domains = str_ci(m, &["TargetDomains"], "");
    let (target_hosts, target_domains) = if raw_domains.is_empty() {
        split_hosts_and_domains(&raw_hosts)
    } else {
        (raw_hosts, raw_domains)
    };

    let protocol = match str_ci(m, &["Protocol", "RuleProtocol"], "BOTH")
        .to_uppercase()
        .as_str()
    {
        "TCP" => RuleProtocol::Tcp,
        "UDP" => RuleProtocol::Udp,
        _ => RuleProtocol::Both,
    };

    let action = match str_ci(m, &["Action", "RuleAction"], "DIRECT")
        .to_uppercase()
        .as_str()
    {
        "PROXY" => RuleAction::Proxy,
        "BLOCK" => RuleAction::Block,
        _ => RuleAction::Direct,
    };

    Rule {
        id: get_ci(m, "Id")
            .or_else(|| get_ci(m, "RuleId"))
            .and_then(|v| v.as_u64())
            .map(|n| n as u32)
            .unwrap_or(fallback_id),
        name: str_ci(m, &["Name"], &format!("Rule-{}", fallback_id)),
        process_names: str_ci(m, &["ProcessNames", "ProcessName", "Applications"], "*"),
        target_hosts,
        target_domains,
        target_ports: str_ci(m, &["TargetPorts", "Ports"], "*"),
        protocol,
        action,
        proxy_config_id: get_ci(m, "ProxyConfigId")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32,
        localhost_via_proxy: get_ci(m, "LocalhostViaProxy")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        enabled: get_ci(m, "Enabled")
            .or_else(|| get_ci(m, "IsEnabled"))
            .and_then(|v| v.as_bool())
            .unwrap_or(true),
    }
}
