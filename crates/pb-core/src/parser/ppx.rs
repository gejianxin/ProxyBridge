use crate::config::{
    ChainType, Profile, ProxyChain, ProxyConfig, ProxyType, Rule, RuleAction, RuleProtocol,
};
use crate::parser::split_hosts_and_domains;
use crate::{CoreError, Result};
use quick_xml::events::Event;
use quick_xml::Reader;

/// Parses a Proxifier XML profile (`.ppx` / `.xml`) into a `Profile`,
/// including `<ProxyList>`, `<ChainList>`, `<RuleList>`, `<LeakPreventionMode>`, and `<BlockNonATypes>`.
pub fn parse_ppx(xml: &str) -> Result<Profile> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut profile = Profile::default();
    let mut buf = Vec::new();

    let mut in_proxy_list = false;
    let mut in_chain_list = false;
    let mut in_proxy = false;
    let mut cur_proxy: Option<ProxyConfig> = None;

    let mut in_chain = false;
    let mut cur_chain: Option<ProxyChain> = None;
    let mut chain_proxy_enabled = true;

    let mut in_rule = false;
    let mut cur_rule: Option<Rule> = None;
    let mut cur_targets = String::new();

    let mut cur_tag = String::new();
    let mut next_rule_id = 1u32;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                match tag.as_str() {
                    "ProxyList" => in_proxy_list = true,
                    "ChainList" => in_chain_list = true,
                    "Proxy" if in_proxy_list => {
                        in_proxy = true;
                        let mut id = (profile.proxies.len() + 1) as u32;
                        let mut ptype = ProxyType::Socks5;
                        for attr in e.attributes().flatten() {
                            let k = String::from_utf8_lossy(attr.key.as_ref());
                            let v = attr.unescape_value().unwrap_or_default();
                            if k == "id" {
                                if let Ok(n) = v.parse::<u32>() {
                                    id = n;
                                }
                            } else if k == "type" {
                                if v.eq_ignore_ascii_case("HTTP") || v.eq_ignore_ascii_case("HTTPS") {
                                    ptype = ProxyType::Http;
                                } else if v.eq_ignore_ascii_case("SOCKS4")
                                    || v.eq_ignore_ascii_case("SOCKS4A")
                                {
                                    ptype = ProxyType::Socks4;
                                }
                            }
                        }
                        cur_proxy = Some(ProxyConfig {
                            id,
                            name: format!("Proxy-{}", id),
                            proxy_type: ptype,
                            host: String::new(),
                            port: 0,
                            username: String::new(),
                            password: String::new(),
                            send_domain_to_proxy: true,
                            custom_user_agent: String::new(),
                        });
                    }
                    "Chain" if in_chain_list => {
                        in_chain = true;
                        let mut id = (1000 + profile.chains.len() + 1) as u32;
                        let mut ctype = ChainType::Simple;
                        for attr in e.attributes().flatten() {
                            let k = String::from_utf8_lossy(attr.key.as_ref());
                            let v = attr.unescape_value().unwrap_or_default();
                            if k == "id" {
                                if let Ok(n) = v.parse::<u32>() {
                                    id = n;
                                }
                            } else if k == "type" {
                                ctype = match v.to_lowercase().as_str() {
                                    "redundancy" => ChainType::Redundancy,
                                    "load_balancing" => ChainType::LoadBalancing,
                                    _ => ChainType::Simple,
                                };
                            }
                        }
                        cur_chain = Some(ProxyChain {
                            id,
                            name: format!("Chain-{}", id),
                            chain_type: ctype,
                            proxy_ids: Vec::new(),
                        });
                    }
                    "Proxy" if in_chain => {
                        chain_proxy_enabled = true;
                        for attr in e.attributes().flatten() {
                            let k = String::from_utf8_lossy(attr.key.as_ref());
                            let v = attr.unescape_value().unwrap_or_default();
                            if k == "enabled" {
                                chain_proxy_enabled = !v.eq_ignore_ascii_case("false");
                            }
                        }
                    }
                    "Rule" => {
                        in_rule = true;
                        cur_targets.clear();
                        let mut enabled = true;
                        for attr in e.attributes().flatten() {
                            let k = String::from_utf8_lossy(attr.key.as_ref());
                            let v = attr.unescape_value().unwrap_or_default();
                            if k == "enabled" {
                                enabled = !v.eq_ignore_ascii_case("false");
                            }
                        }
                        cur_rule = Some(Rule {
                            id: next_rule_id,
                            name: format!("Rule-{}", next_rule_id),
                            process_names: "*".into(),
                            target_hosts: "*".into(),
                            target_domains: "*".into(),
                            target_ports: "*".into(),
                            protocol: RuleProtocol::Both,
                            action: RuleAction::Direct,
                            proxy_config_id: 0,
                            localhost_via_proxy: false,
                            enabled,
                        });
                        next_rule_id += 1;
                    }
                    "Action" if in_rule => {
                        if let Some(r) = cur_rule.as_mut() {
                            for attr in e.attributes().flatten() {
                                let k = String::from_utf8_lossy(attr.key.as_ref());
                                let v = attr.unescape_value().unwrap_or_default();
                                if k == "type" {
                                    r.action = match v.to_uppercase().as_str() {
                                        "PROXY" | "CHAIN" => RuleAction::Proxy,
                                        "BLOCK" => RuleAction::Block,
                                        _ => RuleAction::Direct,
                                    };
                                }
                            }
                        }
                    }
                    _ => {}
                }
                cur_tag = tag;
            }
            Ok(Event::Empty(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                if tag == "Action" && in_rule {
                    if let Some(r) = cur_rule.as_mut() {
                        for attr in e.attributes().flatten() {
                            let k = String::from_utf8_lossy(attr.key.as_ref());
                            let v = attr.unescape_value().unwrap_or_default();
                            if k == "type" {
                                r.action = match v.to_uppercase().as_str() {
                                    "PROXY" | "CHAIN" => RuleAction::Proxy,
                                    "BLOCK" => RuleAction::Block,
                                    _ => RuleAction::Direct,
                                };
                            }
                        }
                    }
                } else if tag == "ViaProxy" {
                    for attr in e.attributes().flatten() {
                        let k = String::from_utf8_lossy(attr.key.as_ref());
                        let v = attr.unescape_value().unwrap_or_default();
                        if k == "enabled" {
                            profile.dns_via_proxy = v.eq_ignore_ascii_case("true");
                        }
                    }
                } else if tag == "LeakPreventionMode" {
                    for attr in e.attributes().flatten() {
                        let k = String::from_utf8_lossy(attr.key.as_ref());
                        let v = attr.unescape_value().unwrap_or_default();
                        if k == "enabled" {
                            profile.leak_prevention = v.eq_ignore_ascii_case("true");
                        }
                    }
                } else if tag == "BlockNonATypes" {
                    for attr in e.attributes().flatten() {
                        let k = String::from_utf8_lossy(attr.key.as_ref());
                        let v = attr.unescape_value().unwrap_or_default();
                        if k == "enabled" {
                            profile.block_non_a_aaaa_dns = v.eq_ignore_ascii_case("true");
                        }
                    }
                }
            }
            Ok(Event::Text(e)) => {
                let text = e.unescape().unwrap_or_default().to_string();
                if in_proxy {
                    if let Some(p) = cur_proxy.as_mut() {
                        match cur_tag.as_str() {
                            "Address" => p.host = text,
                            "Port" => {
                                if let Ok(port) = text.parse::<u16>() {
                                    p.port = port;
                                }
                            }
                            "Username" => p.username = text,
                            "Password" => p.password = text,
                            "Label" => p.name = text,
                            "CustomUserAgent" => p.custom_user_agent = text,
                            _ => {}
                        }
                    }
                } else if in_chain {
                    if let Some(c) = cur_chain.as_mut() {
                        match cur_tag.as_str() {
                            "Name" => c.name = text,
                            "Proxy" if chain_proxy_enabled => {
                                if let Ok(pid) = text.trim().parse::<u32>() {
                                    c.proxy_ids.push(pid);
                                }
                            }
                            _ => {}
                        }
                    }
                } else if in_rule {
                    if let Some(r) = cur_rule.as_mut() {
                        match cur_tag.as_str() {
                            "Name" => r.name = text,
                            "Applications" => {
                                if !text.is_empty() {
                                    r.process_names = text;
                                }
                            }
                            "Targets" => {
                                if !cur_targets.is_empty() {
                                    cur_targets.push(';');
                                }
                                cur_targets.push_str(&text);
                            }
                            "Ports" => {
                                if !text.is_empty() {
                                    r.target_ports = text;
                                }
                            }
                            "Action" => {
                                if let Ok(pid) = text.trim().parse::<u32>() {
                                    r.proxy_config_id = pid;
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            Ok(Event::End(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                match tag.as_str() {
                    "ProxyList" => in_proxy_list = false,
                    "ChainList" => in_chain_list = false,
                    "Proxy" if in_proxy => {
                        in_proxy = false;
                        if let Some(p) = cur_proxy.take() {
                            if !p.host.is_empty() && p.port > 0 {
                                profile.proxies.push(p);
                            }
                        }
                    }
                    "Chain" if in_chain => {
                        in_chain = false;
                        if let Some(c) = cur_chain.take() {
                            if !c.proxy_ids.is_empty() {
                                profile.chains.push(c);
                            }
                        }
                    }
                    "Rule" if in_rule => {
                        in_rule = false;
                        if let Some(mut r) = cur_rule.take() {
                            if !cur_targets.is_empty() {
                                let (ips, doms) = split_hosts_and_domains(&cur_targets);
                                r.target_hosts = ips;
                                r.target_domains = doms;
                            }
                            profile.rules.push(r);
                        }
                    }
                    _ => {}
                }
                cur_tag.clear();
            }
            Ok(Event::Eof) => break,
            Err(err) => return Err(CoreError::Xml(err.to_string())),
            _ => {}
        }
        buf.clear();
    }

    if profile.default_proxy_id == 0 {
        if let Some(first) = profile.proxies.first() {
            profile.default_proxy_id = first.id;
        }
    }

    Ok(profile)
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Serializes a `Profile` back to Proxifier `.ppx` XML format (including `<ChainList>` & leak prevention).
pub fn to_ppx(profile: &Profile) -> String {
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n");
    out.push_str("<ProxifierProfile version=\"102\" platform=\"Windows\" product_id=\"0\" product_minver=\"400\">\n");
    out.push_str("\t<Options>\n\t\t<Resolve>\n");
    out.push_str(&format!(
        "\t\t\t<ViaProxy enabled=\"{}\" />\n",
        if profile.dns_via_proxy { "true" } else { "false" }
    ));
    out.push_str(&format!(
        "\t\t\t<BlockNonATypes enabled=\"{}\" />\n",
        if profile.block_non_a_aaaa_dns { "true" } else { "false" }
    ));
    out.push_str("\t\t</Resolve>\n");
    out.push_str(&format!(
        "\t\t<LeakPreventionMode enabled=\"{}\" />\n",
        if profile.leak_prevention { "true" } else { "false" }
    ));
    out.push_str("\t</Options>\n");

    out.push_str("\t<ProxyList>\n");
    for p in &profile.proxies {
        let ptype = match p.proxy_type {
            ProxyType::Socks5 => "SOCKS5",
            ProxyType::Socks4 => "SOCKS4",
            ProxyType::Http => "HTTP",
        };
        out.push_str(&format!("\t\t<Proxy id=\"{}\" type=\"{}\">\n", p.id, ptype));
        out.push_str(&format!("\t\t\t<Port>{}</Port>\n", p.port));
        out.push_str(&format!("\t\t\t<Address>{}</Address>\n", xml_escape(&p.host)));
        if !p.custom_user_agent.is_empty() {
            out.push_str(&format!(
                "\t\t\t<CustomUserAgent>{}</CustomUserAgent>\n",
                xml_escape(&p.custom_user_agent)
            ));
        }
        if !p.username.is_empty() {
            out.push_str(&format!(
                "\t\t\t<Authentication enabled=\"true\">\n\t\t\t\t<Username>{}</Username>\n\t\t\t\t<Password>{}</Password>\n\t\t\t</Authentication>\n",
                xml_escape(&p.username),
                xml_escape(&p.password)
            ));
        }
        out.push_str("\t\t</Proxy>\n");
    }
    out.push_str("\t</ProxyList>\n");

    if profile.chains.is_empty() {
        out.push_str("\t<ChainList />\n");
    } else {
        out.push_str("\t<ChainList>\n");
        for c in &profile.chains {
            let ctype = match c.chain_type {
                ChainType::Simple => "simple",
                ChainType::Redundancy => "redundancy",
                ChainType::LoadBalancing => "load_balancing",
            };
            out.push_str(&format!("\t\t<Chain id=\"{}\" type=\"{}\">\n", c.id, ctype));
            out.push_str(&format!("\t\t\t<Name>{}</Name>\n", xml_escape(&c.name)));
            for pid in &c.proxy_ids {
                out.push_str(&format!("\t\t\t<Proxy enabled=\"true\">{}</Proxy>\n", pid));
            }
            out.push_str("\t\t</Chain>\n");
        }
        out.push_str("\t</ChainList>\n");
    }

    out.push_str("\t<RuleList>\n");
    for r in &profile.rules {
        out.push_str(&format!(
            "\t\t<Rule enabled=\"{}\">\n",
            if r.enabled { "true" } else { "false" }
        ));
        match r.action {
            RuleAction::Direct => out.push_str("\t\t\t<Action type=\"Direct\" />\n"),
            RuleAction::Block => out.push_str("\t\t\t<Action type=\"Block\" />\n"),
            RuleAction::Proxy => {
                let pid = if r.proxy_config_id != 0 {
                    r.proxy_config_id
                } else {
                    profile.default_proxy_id
                };
                out.push_str(&format!("\t\t\t<Action type=\"Proxy\">{}</Action>\n", pid));
            }
        }
        if r.process_names != "*" && !r.process_names.is_empty() {
            out.push_str(&format!(
                "\t\t\t<Applications>{}</Applications>\n",
                xml_escape(&r.process_names)
            ));
        }
        let mut combined_targets = Vec::new();
        if r.target_hosts != "*" && !r.target_hosts.is_empty() {
            combined_targets.push(r.target_hosts.as_str());
        }
        if r.target_domains != "*" && !r.target_domains.is_empty() {
            combined_targets.push(r.target_domains.as_str());
        }
        if !combined_targets.is_empty() {
            out.push_str(&format!(
                "\t\t\t<Targets>{}</Targets>\n",
                xml_escape(&combined_targets.join(";"))
            ));
        }
        if r.target_ports != "*" && !r.target_ports.is_empty() {
            out.push_str(&format!(
                "\t\t\t<Ports>{}</Ports>\n",
                xml_escape(&r.target_ports)
            ));
        }
        out.push_str(&format!("\t\t\t<Name>{}</Name>\n", xml_escape(&r.name)));
        out.push_str("\t\t</Rule>\n");
    }

    out.push_str("\t</RuleList>\n</ProxifierProfile>\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ppx_chains_and_leak_prevention_roundtrip() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ProxifierProfile version="102">
  <Options>
    <Resolve><ViaProxy enabled="true" /><BlockNonATypes enabled="true" /></Resolve>
    <LeakPreventionMode enabled="true" />
  </Options>
  <ProxyList>
    <Proxy id="100" type="SOCKS5"><Address>127.0.0.1</Address><Port>7898</Port></Proxy>
    <Proxy id="101" type="SOCKS4"><Address>127.0.0.1</Address><Port>1080</Port></Proxy>
  </ProxyList>
  <ChainList>
    <Chain id="200" type="redundancy">
      <Name>Failover Chain</Name>
      <Proxy enabled="true">100</Proxy>
      <Proxy enabled="true">101</Proxy>
    </Chain>
  </ChainList>
  <RuleList>
    <Rule enabled="true"><Action type="Proxy">200</Action><Targets>*.openai.com</Targets><Name>AI</Name></Rule>
  </RuleList>
</ProxifierProfile>"#;

        let p = parse_ppx(xml).expect("parse ppx");
        assert!(p.leak_prevention);
        assert!(p.block_non_a_aaaa_dns);
        assert_eq!(p.proxies.len(), 2);
        assert_eq!(p.proxies[1].proxy_type, ProxyType::Socks4);
        assert_eq!(p.chains.len(), 1);
        assert_eq!(p.chains[0].id, 200);
        assert_eq!(p.chains[0].chain_type, ChainType::Redundancy);
        assert_eq!(p.chains[0].proxy_ids, vec![100, 101]);

        let serialized = to_ppx(&p);
        let p2 = parse_ppx(&serialized).expect("re-parse ppx");
        assert_eq!(p2.chains.len(), 1);
        assert!(p2.leak_prevention);
        assert!(p2.block_non_a_aaaa_dns);
    }
}
