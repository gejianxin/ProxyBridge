use crate::config::{Profile, ProxyConfig, ProxyType, Rule, RuleAction, RuleProtocol};
use crate::parser::split_hosts_and_domains;
use crate::{CoreError, Result};
use quick_xml::events::Event;
use quick_xml::Reader;

/// Parses a Proxifier XML profile (`.ppx` / `.xml`) into a `Profile`.
pub fn parse_ppx(xml: &str) -> Result<Profile> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut profile = Profile::default();
    let mut buf = Vec::new();

    let mut in_proxy = false;
    let mut cur_proxy: Option<ProxyConfig> = None;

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
                    "Proxy" => {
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
                            } else if k == "type" && v.eq_ignore_ascii_case("HTTP") {
                                ptype = ProxyType::Http;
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
                        });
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
                                        "PROXY" => RuleAction::Proxy,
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
                                    "PROXY" => RuleAction::Proxy,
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
                if tag == "Proxy" {
                    in_proxy = false;
                    if let Some(p) = cur_proxy.take() {
                        if !p.host.is_empty() && p.port > 0 {
                            profile.proxies.push(p);
                        }
                    }
                } else if tag == "Rule" {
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

/// Serializes a `Profile` back to Proxifier `.ppx` XML format.
pub fn to_ppx(profile: &Profile) -> String {
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n");
    out.push_str("<ProxifierProfile version=\"102\" platform=\"Windows\" product_id=\"0\" product_minver=\"400\">\n");
    out.push_str("\t<Options>\n\t\t<Resolve>\n");
    out.push_str(&format!(
        "\t\t\t<ViaProxy enabled=\"{}\" />\n",
        if profile.dns_via_proxy { "true" } else { "false" }
    ));
    out.push_str("\t\t</Resolve>\n\t</Options>\n");

    out.push_str("\t<ProxyList>\n");
    for p in &profile.proxies {
        let ptype = match p.proxy_type {
            ProxyType::Socks5 => "SOCKS5",
            ProxyType::Http => "HTTP",
        };
        out.push_str(&format!("\t\t<Proxy id=\"{}\" type=\"{}\">\n", p.id, ptype));
        out.push_str(&format!("\t\t\t<Port>{}</Port>\n", p.port));
        out.push_str(&format!("\t\t\t<Address>{}</Address>\n", xml_escape(&p.host)));
        if !p.username.is_empty() {
            out.push_str(&format!(
                "\t\t\t<Authentication enabled=\"true\">\n\t\t\t\t<Username>{}</Username>\n\t\t\t\t<Password>{}</Password>\n\t\t\t</Authentication>\n",
                xml_escape(&p.username),
                xml_escape(&p.password)
            ));
        }
        out.push_str("\t\t</Proxy>\n");
    }
    out.push_str("\t</ProxyList>\n\t<ChainList />\n\t<RuleList>\n");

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
