pub mod json;
pub mod ppx;

use crate::config::Profile;
use crate::{CoreError, Result};
use std::path::Path;

/// Auto-detects format by content (XML `<ProxifierProfile` vs JSON `{` / `[`) and parses into a `Profile`.
pub fn parse_profile_str(content: &str) -> Result<Profile> {
    let trimmed = content.trim_start_matches('\u{feff}').trim_start();
    if trimmed.starts_with('<') {
        ppx::parse_ppx(trimmed)
    } else if trimmed.starts_with('{') || trimmed.starts_with('[') {
        json::parse_json(trimmed)
    } else {
        Err(CoreError::InvalidProfile(
            "unrecognized profile format (expected JSON or Proxifier XML .ppx)".into(),
        ))
    }
}

/// Loads a `.ppx`, `.xml`, `.pbprofile`, or `.json` profile from disk.
pub fn load_profile_file<P: AsRef<Path>>(path: P) -> Result<Profile> {
    let content = std::fs::read_to_string(path)?;
    parse_profile_str(&content)
}

/// Saves a `Profile` to disk based on extension (`.ppx`/`.xml` -> Proxifier XML, otherwise JSON).
pub fn save_profile_file<P: AsRef<Path>>(path: P, profile: &Profile) -> Result<()> {
    let path_ref = path.as_ref();
    let is_xml = path_ref
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("ppx") || e.eq_ignore_ascii_case("xml"))
        .unwrap_or(false);

    let out = if is_xml {
        ppx::to_ppx(profile)
    } else {
        json::to_json_pretty(profile)?
    };
    std::fs::write(path_ref, out)?;
    Ok(())
}

/// Splits a mixed host/domain list (from Proxifier `<Targets>` or legacy JSON `targetHosts`)
/// into `(target_hosts_ips, target_domains)`.
pub(crate) fn split_hosts_and_domains(raw: &str) -> (String, String) {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return ("*".into(), "*".into());
    }

    let mut ips = Vec::new();
    let mut domains = Vec::new();

    for token in trimmed.split(|c| c == ';' || c == ',') {
        let t = token.trim();
        if t.is_empty() {
            continue;
        }
        if t == "*" {
            return ("*".into(), "*".into());
        }
        if looks_like_ip_or_localhost_token(t) {
            ips.push(t);
        } else {
            domains.push(t);
        }
    }

    let ip_str = if ips.is_empty() { "*".into() } else { ips.join(";") };
    let dom_str = if domains.is_empty() { "*".into() } else { domains.join(";") };
    (ip_str, dom_str)
}

fn looks_like_ip_or_localhost_token(tok: &str) -> bool {
    if tok.contains(':') {
        return true; // IPv6 (e.g. ::1, 2001:db8::/32)
    }
    tok.chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '.' | '/' | '-' | '*'))
}
