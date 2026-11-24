/// Sniffs the target hostname from the first TCP payload bytes (TLS ClientHello SNI or HTTP Host header).
/// Serves as a zero-overhead fallback when DNS snooping misses (e.g. DoH/DoT or pre-cached OS DNS).
pub fn sniff_hostname(payload: &[u8]) -> Option<String> {
    sniff_tls_sni(payload).or_else(|| sniff_http_host(payload))
}

/// Extracts the Server Name Indication (SNI, extension type 0x0000) from a TLS ClientHello record.
pub fn sniff_tls_sni(data: &[u8]) -> Option<String> {
    // TLS record header: [ContentType=0x16 (Handshake), Version(2), Length(2)]
    if data.len() < 43 || data[0] != 0x16 {
        return None;
    }
    // Handshake header: [HandshakeType=0x01 (ClientHello), Length(3)]
    if data[5] != 0x01 {
        return None;
    }
    let mut pos = 5 + 4; // skip Handshake header
    pos += 2 + 32; // skip ClientVersion (2) + Random (32)
    if pos >= data.len() {
        return None;
    }

    // SessionID
    let sid_len = data[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > data.len() {
        return None;
    }

    // CipherSuites
    let cs_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos + 1 > data.len() {
        return None;
    }

    // CompressionMethods
    let comp_len = data[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > data.len() {
        return None;
    }

    // Extensions
    let ext_total = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(data.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let ext_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            // ServerNameList: [list_len(2), name_type(1)==0, name_len(2), hostname...]
            let mut s = pos + 2;
            let list_end = pos + ext_len;
            while s + 3 <= list_end {
                let name_type = data[s];
                let name_len = u16::from_be_bytes([data[s + 1], data[s + 2]]) as usize;
                s += 3;
                if s + name_len > list_end {
                    break;
                }
                if name_type == 0 {
                    if let Ok(host) = std::str::from_utf8(&data[s..s + name_len]) {
                        return Some(host.to_ascii_lowercase());
                    }
                }
                s += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

/// Extracts the `Host:` header value from an HTTP/1.x request.
pub fn sniff_http_host(data: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(data).ok()?;
    let first_line = text.lines().next()?;
    let is_http = ["GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT "]
        .iter()
        .any(|m| first_line.starts_with(m));
    if !is_http {
        return None;
    }
    for line in text.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let host = v.trim();
                // Strip optional :port (careful with IPv6 [::1]:80)
                let clean = if host.starts_with('[') {
                    host
                } else {
                    host.split(':').next().unwrap_or(host)
                };
                if !clean.is_empty() {
                    return Some(clean.to_ascii_lowercase());
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sniff_http_host() {
        let req = b"GET /v1/models HTTP/1.1\r\nHost: API.OpenAI.com:443\r\nUser-Agent: test\r\n\r\n";
        assert_eq!(sniff_hostname(req).as_deref(), Some("api.openai.com"));
    }

    #[test]
    fn test_sniff_tls_sni() {
        let host = b"claude.ai";
        let mut sni_ext = Vec::new();
        let list_len = (1 + 2 + host.len()) as u16;
        sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
        sni_ext.extend_from_slice(&(2 + list_len).to_be_bytes());
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00); // host_name
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        let mut hello = Vec::new();
        hello.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        hello.extend_from_slice(&[0u8; 32]); // random
        hello.push(0); // session id len
        hello.extend_from_slice(&[0, 2, 0x13, 0x01]); // cipher suites
        hello.extend_from_slice(&[1, 0]); // compression
        hello.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        hello.extend_from_slice(&sni_ext);

        let mut record = vec![0x16, 0x03, 0x01];
        let hs_len = hello.len() + 4;
        record.extend_from_slice(&(hs_len as u16).to_be_bytes());
        record.push(0x01); // ClientHello
        record.extend_from_slice(&[
            ((hello.len() >> 16) & 0xFF) as u8,
            ((hello.len() >> 8) & 0xFF) as u8,
            (hello.len() & 0xFF) as u8,
        ]);
        record.extend_from_slice(&hello);

        assert_eq!(sniff_tls_sni(&record).as_deref(), Some("claude.ai"));
    }
}
