use crate::{ProxyError, Result, TargetAddr};
use base64::Engine;
use pb_core::config::ProxyConfig;
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// Performs an HTTP CONNECT handshake over an existing stream (supports proxy chaining & custom User-Agent).
pub async fn handshake<S>(stream: &mut S, proxy: &ProxyConfig, target: &TargetAddr) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let authority = match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => format!("{}:{}", v4.ip(), v4.port()),
        TargetAddr::Ip(SocketAddr::V6(v6)) => format!("[{}]:{}", v6.ip(), v6.port()),
        TargetAddr::Domain(d, p) => {
            if !pb_core::dns::is_safe_hostname(d) {
                return Err(ProxyError::Http(format!(
                    "rejected unsafe target hostname in HTTP CONNECT: {:?}",
                    d
                )));
            }
            format!("{}:{}", d, p)
        }
    };

    let mut req = format!(
        "CONNECT {} HTTP/1.1\r\nHost: {}\r\nProxy-Connection: Keep-Alive\r\n",
        authority, authority
    );

    if !proxy.custom_user_agent.is_empty() {
        if proxy
            .custom_user_agent
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b == 0)
        {
            return Err(ProxyError::Http(
                "rejected control characters in custom User-Agent".into(),
            ));
        }
        req.push_str(&format!("User-Agent: {}\r\n", proxy.custom_user_agent));
    }

    if !proxy.username.is_empty() {
        let cred = format!("{}:{}", proxy.username, proxy.password);
        let b64 = base64::engine::general_purpose::STANDARD.encode(cred.as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {}\r\n", b64));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;

    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while buf.len() < 8192 {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err(ProxyError::Http("unexpected EOF during CONNECT".into()));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }

    let resp = String::from_utf8_lossy(&buf);
    let status_line = resp.lines().next().unwrap_or("");
    let ok = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .map(|code| (200..300).contains(&code))
        .unwrap_or(false);

    if !ok {
        return Err(ProxyError::Http(format!("CONNECT rejected: {}", status_line)));
    }
    Ok(())
}

/// Opens an HTTP CONNECT tunnel to `target` through `proxy`.
pub async fn connect(proxy: &ProxyConfig, target: &TargetAddr) -> Result<TcpStream> {
    let mut stream = TcpStream::connect((proxy.host.as_str(), proxy.port)).await?;
    let _ = stream.set_nodelay(true);
    handshake(&mut stream, proxy, target).await?;
    Ok(stream)
}
