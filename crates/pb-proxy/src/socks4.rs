use crate::{ProxyError, Result, TargetAddr};
use pb_core::config::ProxyConfig;
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

const SOCKS4_VER: u8 = 0x04;
const CMD_CONNECT: u8 = 0x01;

/// Performs a SOCKS4 / SOCKS4a CONNECT handshake over an existing stream (supports proxy chaining).
pub async fn handshake<S>(stream: &mut S, proxy: &ProxyConfig, target: &TargetAddr) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut req = Vec::with_capacity(64);
    req.push(SOCKS4_VER);
    req.push(CMD_CONNECT);

    match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            req.extend_from_slice(&v4.port().to_be_bytes());
            req.extend_from_slice(&v4.ip().octets());
            req.extend_from_slice(proxy.username.as_bytes());
            req.push(0x00);
        }
        TargetAddr::Domain(domain, port) => {
            // SOCKS4a: DSTIP = 0.0.0.1, append null-terminated domain after USERID
            req.extend_from_slice(&port.to_be_bytes());
            req.extend_from_slice(&[0, 0, 0, 1]);
            req.extend_from_slice(proxy.username.as_bytes());
            req.push(0x00);
            req.extend_from_slice(domain.as_bytes());
            req.push(0x00);
        }
        TargetAddr::Ip(SocketAddr::V6(_)) => {
            return Err(ProxyError::Socks4(
                "SOCKS4/4a does not support raw IPv6 addresses".into(),
            ));
        }
    }

    stream.write_all(&req).await?;

    let mut resp = [0u8; 8];
    stream.read_exact(&mut resp).await?;
    if resp[1] != 0x5A {
        return Err(ProxyError::Socks4(format!(
            "SOCKS4 request rejected with code 0x{:02x}",
            resp[1]
        )));
    }
    Ok(())
}

/// Opens a SOCKS4 / SOCKS4a TCP CONNECT tunnel to `target`.
pub async fn connect(proxy: &ProxyConfig, target: &TargetAddr) -> Result<TcpStream> {
    let mut stream = TcpStream::connect((proxy.host.as_str(), proxy.port)).await?;
    let _ = stream.set_nodelay(true);
    handshake(&mut stream, proxy, target).await?;
    Ok(stream)
}
