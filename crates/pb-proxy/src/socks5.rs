use crate::{ProxyError, Result, TargetAddr};
use pb_core::config::ProxyConfig;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

const SOCKS5_VER: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_USERPASS: u8 = 0x02;
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

async fn negotiate_auth<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    proxy: &ProxyConfig,
) -> Result<()> {
    let has_auth = !proxy.username.is_empty();
    if has_auth {
        stream.write_all(&[SOCKS5_VER, 2, AUTH_NONE, AUTH_USERPASS]).await?;
    } else {
        stream.write_all(&[SOCKS5_VER, 1, AUTH_NONE]).await?;
    }

    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await?;
    if resp[0] != SOCKS5_VER {
        return Err(ProxyError::Socks5(format!("invalid version 0x{:02x}", resp[0])));
    }

    match resp[1] {
        AUTH_NONE => Ok(()),
        AUTH_USERPASS => {
            if !has_auth {
                return Err(ProxyError::Socks5("proxy requires username/password".into()));
            }
            let u = proxy.username.as_bytes();
            let p = proxy.password.as_bytes();
            if u.len() > 255 || p.len() > 255 {
                return Err(ProxyError::Socks5("credentials exceed 255 bytes".into()));
            }
            let mut buf = Vec::with_capacity(3 + u.len() + p.len());
            buf.push(0x01); // subnegotiation version
            buf.push(u.len() as u8);
            buf.extend_from_slice(u);
            buf.push(p.len() as u8);
            buf.extend_from_slice(p);
            stream.write_all(&buf).await?;

            let mut auth_resp = [0u8; 2];
            stream.read_exact(&mut auth_resp).await?;
            if auth_resp[1] != 0x00 {
                return Err(ProxyError::Socks5("authentication rejected".into()));
            }
            Ok(())
        }
        0xFF => Err(ProxyError::Socks5("no acceptable authentication method".into())),
        other => Err(ProxyError::Socks5(format!("unsupported auth method 0x{:02x}", other))),
    }
}

fn encode_target(buf: &mut Vec<u8>, target: &TargetAddr) {
    match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            buf.push(ATYP_IPV4);
            buf.extend_from_slice(&v4.ip().octets());
            buf.extend_from_slice(&v4.port().to_be_bytes());
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            buf.push(ATYP_IPV6);
            buf.extend_from_slice(&v6.ip().octets());
            buf.extend_from_slice(&v6.port().to_be_bytes());
        }
        TargetAddr::Domain(domain, port) => {
            let b = domain.as_bytes();
            buf.push(ATYP_DOMAIN);
            buf.push(b.len() as u8);
            buf.extend_from_slice(b);
            buf.extend_from_slice(&port.to_be_bytes());
        }
    }
}

async fn read_reply<S: AsyncRead + Unpin>(stream: &mut S) -> Result<SocketAddr> {
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != SOCKS5_VER {
        return Err(ProxyError::Socks5("invalid reply version".into()));
    }
    if head[1] != 0x00 {
        return Err(ProxyError::Socks5(format!("command failed with REP=0x{:02x}", head[1])));
    }
    let ip = match head[3] {
        ATYP_IPV4 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            IpAddr::V4(Ipv4Addr::from(b))
        }
        ATYP_IPV6 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            IpAddr::V6(Ipv6Addr::from(b))
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut dom = vec![0u8; len[0] as usize];
            stream.read_exact(&mut dom).await?;
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        }
        other => return Err(ProxyError::Socks5(format!("unsupported ATYP 0x{:02x}", other))),
    };
    let mut port_b = [0u8; 2];
    stream.read_exact(&mut port_b).await?;
    let port = u16::from_be_bytes(port_b);
    Ok(SocketAddr::new(ip, port))
}

/// Performs a SOCKS5 TCP CONNECT handshake over an existing stream (supports multi-hop proxy chaining).
pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    proxy: &ProxyConfig,
    target: &TargetAddr,
) -> Result<()> {
    negotiate_auth(stream, proxy).await?;

    let mut req = Vec::with_capacity(32);
    req.extend_from_slice(&[SOCKS5_VER, CMD_CONNECT, 0x00]);
    encode_target(&mut req, target);
    stream.write_all(&req).await?;

    let _bnd = read_reply(stream).await?;
    Ok(())
}

/// Opens a SOCKS5 TCP CONNECT tunnel to `target`.
pub async fn connect(proxy: &ProxyConfig, target: &TargetAddr) -> Result<TcpStream> {
    let mut stream = TcpStream::connect((proxy.host.as_str(), proxy.port)).await?;
    let _ = stream.set_nodelay(true);
    handshake(&mut stream, proxy, target).await?;
    Ok(stream)
}

/// Opens a SOCKS5 UDP ASSOCIATE control channel and returns `(control_tcp, udp_relay_addr)`.
pub async fn udp_associate(proxy: &ProxyConfig) -> Result<(TcpStream, SocketAddr)> {
    let mut stream = TcpStream::connect((proxy.host.as_str(), proxy.port)).await?;
    let _ = stream.set_nodelay(true);
    negotiate_auth(&mut stream, proxy).await?;

    let req = [SOCKS5_VER, CMD_UDP_ASSOCIATE, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0];
    stream.write_all(&req).await?;

    let mut relay_addr = read_reply(&mut stream).await?;
    if relay_addr.ip().is_unspecified() {
        // RFC 1928: if BND.ADDR is 0.0.0.0, use the proxy's peer IP
        if let Ok(peer) = stream.peer_addr() {
            relay_addr.set_ip(peer.ip());
        }
    }
    Ok((stream, relay_addr))
}

/// Encapsulates a UDP payload into a SOCKS5 UDP request datagram (RSV=0, FRAG=0, ATYP, DST.ADDR, DST.PORT, DATA).
pub fn encode_udp_packet(target: &TargetAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    encode_target(&mut out, target);
    out.extend_from_slice(payload);
    out
}

/// Decapsulates a SOCKS5 UDP response datagram, returning `(source_addr, payload_slice)`.
pub fn decode_udp_packet(pkt: &[u8]) -> Option<(TargetAddr, &[u8])> {
    if pkt.len() < 4 || pkt[2] != 0x00 {
        return None; // fragmented UDP not supported
    }
    match pkt[3] {
        ATYP_IPV4 if pkt.len() >= 10 => {
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            Some((TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)), &pkt[10..]))
        }
        ATYP_IPV6 if pkt.len() >= 22 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(&pkt[4..20]);
            let port = u16::from_be_bytes([pkt[20], pkt[21]]);
            Some((TargetAddr::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(b)), port)), &pkt[22..]))
        }
        ATYP_DOMAIN if pkt.len() >= 5 => {
            let len = pkt[4] as usize;
            if pkt.len() < 5 + len + 2 {
                return None;
            }
            let dom = String::from_utf8_lossy(&pkt[5..5 + len]).to_string();
            let port = u16::from_be_bytes([pkt[5 + len], pkt[6 + len]]);
            Some((TargetAddr::Domain(dom, port), &pkt[7 + len..]))
        }
        _ => None,
    }
}
