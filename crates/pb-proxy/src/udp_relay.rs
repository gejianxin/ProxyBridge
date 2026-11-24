use crate::socks5::{decode_udp_packet, encode_udp_packet, udp_associate};
use crate::{Result, TargetAddr};
use pb_core::config::{ProxyConfig, ProxyType};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Mutex;
use tracing::{debug, warn};

/// Async SOCKS5 UDP ASSOCIATE session with non-blocking reconnect.
/// Replaces the legacy blocking select() loop so a single proxy reconnect never stalls other flows.
pub struct Socks5UdpSession {
    proxy: ProxyConfig,
    state: Mutex<Option<ActiveAssoc>>,
}

struct ActiveAssoc {
    _ctrl_tcp: TcpStream, // must remain open to keep SOCKS5 UDP ASSOCIATE alive
    udp_sock: Arc<UdpSocket>,
    relay_addr: SocketAddr,
}

impl Socks5UdpSession {
    pub fn new(proxy: ProxyConfig) -> Arc<Self> {
        Arc::new(Self {
            proxy,
            state: Mutex::new(None),
        })
    }

    async fn ensure_connected(&self) -> Result<(Arc<UdpSocket>, SocketAddr)> {
        let mut guard = self.state.lock().await;
        if let Some(active) = guard.as_ref() {
            return Ok((Arc::clone(&active.udp_sock), active.relay_addr));
        }

        let (ctrl_tcp, relay_addr) = udp_associate(&self.proxy).await?;
        let bind_ip = match relay_addr.ip() {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        };
        let udp_sock = Arc::new(UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?);
        debug!(
            "Established async SOCKS5 UDP ASSOCIATE via {}:{} -> relay {}",
            self.proxy.host, self.proxy.port, relay_addr
        );
        let pair = (Arc::clone(&udp_sock), relay_addr);
        *guard = Some(ActiveAssoc {
            _ctrl_tcp: ctrl_tcp,
            udp_sock,
            relay_addr,
        });
        Ok(pair)
    }

    /// Sends a single UDP datagram to `target` via SOCKS5 UDP ASSOCIATE and optionally receives one reply.
    pub async fn send_datagram(&self, target: &TargetAddr, payload: &[u8]) -> Result<()> {
        if self.proxy.proxy_type != ProxyType::Socks5 {
            return Ok(());
        }
        let (sock, relay_addr) = self.ensure_connected().await?;
        let pkt = encode_udp_packet(target, payload);
        if let Err(e) = sock.send_to(&pkt, relay_addr).await {
            warn!("SOCKS5 UDP send failed ({}), resetting association", e);
            *self.state.lock().await = None;
            let (sock2, relay2) = self.ensure_connected().await?;
            sock2.send_to(&pkt, relay2).await?;
        }
        Ok(())
    }

    /// Receives the next decapsulated UDP reply from the SOCKS5 UDP relay.
    pub async fn recv_datagram(&self, buf: &mut [u8]) -> Result<(TargetAddr, Vec<u8>)> {
        let (sock, _) = self.ensure_connected().await?;
        loop {
            let (n, _) = sock.recv_from(buf).await?;
            if let Some((src, payload)) = decode_udp_packet(&buf[..n]) {
                return Ok((src, payload.to_vec()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_socks5_udp_encode_decode_roundtrip() {
        let t_v4 = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53));
        let pkt = encode_udp_packet(&t_v4, b"dns-query");
        let (decoded_addr, payload) = decode_udp_packet(&pkt).unwrap();
        assert_eq!(decoded_addr.port(), 53);
        assert_eq!(payload, b"dns-query");

        let t_dom = TargetAddr::Domain("api.openai.com".into(), 443);
        let pkt2 = encode_udp_packet(&t_dom, b"quic-init");
        let (decoded_dom, payload2) = decode_udp_packet(&pkt2).unwrap();
        assert_eq!(decoded_dom.port(), 443);
        assert_eq!(payload2, b"quic-init");
    }
}
