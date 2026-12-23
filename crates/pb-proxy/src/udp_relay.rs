use crate::socks5::{decode_udp_packet, encode_udp_packet, udp_associate};
use crate::{Result, TargetAddr};
use pb_core::config::{ProxyConfig, ProxyType};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Mutex;
use tracing::{debug, warn};

/// Default idle timeout before releasing unused UDP ASSOCIATE sockets (prevents handle leaks, Proxifier 4.15 parity).
pub const DEFAULT_UDP_IDLE_TTL: Duration = Duration::from_secs(120);

/// Async SOCKS5 UDP ASSOCIATE session with non-blocking reconnect & automatic idle handle reaping.
pub struct Socks5UdpSession {
    proxy: ProxyConfig,
    idle_ttl: Duration,
    state: Mutex<Option<ActiveAssoc>>,
}

struct ActiveAssoc {
    _ctrl_tcp: TcpStream, // must remain open to keep SOCKS5 UDP ASSOCIATE alive
    udp_sock: Arc<UdpSocket>,
    relay_addr: SocketAddr,
    last_used: Instant,
}

impl Socks5UdpSession {
    pub fn new(proxy: ProxyConfig) -> Arc<Self> {
        Arc::new(Self {
            proxy,
            idle_ttl: DEFAULT_UDP_IDLE_TTL,
            state: Mutex::new(None),
        })
    }

    /// Releases the underlying TCP control + UDP sockets if the session has been idle longer than `idle_ttl`.
    pub async fn close_if_idle(&self) -> bool {
        let mut guard = self.state.lock().await;
        if let Some(active) = guard.as_ref() {
            if active.last_used.elapsed() >= self.idle_ttl {
                *guard = None;
                debug!(
                    "Reaped idle SOCKS5 UDP ASSOCIATE sockets for {}:{}",
                    self.proxy.host, self.proxy.port
                );
                return true;
            }
        }
        false
    }

    async fn ensure_connected(&self) -> Result<(Arc<UdpSocket>, SocketAddr)> {
        let mut guard = self.state.lock().await;
        if let Some(active) = guard.as_mut() {
            active.last_used = Instant::now();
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
            last_used: Instant::now(),
        });
        Ok(pair)
    }

    /// Sends a single UDP datagram to `target` via SOCKS5 UDP ASSOCIATE.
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

    /// Returns true if the association is currently inactive (closed or never connected).
    pub async fn is_closed(&self) -> bool {
        self.state.lock().await.is_none()
    }
}

/// Per-client-socket SOCKS5 UDP ASSOCIATE pool for Full Cone NAT semantics
/// (upstream #182 parity: games, voice chat, P2P, and QUIC).
/// Each distinct local client `(ip, port)` receives its own dedicated `Socks5UdpSession`
/// so inbound replies from any remote peer can traverse back to the originating socket.
pub struct Socks5UdpSessionPool {
    proxy: ProxyConfig,
    idle_ttl: Duration,
    sessions: Mutex<HashMap<SocketAddr, Arc<Socks5UdpSession>>>,
}

impl Socks5UdpSessionPool {
    pub fn new(proxy: ProxyConfig) -> Self {
        Self::with_idle_ttl(proxy, DEFAULT_UDP_IDLE_TTL)
    }

    pub fn with_idle_ttl(proxy: ProxyConfig, idle_ttl: Duration) -> Self {
        Self {
            proxy,
            idle_ttl,
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Returns the dedicated `Socks5UdpSession` for `client_src`, creating one if needed.
    pub async fn get_or_create(&self, client_src: SocketAddr) -> Arc<Socks5UdpSession> {
        let mut map = self.sessions.lock().await;
        Arc::clone(map.entry(client_src).or_insert_with(|| {
            Arc::new(Socks5UdpSession {
                proxy: self.proxy.clone(),
                idle_ttl: self.idle_ttl,
                state: Mutex::new(None),
            })
        }))
    }

    /// Sends a UDP datagram on behalf of `client_src` using its dedicated Full Cone NAT association.
    pub async fn send_from(
        &self,
        client_src: SocketAddr,
        target: &TargetAddr,
        payload: &[u8],
    ) -> Result<()> {
        let session = self.get_or_create(client_src).await;
        session.send_datagram(target, payload).await
    }

    /// Reaps all idle per-socket associations and removes closed entries from the pool.
    pub async fn reap_idle(&self) -> usize {
        let snapshot: Vec<(SocketAddr, Arc<Socks5UdpSession>)> = {
            let map = self.sessions.lock().await;
            map.iter().map(|(&k, v)| (k, Arc::clone(v))).collect()
        };
        let mut reaped = 0usize;
        let mut to_remove = Vec::new();
        for (addr, session) in snapshot {
            if session.close_if_idle().await || session.is_closed().await {
                to_remove.push(addr);
                reaped += 1;
            }
        }
        if !to_remove.is_empty() {
            let mut map = self.sessions.lock().await;
            for addr in to_remove {
                map.remove(&addr);
            }
        }
        reaped
    }

    pub async fn active_count(&self) -> usize {
        self.sessions.lock().await.len()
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

    #[tokio::test]
    async fn test_per_socket_udp_pool_isolation_and_reap() {
        let proxy = ProxyConfig {
            id: 1,
            name: "test".into(),
            proxy_type: ProxyType::Socks5,
            host: "127.0.0.1".into(),
            port: 1080,
            username: String::new(),
            password: String::new(),
            send_domain_to_proxy: true,
            custom_user_agent: String::new(),
        };
        let pool = Socks5UdpSessionPool::new(proxy);
        let c1: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        let c2: SocketAddr = "127.0.0.1:40002".parse().unwrap();

        let s1 = pool.get_or_create(c1).await;
        let s1_again = pool.get_or_create(c1).await;
        let s2 = pool.get_or_create(c2).await;

        assert!(Arc::ptr_eq(&s1, &s1_again));
        assert!(!Arc::ptr_eq(&s1, &s2));
        assert_eq!(pool.active_count().await, 2);

        // Unconnected sessions are reaped cleanly
        let reaped = pool.reap_idle().await;
        assert_eq!(reaped, 2);
        assert_eq!(pool.active_count().await, 0);
    }
}
