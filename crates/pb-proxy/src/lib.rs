pub mod http;
pub mod relay;
pub mod socks4;
pub mod socks5;
pub mod udp_relay;

use pb_core::config::{ChainType, Profile, ProxyChain, ProxyConfig, ProxyType};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::net::TcpStream;

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("SOCKS5 handshake failed: {0}")]
    Socks5(String),

    #[error("SOCKS4 handshake failed: {0}")]
    Socks4(String),

    #[error("HTTP CONNECT failed: {0}")]
    Http(String),

    #[error("proxy chain failed: {0}")]
    Chain(String),

    #[error("proxy connection timed out")]
    Timeout,
}

pub type Result<T> = std::result::Result<T, ProxyError>;

#[derive(Debug, Clone)]
pub enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(a) => a.port(),
            Self::Domain(_, p) => *p,
        }
    }

    pub fn from_ip_or_domain(ip: IpAddr, port: u16, domain: Option<&str>, send_domain: bool) -> Self {
        if send_domain {
            if let Some(d) = domain {
                if !d.is_empty() && d.len() <= 255 {
                    return Self::Domain(d.to_string(), port);
                }
            }
        }
        Self::Ip(SocketAddr::new(ip, port))
    }
}

async fn handshake_hop(stream: &mut TcpStream, proxy: &ProxyConfig, target: &TargetAddr) -> Result<()> {
    match proxy.proxy_type {
        ProxyType::Socks5 => socks5::handshake(stream, proxy, target).await,
        ProxyType::Socks4 => socks4::handshake(stream, proxy, target).await,
        ProxyType::Http => http::handshake(stream, proxy, target).await,
    }
}

/// Connects to `target` through a single SOCKS5, SOCKS4/4a, or HTTP proxy.
pub async fn connect_via_proxy(
    proxy: &ProxyConfig,
    target: &TargetAddr,
    timeout: Duration,
) -> Result<TcpStream> {
    tokio::time::timeout(timeout, async {
        match proxy.proxy_type {
            ProxyType::Socks5 => socks5::connect(proxy, target).await,
            ProxyType::Socks4 => socks4::connect(proxy, target).await,
            ProxyType::Http => http::connect(proxy, target).await,
        }
    })
    .await
    .map_err(|_| ProxyError::Timeout)?
}

static LB_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Connects to `target` through a `ProxyChain`:
/// - `Simple`: multi-hop tunnel `P1 -> P2 -> ... -> target`
/// - `Redundancy`: failover (tries `P1`, then `P2`, etc.)
/// - `LoadBalancing`: round-robin start index with automatic failover
pub async fn connect_via_chain(
    profile: &Profile,
    chain: &ProxyChain,
    target: &TargetAddr,
    timeout: Duration,
) -> Result<TcpStream> {
    let hops: Vec<&ProxyConfig> = chain
        .proxy_ids
        .iter()
        .filter_map(|&id| profile.proxies.iter().find(|p| p.id == id))
        .collect();
    if hops.is_empty() {
        return Err(ProxyError::Chain(format!(
            "chain '{}' has no valid proxy servers",
            chain.name
        )));
    }

    match chain.chain_type {
        ChainType::Simple => {
            tokio::time::timeout(timeout, async {
                let first = hops[0];
                let mut stream = TcpStream::connect((first.host.as_str(), first.port)).await?;
                let _ = stream.set_nodelay(true);

                for i in 0..hops.len() {
                    let hop_target = if i + 1 < hops.len() {
                        let next = hops[i + 1];
                        TargetAddr::Domain(next.host.clone(), next.port)
                    } else {
                        target.clone()
                    };
                    handshake_hop(&mut stream, hops[i], &hop_target).await?;
                }
                Ok(stream)
            })
            .await
            .map_err(|_| ProxyError::Timeout)?
        }
        ChainType::Redundancy => {
            let mut last_err = ProxyError::Chain("all redundancy proxies failed".into());
            for proxy in hops {
                match connect_via_proxy(proxy, target, timeout).await {
                    Ok(s) => return Ok(s),
                    Err(e) => last_err = e,
                }
            }
            Err(last_err)
        }
        ChainType::LoadBalancing => {
            let start = LB_COUNTER.fetch_add(1, Ordering::Relaxed) % hops.len();
            let mut last_err = ProxyError::Chain("all load-balanced proxies failed".into());
            for offset in 0..hops.len() {
                let proxy = hops[(start + offset) % hops.len()];
                match connect_via_proxy(proxy, target, timeout).await {
                    Ok(s) => return Ok(s),
                    Err(e) => last_err = e,
                }
            }
            Err(last_err)
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProxyTestResult {
    pub reachable: bool,
    pub tunnel_ok: bool,
    pub latency_ms: u128,
    pub detail: String,
}

/// Tests connectivity and tunnel establishment against `proxy` using `test_host:test_port`.
pub async fn test_proxy(
    proxy: &ProxyConfig,
    test_host: &str,
    test_port: u16,
    timeout: Duration,
) -> ProxyTestResult {
    let start = Instant::now();
    let target = TargetAddr::Domain(test_host.to_string(), test_port);
    match connect_via_proxy(proxy, &target, timeout).await {
        Ok(_stream) => ProxyTestResult {
            reachable: true,
            tunnel_ok: true,
            latency_ms: start.elapsed().as_millis(),
            detail: format!(
                "{:?} tunnel to {}:{} established in {} ms",
                proxy.proxy_type,
                test_host,
                test_port,
                start.elapsed().as_millis()
            ),
        },
        Err(e) => ProxyTestResult {
            reachable: false,
            tunnel_ok: false,
            latency_ms: start.elapsed().as_millis(),
            detail: format!("proxy test failed: {}", e),
        },
    }
}
