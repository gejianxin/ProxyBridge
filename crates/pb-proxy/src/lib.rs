pub mod http;
pub mod relay;
pub mod socks5;
pub mod udp_relay;

use pb_core::config::{ProxyConfig, ProxyType};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::net::TcpStream;

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("SOCKS5 handshake failed: {0}")]
    Socks5(String),

    #[error("HTTP CONNECT failed: {0}")]
    Http(String),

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

/// Connects to `target` through the configured SOCKS5 or HTTP proxy.
pub async fn connect_via_proxy(
    proxy: &ProxyConfig,
    target: &TargetAddr,
    timeout: Duration,
) -> Result<TcpStream> {
    tokio::time::timeout(timeout, async {
        match proxy.proxy_type {
            ProxyType::Socks5 => socks5::connect(proxy, target).await,
            ProxyType::Http => http::connect(proxy, target).await,
        }
    })
    .await
    .map_err(|_| ProxyError::Timeout)?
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
