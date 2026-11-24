pub mod conntrack;
pub mod packet;
pub mod process;
pub mod transparent;
pub mod tun;

use pb_core::config::CaptureMode;
use pb_proxy::relay::RelayContext;
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::watch;
use tracing::info;

#[derive(Debug, Error)]
pub enum CaptureError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("backend unavailable: {0}")]
    BackendUnavailable(String),

    #[error("capture runtime error: {0}")]
    Runtime(String),
}

pub type Result<T> = std::result::Result<T, CaptureError>;

#[derive(Debug, Clone)]
pub struct CaptureOptions {
    pub mode: CaptureMode,
    pub local_tcp_relay_port: u16,
    pub local_udp_relay_port: u16,
    pub tun_name: String,
    pub tun_mtu: u16,
}

impl Default for CaptureOptions {
    fn default() -> Self {
        Self {
            mode: CaptureMode::Auto,
            local_tcp_relay_port: 34010,
            local_udp_relay_port: 34011,
            tun_name: "ProxyBridge".to_string(),
            tun_mtu: 1500,
        }
    }
}

/// Runs the selected capture backend (Transparent, TUN, or Auto fallback) until `shutdown` fires.
pub async fn run_capture(
    ctx: Arc<RelayContext>,
    opts: CaptureOptions,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    match opts.mode {
        CaptureMode::Transparent => {
            info!("Starting ProxyBridge in Transparent interception mode");
            transparent::run(ctx, opts, shutdown).await
        }
        CaptureMode::Tun => {
            info!("Starting ProxyBridge in TUN + Fake-IP mode (interface={})", opts.tun_name);
            tun::run(ctx, opts, shutdown).await
        }
        CaptureMode::Auto => {
            if transparent::is_available() {
                info!("Auto mode selected: Transparent backend is available");
                transparent::run(ctx, opts, shutdown).await
            } else if tun::is_available() {
                info!("Auto mode selected: falling back to TUN + Fake-IP backend");
                tun::run(ctx, opts, shutdown).await
            } else {
                Err(CaptureError::BackendUnavailable(
                    "Neither Transparent driver (WinDivert.dll / eBPF) nor TUN driver (wintun.dll / /dev/net/tun) is available. Place WinDivert.dll or wintun.dll next to proxybridge.exe.".into(),
                ))
            }
        }
    }
}
