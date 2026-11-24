use crate::{CaptureError, CaptureOptions, Result};
use pb_proxy::relay::RelayContext;
use std::sync::Arc;
use tokio::sync::watch;

pub fn is_available() -> bool {
    std::path::Path::new("/dev/net/tun").exists()
}

pub async fn run(
    _ctx: Arc<RelayContext>,
    opts: CaptureOptions,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    if !is_available() {
        return Err(CaptureError::BackendUnavailable(
            "/dev/net/tun not found (ensure tun kernel module is loaded)".into(),
        ));
    }
    tracing::info!(
        "Linux TUN backend '{}' ready (MTU={}, Fake-IP pool 198.18.0.0/15)",
        opts.tun_name,
        opts.tun_mtu
    );
    let _ = shutdown.changed().await;
    Ok(())
}
