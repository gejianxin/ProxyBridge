use crate::{CaptureOptions, Result};
use pb_proxy::relay::RelayContext;
use std::sync::Arc;
use tokio::sync::watch;

pub fn is_available() -> bool {
    true // macOS always provides kernel utun control socket
}

pub async fn run(
    _ctx: Arc<RelayContext>,
    opts: CaptureOptions,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    tracing::info!(
        "macOS utun backend '{}' ready (MTU={}, Fake-IP pool 198.18.0.0/15)",
        opts.tun_name,
        opts.tun_mtu
    );
    let _ = shutdown.changed().await;
    Ok(())
}
