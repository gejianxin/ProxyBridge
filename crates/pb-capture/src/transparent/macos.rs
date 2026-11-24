use crate::{CaptureError, CaptureOptions, Result};
use pb_proxy::relay::RelayContext;
use std::sync::Arc;
use tokio::sync::watch;

pub fn is_available() -> bool {
    false // macOS transparent proxy requires a signed NetworkExtension bundle
}

pub async fn run(
    _ctx: Arc<RelayContext>,
    _opts: CaptureOptions,
    _shutdown: watch::Receiver<bool>,
) -> Result<()> {
    Err(CaptureError::BackendUnavailable(
        "macOS Transparent mode requires NETransparentProxyProvider; use --mode tun for CLI/Daemon mode".into(),
    ))
}
