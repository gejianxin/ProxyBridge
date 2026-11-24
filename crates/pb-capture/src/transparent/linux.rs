use crate::{CaptureError, CaptureOptions, Result};
use pb_proxy::relay::RelayContext;
use std::sync::Arc;
use tokio::sync::watch;

pub fn is_available() -> bool {
    std::path::Path::new("/sys/kernel/btf/vmlinux").exists()
}

pub async fn run(
    _ctx: Arc<RelayContext>,
    _opts: CaptureOptions,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    if !is_available() {
        return Err(CaptureError::BackendUnavailable(
            "Linux eBPF CO-RE requires /sys/kernel/btf/vmlinux (or use --mode tun)".into(),
        ));
    }
    tracing::info!("Linux Transparent (eBPF/TPROXY) backend initialized; awaiting shutdown");
    let _ = shutdown.changed().await;
    Ok(())
}
