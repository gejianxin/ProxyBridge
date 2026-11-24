pub mod handler;
#[cfg(windows)]
mod windows;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

use crate::{CaptureOptions, Result};
use pb_proxy::relay::RelayContext;
use std::sync::Arc;
use tokio::sync::watch;

pub fn is_available() -> bool {
    #[cfg(windows)]
    {
        windows::is_available()
    }
    #[cfg(target_os = "linux")]
    {
        linux::is_available()
    }
    #[cfg(target_os = "macos")]
    {
        macos::is_available()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        false
    }
}

pub async fn run(
    ctx: Arc<RelayContext>,
    opts: CaptureOptions,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    #[cfg(windows)]
    {
        windows::run(ctx, opts, shutdown).await
    }
    #[cfg(target_os = "linux")]
    {
        linux::run(ctx, opts, shutdown).await
    }
    #[cfg(target_os = "macos")]
    {
        macos::run(ctx, opts, shutdown).await
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (ctx, opts, shutdown);
        Err(crate::CaptureError::BackendUnavailable(
            "TUN mode is not supported on this OS".into(),
        ))
    }
}
