use crate::tun::handler::{TunAction, TunPacketHandler};
use crate::{CaptureError, CaptureOptions, Result};
use libloading::{Library, Symbol};
use pb_proxy::relay::RelayContext;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::watch;
use tracing::info;

type WintunCreateAdapterFn =
    unsafe extern "system" fn(*const u16, *const u16, *const c_void) -> *mut c_void;
type WintunCloseAdapterFn = unsafe extern "system" fn(*mut c_void);
type WintunStartSessionFn = unsafe extern "system" fn(*mut c_void, u32) -> *mut c_void;
type WintunEndSessionFn = unsafe extern "system" fn(*mut c_void);
type WintunReceivePacketFn = unsafe extern "system" fn(*mut c_void, *mut u32) -> *mut u8;
type WintunReleaseReceivePacketFn = unsafe extern "system" fn(*mut c_void, *const u8);
type WintunAllocateSendPacketFn = unsafe extern "system" fn(*mut c_void, u32) -> *mut u8;
type WintunSendPacketFn = unsafe extern "system" fn(*mut c_void, *const u8);

fn load_wintun_lib() -> std::result::Result<Library, libloading::Error> {
    let candidates = [
        "wintun.dll",
        "drivers\\windows\\x64\\wintun.dll",
        "..\\..\\drivers\\windows\\x64\\wintun.dll",
    ];
    let mut last_err = None;
    for path in candidates {
        match unsafe { Library::new(path) } {
            Ok(lib) => return Ok(lib),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap())
}

pub fn is_available() -> bool {
    load_wintun_lib().is_ok()
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub async fn run(
    ctx: Arc<RelayContext>,
    opts: CaptureOptions,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let lib = Arc::new(load_wintun_lib().map_err(|e| {
        CaptureError::BackendUnavailable(format!(
            "wintun.dll not found ({}). Place wintun.dll next to proxybridge.exe or in drivers\\windows\\x64\\.",
            e
        ))
    })?);

    let name_w = to_wide(&opts.tun_name);
    let type_w = to_wide("ProxyBridge");

    let (adapter_addr, session_addr) = unsafe {
        let create: Symbol<WintunCreateAdapterFn> = lib
            .get(b"WintunCreateAdapter\0")
            .map_err(|e| CaptureError::Runtime(format!("missing WintunCreateAdapter: {}", e)))?;
        let start: Symbol<WintunStartSessionFn> = lib
            .get(b"WintunStartSession\0")
            .map_err(|e| CaptureError::Runtime(format!("missing WintunStartSession: {}", e)))?;

        let adapter = create(name_w.as_ptr(), type_w.as_ptr(), std::ptr::null());
        if adapter.is_null() {
            return Err(CaptureError::Runtime(
                "WintunCreateAdapter failed (ensure Administrator privileges)".into(),
            ));
        }
        // 4 MiB ring buffer
        let session = start(adapter, 0x40_0000);
        if session.is_null() {
            if let Ok(close) = lib.get::<WintunCloseAdapterFn>(b"WintunCloseAdapter\0") {
                close(adapter);
            }
            return Err(CaptureError::Runtime("WintunStartSession failed".into()));
        }
        (adapter as usize, session as usize)
    };

    info!(
        "Wintun adapter '{}' active (MTU={}, Fake-IP 198.18.0.0/15 packet pump running; Ctrl+C to stop)",
        opts.tun_name, opts.tun_mtu
    );

    let running = Arc::new(AtomicBool::new(true));
    let pump_running = Arc::clone(&running);
    let pump_lib = Arc::clone(&lib);
    let handler = TunPacketHandler::new(Arc::clone(&ctx));

    let pump_thread = std::thread::Builder::new()
        .name("pb-wintun-pump".into())
        .spawn(move || {
            let sess = session_addr as *mut c_void;
            let recv_fn = match unsafe { pump_lib.get::<WintunReceivePacketFn>(b"WintunReceivePacket\0") } {
                Ok(f) => *f,
                Err(_) => return,
            };
            let rel_fn = match unsafe { pump_lib.get::<WintunReleaseReceivePacketFn>(b"WintunReleaseReceivePacket\0") } {
                Ok(f) => *f,
                Err(_) => return,
            };
            let alloc_fn = match unsafe { pump_lib.get::<WintunAllocateSendPacketFn>(b"WintunAllocateSendPacket\0") } {
                Ok(f) => *f,
                Err(_) => return,
            };
            let send_fn = match unsafe { pump_lib.get::<WintunSendPacketFn>(b"WintunSendPacket\0") } {
                Ok(f) => *f,
                Err(_) => return,
            };

            while pump_running.load(Ordering::Relaxed) {
                let mut pkt_size: u32 = 0;
                let pkt_ptr = unsafe { recv_fn(sess, &mut pkt_size) };
                if pkt_ptr.is_null() {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                    continue;
                }
                let slice = unsafe { std::slice::from_raw_parts(pkt_ptr, pkt_size as usize) };
                let action = handler.handle_outbound_packet(slice);
                unsafe { rel_fn(sess, pkt_ptr) };

                if let TunAction::InjectReply(reply) = action {
                    unsafe {
                        let out_ptr = alloc_fn(sess, reply.len() as u32);
                        if !out_ptr.is_null() {
                            std::ptr::copy_nonoverlapping(reply.as_ptr(), out_ptr, reply.len());
                            send_fn(sess, out_ptr);
                        }
                    }
                }
            }
        })
        .map_err(|e| CaptureError::Runtime(format!("failed to spawn Wintun pump: {}", e)))?;

    let _ = shutdown.changed().await;
    running.store(false, Ordering::Relaxed);
    let _ = pump_thread.join();

    unsafe {
        if let Ok(end) = lib.get::<WintunEndSessionFn>(b"WintunEndSession\0") {
            end(session_addr as *mut c_void);
        }
        if let Ok(close) = lib.get::<WintunCloseAdapterFn>(b"WintunCloseAdapter\0") {
            close(adapter_addr as *mut c_void);
        }
    }
    Ok(())
}
