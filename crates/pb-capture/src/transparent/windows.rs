use crate::conntrack::{ConnTrack, PortDecision, TrackedFlow};
use crate::packet::{
    is_broadcast_or_multicast_v4, parse_ipv4_packet, rewrite_ipv4_nat, PROTO_TCP, PROTO_UDP,
    TCP_FIN, TCP_RST, TCP_SYN, TCP_ACK,
};
use crate::{CaptureError, CaptureOptions, Result};
use libloading::{Library, Symbol};
use pb_core::config::RuleAction;
use pb_proxy::relay::RelayContext;
use std::ffi::{c_char, c_int, c_uint, c_void, CString};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{debug, info, warn};

/// WinDivert 2.2 WINDIVERT_ADDRESS is 80 bytes.
#[repr(C)]
#[derive(Clone, Copy)]
struct WinDivertAddress {
    timestamp: i64,
    layer_event_flags: u64,
    reserved: [u64; 8],
}

impl WinDivertAddress {
    fn zeroed() -> Self {
        Self {
            timestamp: 0,
            layer_event_flags: 0,
            reserved: [0; 8],
        }
    }

    /// Bit 17 of `layer_event_flags` is `Outbound` in WinDivert 2.2 `WINDIVERT_ADDRESS`.
    fn is_outbound(&self) -> bool {
        ((self.layer_event_flags >> 17) & 1) != 0
    }

    fn flip_direction(&mut self) {
        self.layer_event_flags ^= 1u64 << 17;
    }
}

type WinDivertOpenFn = unsafe extern "C" fn(*const c_char, c_int, i16, u64) -> *mut c_void;
type WinDivertRecvFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void, c_uint, *mut c_uint, *mut WinDivertAddress) -> c_int;
type WinDivertSendFn =
    unsafe extern "C" fn(*mut c_void, *const c_void, c_uint, *mut c_uint, *const WinDivertAddress) -> c_int;
type WinDivertCloseFn = unsafe extern "C" fn(*mut c_void) -> c_int;

const INVALID_HANDLE: *mut c_void = (-1isize) as *mut c_void;

fn load_windivert_lib() -> std::result::Result<Library, libloading::Error> {
    let candidates = [
        "WinDivert.dll",
        "drivers\\windows\\x64\\WinDivert.dll",
        "..\\..\\drivers\\windows\\x64\\WinDivert.dll",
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
    load_windivert_lib().is_ok()
}

fn is_proxy_endpoint(ctx: &RelayContext, ip: Ipv4Addr, port: u16) -> bool {
    let ip_str = ip.to_string();
    ctx.profile
        .proxies
        .iter()
        .any(|p| p.port == port && (p.host == ip_str || (ip.is_loopback() && p.host == "localhost")))
}

pub async fn run(
    ctx: Arc<RelayContext>,
    opts: CaptureOptions,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let lib = Arc::new(load_windivert_lib().map_err(|e| {
        CaptureError::BackendUnavailable(format!(
            "WinDivert.dll not found ({}). Place WinDivert.dll + WinDivert64.sys next to proxybridge.exe or in drivers\\windows\\x64\\, or run with --mode tun.",
            e
        ))
    })?);

    let conntrack = Arc::new(ConnTrack::new());
    let running = Arc::new(AtomicBool::new(true));

    // Bind local TCP relay on 0.0.0.0 so NAT-swapped packets addressed to the host's LAN IP arrive here
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), opts.local_tcp_relay_port);
    let listener = TcpListener::bind(bind_addr).await?;
    info!(
        "Windows Transparent TCP Relay listening on {} (WinDivert 2.2 data-plane active)",
        bind_addr
    );

    // Open WinDivert network-layer handle (outbound TCP/UDP + inbound DNS/relay replies)
    let filter_str = format!(
        "(outbound and (tcp or udp)) or (inbound and udp.SrcPort == 53) or (inbound and (tcp.SrcPort == {} or udp.SrcPort == {}))",
        opts.local_tcp_relay_port, opts.local_udp_relay_port
    );
    let filter = CString::new(filter_str).map_err(|e| CaptureError::Runtime(e.to_string()))?;

    let handle_addr = {
        let handle_raw = unsafe {
            let open: Symbol<WinDivertOpenFn> = lib
                .get(b"WinDivertOpen\0")
                .map_err(|e| CaptureError::Runtime(format!("missing WinDivertOpen: {}", e)))?;
            open(filter.as_ptr(), 0 /* WINDIVERT_LAYER_NETWORK */, 0, 0)
        };
        if handle_raw.is_null() || handle_raw == INVALID_HANDLE {
            return Err(CaptureError::Runtime(
                "WinDivertOpen failed (ensure Administrator privileges and WinDivert64.sys is present)".into(),
            ));
        }
        handle_raw as usize
    };

    // Dedicated ordered packet-interception thread (prevents TCP segment reordering)
    let pkt_lib = Arc::clone(&lib);
    let pkt_ctx = Arc::clone(&ctx);
    let pkt_ct = Arc::clone(&conntrack);
    let pkt_running = Arc::clone(&running);
    let tcp_relay_port = opts.local_tcp_relay_port;
    let udp_relay_port = opts.local_udp_relay_port;

    let packet_thread = std::thread::Builder::new()
        .name("pb-windivert-pkt".into())
        .spawn(move || {
            let handle = handle_addr as *mut c_void;
            let recv_fn: WinDivertRecvFn = match unsafe { pkt_lib.get::<WinDivertRecvFn>(b"WinDivertRecv\0") } {
                Ok(s) => *s,
                Err(_) => return,
            };
            let send_fn: WinDivertSendFn = match unsafe { pkt_lib.get::<WinDivertSendFn>(b"WinDivertSend\0") } {
                Ok(s) => *s,
                Err(_) => return,
            };

            let mut buf = vec![0u8; 65536];
            while pkt_running.load(Ordering::Relaxed) {
                let mut recv_len: c_uint = 0;
                let mut addr = WinDivertAddress::zeroed();
                let ok = unsafe {
                    recv_fn(
                        handle,
                        buf.as_mut_ptr() as *mut c_void,
                        buf.len() as c_uint,
                        &mut recv_len,
                        &mut addr,
                    )
                };
                if ok == 0 || recv_len == 0 {
                    continue;
                }
                let pkt = &mut buf[..recv_len as usize];
                let Some(meta) = parse_ipv4_packet(pkt) else {
                    unsafe {
                        send_fn(handle, pkt.as_ptr() as *const c_void, recv_len, std::ptr::null_mut(), &addr);
                    }
                    continue;
                };

                // 1. Inbound DNS snoop (UDP src port 53)
                if !addr.is_outbound() && meta.proto == PROTO_UDP && meta.src_port == 53 {
                    pkt_ctx
                        .dns_cache
                        .snoop_dns_response(&pkt[meta.payload_offset..meta.total_len]);
                    unsafe {
                        send_fn(handle, pkt.as_ptr() as *const c_void, recv_len, std::ptr::null_mut(), &addr);
                    }
                    continue;
                }

                // 2. Inbound reply from local TCP/UDP relay -> restore original server src IP/port
                if !addr.is_outbound()
                    && ((meta.proto == PROTO_TCP && meta.src_port == tcp_relay_port)
                        || (meta.proto == PROTO_UDP && meta.src_port == udp_relay_port))
                {
                    let is_udp = meta.proto == PROTO_UDP;
                    if let Some(flow) = pkt_ct.lookup_flow(meta.dst_port, is_udp) {
                        rewrite_ipv4_nat(
                            pkt,
                            flow.orig_dest_ip,
                            flow.src_ip,
                            flow.orig_dest_port,
                            flow.src_port,
                        );
                        if !is_udp && (meta.tcp_flags & (TCP_FIN | TCP_RST)) != 0 {
                            pkt_ct.clear_port(flow.src_port, false);
                        }
                    }
                    unsafe {
                        send_fn(handle, pkt.as_ptr() as *const c_void, recv_len, std::ptr::null_mut(), &addr);
                    }
                    continue;
                }

                // 3. Outbound TCP/UDP interception
                if addr.is_outbound() {
                    let is_udp = meta.proto == PROTO_UDP;
                    // Never intercept proxy server itself, multicast/broadcast, or DNS port 53 when !dns_via_proxy
                    if is_broadcast_or_multicast_v4(meta.dst_ip)
                        || is_proxy_endpoint(&pkt_ctx, meta.dst_ip, meta.dst_port)
                        || (meta.dst_port == 53 && !pkt_ctx.profile.dns_via_proxy)
                    {
                        unsafe {
                            send_fn(handle, pkt.as_ptr() as *const c_void, recv_len, std::ptr::null_mut(), &addr);
                        }
                        continue;
                    }

                    // Fresh TCP SYN clears any stale ephemeral port state
                    if !is_udp && (meta.tcp_flags & TCP_SYN) != 0 && (meta.tcp_flags & TCP_ACK) == 0 {
                        pkt_ct.clear_port(meta.src_port, false);
                    }

                    let decision = match pkt_ct.get_decision(meta.src_port, is_udp) {
                        Some(d) => d,
                        None => {
                            let proc_name = crate::process::resolve_process_for_port(
                                IpAddr::V4(meta.src_ip),
                                meta.src_port,
                                is_udp,
                            );
                            let (matched, _dom) = pkt_ctx.route_flow(
                                proc_name.as_deref(),
                                IpAddr::V4(meta.dst_ip),
                                meta.dst_port,
                                None,
                                is_udp,
                            );
                            match matched.action {
                                RuleAction::Block => {
                                    pkt_ct.set_decision(meta.src_port, is_udp, PortDecision::Block);
                                    PortDecision::Block
                                }
                                RuleAction::Direct => {
                                    pkt_ct.set_decision(meta.src_port, is_udp, PortDecision::Direct);
                                    PortDecision::Direct
                                }
                                RuleAction::Proxy => {
                                    pkt_ct.track_flow(TrackedFlow {
                                        src_ip: meta.src_ip,
                                        src_port: meta.src_port,
                                        orig_dest_ip: meta.dst_ip,
                                        orig_dest_port: meta.dst_port,
                                        is_udp,
                                        proxy_config_id: matched.proxy_config_id,
                                        process_name: proc_name,
                                        last_active: Instant::now(),
                                    });
                                    PortDecision::Proxy
                                }
                            }
                        }
                    };

                    match decision {
                        PortDecision::Block => {
                            // Drop packet without re-injecting
                            continue;
                        }
                        PortDecision::Direct => {
                            unsafe {
                                send_fn(handle, pkt.as_ptr() as *const c_void, recv_len, std::ptr::null_mut(), &addr);
                            }
                        }
                        PortDecision::Proxy => {
                            let target_relay_port = if is_udp { udp_relay_port } else { tcp_relay_port };
                            // Swap src/dst IP and redirect dst port to local relay, flipping to inbound
                            rewrite_ipv4_nat(
                                pkt,
                                meta.dst_ip,
                                meta.src_ip,
                                meta.src_port,
                                target_relay_port,
                            );
                            addr.flip_direction();
                            unsafe {
                                send_fn(handle, pkt.as_ptr() as *const c_void, recv_len, std::ptr::null_mut(), &addr);
                            }
                        }
                    }
                }
            }
        })
        .map_err(|e| CaptureError::Runtime(format!("failed to spawn WinDivert thread: {}", e)))?;

    // Background stale cleanup task
    let clean_ctx = Arc::clone(&ctx);
    let clean_ct = Arc::clone(&conntrack);
    let clean_running = Arc::clone(&running);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        while clean_running.load(Ordering::Relaxed) {
            interval.tick().await;
            clean_ctx.dns_cache.prune_expired();
            clean_ct.prune_stale();
        }
    });

    // Main async TCP relay accept loop
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, peer)) => {
                        let Some((orig_dest, proc_name)) = conntrack.lookup_orig_dest(peer.port(), false) else {
                            debug!("Untracked TCP relay connection from {}, closing", peer);
                            continue;
                        };
                        let ctx_clone = Arc::clone(&ctx);
                        tokio::spawn(async move {
                            if let Err(e) = ctx_clone.handle_tcp_stream(stream, orig_dest, proc_name).await {
                                warn!("TCP relay flow {} -> {} ended: {}", peer, orig_dest, e);
                            }
                        });
                    }
                    Err(e) => {
                        warn!("TCP relay accept error: {}", e);
                    }
                }
            }
        }
    }

    running.store(false, Ordering::Relaxed);
    unsafe {
        if let Ok(close) = lib.get::<WinDivertCloseFn>(b"WinDivertClose\0") {
            close(handle_addr as *mut c_void);
        }
    }
    let _ = packet_thread.join();
    Ok(())
}
