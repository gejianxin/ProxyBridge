use parking_lot::RwLock;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

pub const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(1800); // 30 min
pub const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortDecision {
    Direct,
    Proxy,
    Block,
}

#[derive(Debug, Clone)]
pub struct TrackedFlow {
    pub src_ip: Ipv4Addr,
    pub src_port: u16,
    pub orig_dest_ip: Ipv4Addr,
    pub orig_dest_port: u16,
    pub is_udp: bool,
    pub proxy_config_id: u32,
    pub process_name: Option<String>,
    pub last_active: Instant,
}

#[derive(Debug, Default)]
struct ConnTrackInner {
    /// Forward table: (src_port, is_udp) -> TrackedFlow
    forward: HashMap<(u16, bool), TrackedFlow>,
    /// Reverse UDP index: (orig_dest_ip, orig_dest_port) -> src_port
    reverse_udp: HashMap<(Ipv4Addr, u16), u16>,
    /// Fast per-port decision cache for TCP/UDP flows
    decisions: HashMap<(u16, bool), (PortDecision, Instant)>,
}

/// Thread-safe connection tracking table & per-port decision cache for Transparent NAT interception.
#[derive(Debug, Default)]
pub struct ConnTrack {
    inner: RwLock<ConnTrackInner>,
}

impl ConnTrack {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get_decision(&self, src_port: u16, is_udp: bool) -> Option<PortDecision> {
        let now = Instant::now();
        let timeout = if is_udp { UDP_IDLE_TIMEOUT } else { TCP_IDLE_TIMEOUT };
        let guard = self.inner.read();
        guard
            .decisions
            .get(&(src_port, is_udp))
            .filter(|(_, ts)| now.duration_since(*ts) < timeout)
            .map(|(d, _)| *d)
    }

    pub fn set_decision(&self, src_port: u16, is_udp: bool, decision: PortDecision) {
        self.inner
            .write()
            .decisions
            .insert((src_port, is_udp), (decision, Instant::now()));
    }

    pub fn clear_port(&self, src_port: u16, is_udp: bool) {
        let mut g = self.inner.write();
        g.decisions.remove(&(src_port, is_udp));
        if let Some(old) = g.forward.remove(&(src_port, is_udp)) {
            if is_udp {
                g.reverse_udp.remove(&(old.orig_dest_ip, old.orig_dest_port));
            }
        }
    }

    pub fn track_flow(&self, flow: TrackedFlow) {
        let mut g = self.inner.write();
        let key = (flow.src_port, flow.is_udp);
        if flow.is_udp {
            g.reverse_udp
                .insert((flow.orig_dest_ip, flow.orig_dest_port), flow.src_port);
        }
        g.decisions
            .insert(key, (PortDecision::Proxy, flow.last_active));
        g.forward.insert(key, flow);
    }

    pub fn lookup_flow(&self, src_port: u16, is_udp: bool) -> Option<TrackedFlow> {
        let mut g = self.inner.write();
        let flow = g.forward.get_mut(&(src_port, is_udp))?;
        flow.last_active = Instant::now();
        Some(flow.clone())
    }

    pub fn lookup_udp_by_dest(&self, orig_dest_ip: Ipv4Addr, orig_dest_port: u16) -> Option<TrackedFlow> {
        let g = self.inner.read();
        let &src_port = g.reverse_udp.get(&(orig_dest_ip, orig_dest_port))?;
        g.forward.get(&(src_port, true)).cloned()
    }

    pub fn lookup_orig_dest(&self, src_port: u16, is_udp: bool) -> Option<(SocketAddr, Option<String>)> {
        self.lookup_flow(src_port, is_udp).map(|f| {
            (
                SocketAddr::new(IpAddr::V4(f.orig_dest_ip), f.orig_dest_port),
                f.process_name,
            )
        })
    }

    pub fn prune_stale(&self) {
        let now = Instant::now();
        let mut g = self.inner.write();
        let mut removed_udp = Vec::new();
        g.forward.retain(|&(_, is_udp), flow| {
            let limit = if is_udp { UDP_IDLE_TIMEOUT } else { TCP_IDLE_TIMEOUT };
            let keep = now.duration_since(flow.last_active) < limit;
            if !keep && is_udp {
                removed_udp.push((flow.orig_dest_ip, flow.orig_dest_port));
            }
            keep
        });
        for k in removed_udp {
            g.reverse_udp.remove(&k);
        }
        g.decisions.retain(|&(_, is_udp), (_, ts)| {
            let limit = if is_udp { UDP_IDLE_TIMEOUT } else { TCP_IDLE_TIMEOUT };
            now.duration_since(*ts) < limit
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_conntrack_forward_and_reverse() {
        let ct = ConnTrack::new();
        let flow = TrackedFlow {
            src_ip: Ipv4Addr::new(192, 168, 1, 5),
            src_port: 50001,
            orig_dest_ip: Ipv4Addr::new(1, 1, 1, 1),
            orig_dest_port: 443,
            is_udp: true,
            proxy_config_id: 100,
            process_name: Some("curl.exe".into()),
            last_active: Instant::now(),
        };
        ct.track_flow(flow);

        assert_eq!(ct.get_decision(50001, true), Some(PortDecision::Proxy));
        let rev = ct
            .lookup_udp_by_dest(Ipv4Addr::new(1, 1, 1, 1), 443)
            .expect("reverse lookup");
        assert_eq!(rev.src_port, 50001);

        ct.clear_port(50001, true);
        assert_eq!(ct.get_decision(50001, true), None);
        assert!(ct.lookup_udp_by_dest(Ipv4Addr::new(1, 1, 1, 1), 443).is_none());
    }
}
