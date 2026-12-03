use crate::packet::{
    build_fake_ip_dns_reply, parse_dns_query_a, parse_dns_query_qtype, parse_ipv4_packet,
    PROTO_TCP, PROTO_UDP,
};
use pb_core::fakeip::FakeIpPool;
use pb_proxy::relay::RelayContext;
use std::net::IpAddr;
use std::sync::Arc;
use tracing::debug;

/// Result of handling one outbound IP packet read from a TUN interface.
pub enum TunAction {
    /// Immediately inject this synthesized reply packet back into the TUN interface (e.g. Fake-IP DNS).
    InjectReply(Vec<u8>),
    /// Packet handled / logged asynchronously or ignored.
    Handled,
}

/// Platform-agnostic TUN packet handler shared by Windows (Wintun), Linux (/dev/net/tun), and macOS (utun).
pub struct TunPacketHandler {
    ctx: Arc<RelayContext>,
}

impl TunPacketHandler {
    pub fn new(ctx: Arc<RelayContext>) -> Self {
        Self { ctx }
    }

    /// Processes a single raw L3 IPv4 packet read from the TUN ring.
    pub fn handle_outbound_packet(&self, pkt: &[u8]) -> TunAction {
        let Some(meta) = parse_ipv4_packet(pkt) else {
            return TunAction::Handled;
        };

        // 1. Intercept DNS queries on UDP port 53
        if meta.proto == PROTO_UDP && meta.dst_port == 53 {
            let dns_payload = &pkt[meta.payload_offset..meta.total_len];
            // Block non-A/AAAA DNS queries (e.g. HTTPS/SVCB/TXT) when configured (Proxifier 4.11+ parity)
            if self.ctx.profile.block_non_a_aaaa_dns {
                if let Some(qtype) = parse_dns_query_qtype(dns_payload) {
                    if qtype != 1 /* A */ && qtype != 28 /* AAAA */ {
                        debug!("Blocked non-A/AAAA DNS query (QTYPE={})", qtype);
                        return TunAction::Handled;
                    }
                }
            }
            if let Some((domain, _)) = parse_dns_query_a(dns_payload) {
                let fake_ip = self.ctx.fake_ip.allocate(&domain);
                if let Some(reply) = build_fake_ip_dns_reply(pkt, fake_ip) {
                    debug!("TUN Fake-IP DNS: {} -> {}", domain, fake_ip);
                    return TunAction::InjectReply(reply);
                }
            }
            return TunAction::Handled;
        }

        // 2. Resolve Fake-IP (if any) back to exact domain and evaluate rules
        let is_udp = meta.proto == PROTO_UDP;
        if meta.proto == PROTO_TCP || is_udp {
            let fake_dom = if FakeIpPool::is_fake_ip(meta.dst_ip) {
                self.ctx.fake_ip.lookup_domain(meta.dst_ip)
            } else {
                None
            };
            let (decision, domain) = self.ctx.route_flow(
                None,
                IpAddr::V4(meta.dst_ip),
                meta.dst_port,
                fake_dom,
                is_udp,
            );
            debug!(
                proto = if is_udp { "UDP" } else { "TCP" },
                src = %format!("{}:{}", meta.src_ip, meta.src_port),
                dst = %format!("{}:{}", meta.dst_ip, meta.dst_port),
                domain = domain.as_deref().unwrap_or("-"),
                action = ?decision.action,
                rule = %decision.rule_name,
                "TUN packet routed"
            );
        }

        TunAction::Handled
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::build_ipv4_udp_packet;
    use pb_core::config::Profile;
    use std::net::Ipv4Addr;

    #[test]
    fn test_tun_handler_synthesizes_fake_ip_dns() {
        let ctx = RelayContext::new(Profile::default());
        let handler = TunPacketHandler::new(Arc::clone(&ctx));

        let mut dns_q = vec![
            0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        dns_q.extend_from_slice(&[6]);
        dns_q.extend_from_slice(b"github");
        dns_q.extend_from_slice(&[3]);
        dns_q.extend_from_slice(b"com");
        dns_q.extend_from_slice(&[0, 0x00, 0x01, 0x00, 0x01]);

        let pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            55555,
            53,
            &dns_q,
        );

        match handler.handle_outbound_packet(&pkt) {
            TunAction::InjectReply(reply) => {
                let rm = parse_ipv4_packet(&reply).unwrap();
                assert_eq!(rm.src_port, 53);
                assert_eq!(rm.dst_port, 55555);
                let fake_ip = ctx.fake_ip.allocate("github.com");
                assert!(FakeIpPool::is_fake_ip(fake_ip));
                assert_eq!(ctx.fake_ip.lookup_domain(fake_ip).as_deref(), Some("github.com"));
            }
            TunAction::Handled => panic!("expected synthesized Fake-IP DNS reply"),
        }
    }
}
