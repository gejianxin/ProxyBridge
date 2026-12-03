use crate::{connect_via_chain, connect_via_proxy, Result, TargetAddr};
use pb_core::config::{Profile, ProxyTarget, RuleAction};
use pb_core::dns::MultiDomainDnsCache;
use pb_core::fakeip::FakeIpPool;
use pb_core::matcher::RuleEngine;
use pb_core::sniffer::sniff_hostname;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, info, warn};

/// Shared runtime state passed to both Transparent and TUN capture backends.
pub struct RelayContext {
    pub profile: Profile,
    pub engine: RuleEngine,
    pub dns_cache: Arc<MultiDomainDnsCache>,
    pub fake_ip: Arc<FakeIpPool>,
    pub connect_timeout: Duration,
    pub active_flows: AtomicU64,
    pub total_flows: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
}

impl RelayContext {
    pub fn new(profile: Profile) -> Arc<Self> {
        let engine = RuleEngine::compile(&profile.rules);
        Arc::new(Self {
            profile,
            engine,
            dns_cache: Arc::new(MultiDomainDnsCache::default()),
            fake_ip: Arc::new(FakeIpPool::new()),
            connect_timeout: Duration::from_secs(10),
            active_flows: AtomicU64::new(0),
            total_flows: AtomicU64::new(0),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
        })
    }

    /// Resolves candidate domains for `dest_ip` from Fake-IP pool, Multi-Domain DNS cache,
    /// and optional SNI/Host sniffing, then evaluates the pre-compiled rule engine.
    pub fn route_flow(
        &self,
        process_name: Option<&str>,
        dest_ip: IpAddr,
        dest_port: u16,
        sniffed_host: Option<String>,
        is_udp: bool,
    ) -> (pb_core::matcher::MatchDecision, Option<String>) {
        let mut candidates = Vec::new();
        if let Some(h) = sniffed_host {
            candidates.push(h);
        }
        if let IpAddr::V4(v4) = dest_ip {
            if FakeIpPool::is_fake_ip(v4) {
                if let Some(d) = self.fake_ip.lookup_domain(v4) {
                    if !candidates.contains(&d) {
                        candidates.push(d);
                    }
                }
            }
        }
        for d in self.dns_cache.lookup_all(dest_ip) {
            if !candidates.contains(&d) {
                candidates.push(d);
            }
        }

        let decision = self
            .engine
            .evaluate(process_name, Some(dest_ip), &candidates, dest_port, is_udp);
        let preferred_domain = candidates.into_iter().next();
        (decision, preferred_domain)
    }

    /// Relays an accepted client TCP stream to `orig_dest` using SNI/Host sniffing,
    /// Proxy Chains, and optional Leak Prevention Mode.
    pub async fn handle_tcp_stream(
        self: Arc<Self>,
        mut client: TcpStream,
        orig_dest: SocketAddr,
        process_name: Option<String>,
    ) -> Result<()> {
        self.active_flows.fetch_add(1, Ordering::Relaxed);
        self.total_flows.fetch_add(1, Ordering::Relaxed);

        let result = self
            .handle_tcp_inner(&mut client, orig_dest, process_name.as_deref())
            .await;

        self.active_flows.fetch_sub(1, Ordering::Relaxed);
        result
    }

    async fn handle_tcp_inner(
        &self,
        client: &mut TcpStream,
        orig_dest: SocketAddr,
        process_name: Option<&str>,
    ) -> Result<()> {
        let mut initial_buf = vec![0u8; 2048];
        let initial_len = match tokio::time::timeout(
            Duration::from_millis(120),
            client.read(&mut initial_buf),
        )
        .await
        {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => 0,
        };
        initial_buf.truncate(initial_len);
        let sniffed = if initial_len > 0 {
            sniff_hostname(&initial_buf)
        } else {
            None
        };

        let (decision, domain) = self.route_flow(
            process_name,
            orig_dest.ip(),
            orig_dest.port(),
            sniffed,
            false,
        );

        let mut upstream = match decision.action {
            RuleAction::Block => {
                if self.profile.traffic_logging {
                    info!(
                        proc = process_name.unwrap_or("-"),
                        dest = %orig_dest,
                        domain = domain.as_deref().unwrap_or("-"),
                        rule = %decision.rule_name,
                        "BLOCK TCP"
                    );
                }
                return Ok(());
            }
            RuleAction::Direct => {
                if self.profile.traffic_logging {
                    debug!(
                        proc = process_name.unwrap_or("-"),
                        dest = %orig_dest,
                        domain = domain.as_deref().unwrap_or("-"),
                        rule = %decision.rule_name,
                        "DIRECT TCP"
                    );
                }
                TcpStream::connect(orig_dest).await?
            }
            RuleAction::Proxy => match self.profile.resolve_proxy_target(decision.proxy_config_id) {
                Some(ProxyTarget::Single(proxy)) => {
                    let target = TargetAddr::from_ip_or_domain(
                        orig_dest.ip(),
                        orig_dest.port(),
                        domain.as_deref(),
                        proxy.send_domain_to_proxy,
                    );
                    if self.profile.traffic_logging {
                        info!(
                            proc = process_name.unwrap_or("-"),
                            dest = %orig_dest,
                            domain = domain.as_deref().unwrap_or("-"),
                            proxy = %format!("{}:{}", proxy.host, proxy.port),
                            rule = %decision.rule_name,
                            "PROXY TCP"
                        );
                    }
                    connect_via_proxy(proxy, &target, self.connect_timeout).await?
                }
                Some(ProxyTarget::Chain(chain)) => {
                    let target = TargetAddr::from_ip_or_domain(
                        orig_dest.ip(),
                        orig_dest.port(),
                        domain.as_deref(),
                        true,
                    );
                    if self.profile.traffic_logging {
                        info!(
                            proc = process_name.unwrap_or("-"),
                            dest = %orig_dest,
                            domain = domain.as_deref().unwrap_or("-"),
                            chain = %chain.name,
                            chain_type = ?chain.chain_type,
                            rule = %decision.rule_name,
                            "CHAIN TCP"
                        );
                    }
                    connect_via_chain(&self.profile, chain, &target, self.connect_timeout).await?
                }
                None => {
                    if self.profile.leak_prevention {
                        warn!(
                            "LeakPreventionMode blocked {}:{} (rule '{}' has no valid proxy)",
                            orig_dest.ip(),
                            orig_dest.port(),
                            decision.rule_name
                        );
                        return Ok(());
                    }
                    warn!(
                        "Rule '{}' matched PROXY but no proxy config found; falling back to DIRECT",
                        decision.rule_name
                    );
                    TcpStream::connect(orig_dest).await?
                }
            },
        };

        let _ = upstream.set_nodelay(true);
        if !initial_buf.is_empty() {
            upstream.write_all(&initial_buf).await?;
            self.bytes_up
                .fetch_add(initial_buf.len() as u64, Ordering::Relaxed);
        }

        if let Ok((up, down)) = tokio::io::copy_bidirectional(client, &mut upstream).await {
            self.bytes_up.fetch_add(up, Ordering::Relaxed);
            self.bytes_down.fetch_add(down, Ordering::Relaxed);
        }
        Ok(())
    }
}
