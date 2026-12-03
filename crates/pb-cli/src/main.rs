use clap::{Parser, Subcommand, ValueEnum};
use pb_capture::{run_capture, CaptureOptions};
use pb_core::config::CaptureMode;
use pb_core::matcher::RuleEngine;
use pb_core::parser::{load_profile_file, save_profile_file};
use pb_proxy::relay::RelayContext;
use pb_proxy::test_proxy;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;
use tokio::sync::watch;
use tracing::{error, info};

#[derive(Parser, Debug)]
#[command(
    name = "proxybridge",
    version,
    about = "ProxyBridge (Rust) — Dual-mode (Transparent + TUN/Fake-IP) universal proxy client"
)]
struct Cli {
    /// Increase log verbosity (-v = debug, -vv = trace)
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    verbose: u8,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum ModeArg {
    Auto,
    Transparent,
    Tun,
}

impl From<ModeArg> for CaptureMode {
    fn from(m: ModeArg) -> Self {
        match m {
            ModeArg::Auto => CaptureMode::Auto,
            ModeArg::Transparent => CaptureMode::Transparent,
            ModeArg::Tun => CaptureMode::Tun,
        }
    }
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start ProxyBridge daemon with a .ppx / .xml / .pbprofile / .json profile
    Run {
        #[arg(short, long, default_value = "proxy-rules.ppx")]
        profile: PathBuf,
        #[arg(short, long, value_enum, default_value_t = ModeArg::Auto)]
        mode: ModeArg,
        #[arg(long, default_value_t = 34010)]
        tcp_port: u16,
        #[arg(long, default_value_t = 34011)]
        udp_port: u16,
        #[arg(long, default_value = "ProxyBridge")]
        tun_name: String,
    },
    /// Inspect and validate a profile file (.ppx / .xml / .pbprofile / .json)
    Inspect {
        #[arg(short, long, default_value = "proxy-rules.ppx")]
        profile: PathBuf,
    },
    /// Test rule evaluation for a domain/IP/process/port combination
    MatchTest {
        #[arg(short, long, default_value = "proxy-rules.ppx")]
        profile: PathBuf,
        #[arg(short, long)]
        domain: Option<String>,
        #[arg(short, long)]
        ip: Option<IpAddr>,
        #[arg(short = 'a', long)]
        process: Option<String>,
        #[arg(long, default_value_t = 443)]
        port: u16,
        #[arg(long)]
        udp: bool,
    },
    /// Test upstream SOCKS5/HTTP proxy connectivity defined in the profile
    TestProxy {
        #[arg(short, long, default_value = "proxy-rules.ppx")]
        profile: PathBuf,
        #[arg(long, default_value = "example.com")]
        host: String,
        #[arg(long, default_value_t = 80)]
        port: u16,
        #[arg(long, default_value_t = 5)]
        timeout_secs: u64,
    },
    /// Convert between Proxifier XML (.ppx/.xml) and ProxyBridge JSON (.pbprofile/.json)
    Convert {
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Download, validate, and save a remote profile (.ppx / .json) from URL (Profile Auto-Update)
    UpdateProfile {
        #[arg(short, long)]
        url: String,
        #[arg(short, long, default_value = "proxy-rules.ppx")]
        output: PathBuf,
    },
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    let filter = match cli.verbose {
        0 => "info",
        1 => "debug",
        _ => "trace",
    };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(filter)),
        )
        .init();

    match cli.command {
        Commands::Run {
            profile,
            mode,
            tcp_port,
            udp_port,
            tun_name,
        } => {
            let prof = match load_profile_file(&profile) {
                Ok(p) => p,
                Err(e) => {
                    error!("Failed to load profile '{}': {}", profile.display(), e);
                    return std::process::ExitCode::FAILURE;
                }
            };
            let ctx = RelayContext::new(prof);
            info!(
                "Loaded profile '{}': {} proxies, {} rules ({} compiled domains)",
                profile.display(),
                ctx.profile.proxies.len(),
                ctx.engine.rule_count(),
                ctx.engine.total_compiled_domains()
            );

            let (tx, rx) = watch::channel(false);
            tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    info!("Received Ctrl+C, shutting down...");
                    let _ = tx.send(true);
                }
            });

            let opts = CaptureOptions {
                mode: mode.into(),
                local_tcp_relay_port: tcp_port,
                local_udp_relay_port: udp_port,
                tun_name,
                ..CaptureOptions::default()
            };

            if let Err(e) = run_capture(ctx, opts, rx).await {
                error!("Capture backend error: {}", e);
                return std::process::ExitCode::FAILURE;
            }
        }
        Commands::Inspect { profile } => {
            let prof = match load_profile_file(&profile) {
                Ok(p) => p,
                Err(e) => {
                    error!("Failed to parse '{}': {}", profile.display(), e);
                    return std::process::ExitCode::FAILURE;
                }
            };
            let engine = RuleEngine::compile(&prof.rules);
            println!("Profile: {}", profile.display());
            println!(
                "  Security:         LeakPrevention={} | BlockNonAAAADns={} | DnsViaProxy={}",
                prof.leak_prevention, prof.block_non_a_aaaa_dns, prof.dns_via_proxy
            );
            println!("  Proxies:          {}", prof.proxies.len());
            for p in &prof.proxies {
                println!(
                    "    - [id={}] {:?} {}:{} (send_domain={})",
                    p.id, p.proxy_type, p.host, p.port, p.send_domain_to_proxy
                );
            }
            if !prof.chains.is_empty() {
                println!("  Proxy Chains:     {}", prof.chains.len());
                for c in &prof.chains {
                    println!(
                        "    - [id={}] '{}' ({:?}) -> {:?}",
                        c.id, c.name, c.chain_type, c.proxy_ids
                    );
                }
            }
            println!("  Rules:            {}", prof.rules.len());
            println!("  Compiled Domains: {}", engine.total_compiled_domains());
            for r in &prof.rules {
                println!(
                    "    - [{}] {:36} | {:?} (proxy_id={}) | proc='{}'",
                    if r.enabled { "ON " } else { "OFF" },
                    r.name,
                    r.action,
                    r.proxy_config_id,
                    r.process_names
                );
            }
        }
        Commands::MatchTest {
            profile,
            domain,
            ip,
            process,
            port,
            udp,
        } => {
            let prof = match load_profile_file(&profile) {
                Ok(p) => p,
                Err(e) => {
                    error!("Failed to parse '{}': {}", profile.display(), e);
                    return std::process::ExitCode::FAILURE;
                }
            };
            let engine = RuleEngine::compile(&prof.rules);
            let domains: Vec<String> = domain.into_iter().collect();
            let decision = engine.evaluate(process.as_deref(), ip, &domains, port, udp);
            println!(
                "Decision: {:?} | Rule: '{}' (id={}) | ProxyConfigId: {}",
                decision.action, decision.rule_name, decision.rule_id, decision.proxy_config_id
            );
        }
        Commands::TestProxy {
            profile,
            host,
            port,
            timeout_secs,
        } => {
            let prof = match load_profile_file(&profile) {
                Ok(p) => p,
                Err(e) => {
                    error!("Failed to parse '{}': {}", profile.display(), e);
                    return std::process::ExitCode::FAILURE;
                }
            };
            if prof.proxies.is_empty() {
                error!("No proxy servers configured in '{}'", profile.display());
                return std::process::ExitCode::FAILURE;
            }
            let mut all_ok = true;
            for p in &prof.proxies {
                let res = test_proxy(p, &host, port, Duration::from_secs(timeout_secs)).await;
                println!(
                    "[id={}] {:?} {}:{} -> {}",
                    p.id, p.proxy_type, p.host, p.port, res.detail
                );
                if !res.tunnel_ok {
                    all_ok = false;
                }
            }
            if !all_ok {
                return std::process::ExitCode::FAILURE;
            }
        }
        Commands::Convert { input, output } => {
            let prof = match load_profile_file(&input) {
                Ok(p) => p,
                Err(e) => {
                    error!("Failed to parse '{}': {}", input.display(), e);
                    return std::process::ExitCode::FAILURE;
                }
            };
            if let Err(e) = save_profile_file(&output, &prof) {
                error!("Failed to write '{}': {}", output.display(), e);
                return std::process::ExitCode::FAILURE;
            }
            println!(
                "Converted '{}' -> '{}' ({} proxies, {} rules)",
                input.display(),
                output.display(),
                prof.proxies.len(),
                prof.rules.len()
            );
        }
        Commands::UpdateProfile { url, output } => {
            info!("Fetching remote profile from '{}'", url);
            let out = std::process::Command::new("curl")
                .args(["-fsSL", "--max-time", "20", &url])
                .output();
            let raw = match out {
                Ok(res) if res.status.success() => String::from_utf8_lossy(&res.stdout).to_string(),
                Ok(res) => {
                    error!(
                        "Failed to fetch '{}': {}",
                        url,
                        String::from_utf8_lossy(&res.stderr).trim()
                    );
                    return std::process::ExitCode::FAILURE;
                }
                Err(e) => {
                    error!("Failed to invoke curl: {}", e);
                    return std::process::ExitCode::FAILURE;
                }
            };
            let prof = match pb_core::parser::parse_profile_str(&raw) {
                Ok(p) => p,
                Err(e) => {
                    error!("Downloaded content is not a valid .ppx or .json profile: {}", e);
                    return std::process::ExitCode::FAILURE;
                }
            };
            if let Err(e) = save_profile_file(&output, &prof) {
                error!("Failed to save '{}': {}", output.display(), e);
                return std::process::ExitCode::FAILURE;
            }
            println!(
                "Updated '{}' from '{}' ({} proxies, {} chains, {} rules)",
                output.display(),
                url,
                prof.proxies.len(),
                prof.chains.len(),
                prof.rules.len()
            );
        }
    }

    std::process::ExitCode::SUCCESS
}
