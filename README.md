# ProxyBridge (Rust Edition — v5.2)

<p align="center">
  <img src="img/logo.png" alt="ProxyBridge Logo" width="260" />
</p>

ProxyBridge v5.2 is a **pure-Rust, cross-platform universal proxy client** featuring a **dual-mode interception architecture** (Native Transparent Interception + Virtual TUN with Fake-IP), an O(L) pre-compiled domain suffix matcher, multi-domain DNS snooping (with IPv4-mapped IPv6 canonicalization & hostname CRLF injection hardening), per-socket SOCKS5 UDP ASSOCIATE Full Cone NAT, TLS SNI / HTTP Host fallback sniffing, Proxy Chains, and native dual-format rule support (Proxifier `.ppx`/`.xml` & ProxyBridge `.pbprofile`/`.json`).

## Architecture (Cargo Workspace)

```text
proxybridge/
├── Cargo.toml                  # Workspace root
├── proxy-rules.ppx             # Merged, deduplicated & categorized rules (4,404 domains)
├── proxy-rules-classified.md   # Human-readable categorized proxy address reference
└── crates/
    ├── pb-core/                # Config, JSON/PPX parsers, O(L) DomainMatcher, Multi-Domain DNS cache, Fake-IP pool (198.18.0.0/15), TLS SNI & HTTP Host sniffer
    ├── pb-proxy/               # Async Tokio SOCKS5 (CONNECT + UDP ASSOCIATE), HTTP CONNECT, bidirectional relay & proxy tester
    ├── pb-capture/             # Pluggable Dual-Mode Capture: Transparent (WinDivert / Linux eBPF) + TUN (Wintun / /dev/net/tun / macOS utun) + Process resolver
    └── pb-cli/                 # `proxybridge` CLI & Daemon binary
```

## Key Features

- **Dual-Mode Traffic Interception (`--mode auto | transparent | tun`)**:
  - **Transparent Mode**: Dynamically loads `WinDivert.dll` on Windows (with process-level matching via IP Helper API) and eBPF CO-RE on Linux.
  - **TUN + Fake-IP Mode**: Dynamically loads `wintun.dll` on Windows, `/dev/net/tun` on Linux, and `utun` on macOS, backed by an RFC 2544 `198.18.0.0/15` Fake-IP pool for deterministic domain routing.
- **High-Performance Rule Engine (`pb-core`)**:
  - Pre-compiles thousands of rules (such as merged GFWList + Proxifier rules) into hash-based exact/suffix sets (`O(L)` zero-allocation lookup) plus glob wildcard fallback.
- **CDN-Safe Multi-Domain DNS Cache + TLS SNI Sniffing**:
  - Stores up to 8 hostnames per IP to prevent shared CDN IP overwrites, canonicalizes IPv4-mapped IPv6 (`::ffff:a.b.c.d`) addresses, validates DNS/HTTP CONNECT hostnames against CRLF injection, and falls back to TLS ClientHello SNI and HTTP `Host` header sniffing.
- **Per-Socket SOCKS5 UDP ASSOCIATE (Full Cone NAT)**:
  - `Socks5UdpSessionPool` isolates UDP associations per client socket with automatic idle handle reaping for games, voice, P2P, and QUIC.
- **Modern GUI (`pb-gui`)**:
  - Light/Dark theme switching, one-click Proxy URL paste (`socks5://`, `socks4://`, `http://`), in-use proxy deletion warnings, rule reordering & live match tester, and granular connection log filters (Action & TCP/UDP).
- **Native Dual Format Support**:
  - Directly load, validate, test, run, and convert between Proxifier XML (`.ppx` / `.xml`) and ProxyBridge JSON (`.pbprofile` / `.json`).

## Quick Start

```bash
# Build & test the workspace
cargo test --workspace
cargo build --release -p pb-cli

# Inspect the bundled merged proxy rules
cargo run -p pb-cli -- inspect --profile proxy-rules.ppx

# Test rule matching for any domain/process
cargo run -p pb-cli -- match-test --profile proxy-rules.ppx --domain api.claude.ai --process curl.exe

# Test upstream proxy connectivity
cargo run -p pb-cli -- test-proxy --profile proxy-rules.ppx

# Convert Proxifier .ppx <-> ProxyBridge JSON
cargo run -p pb-cli -- convert --input proxy-rules.ppx --output proxy-rules.pbprofile

# Run daemon (auto-selects Transparent or TUN mode; requires Administrator/root)
cargo run --release -p pb-cli -- run --profile proxy-rules.ppx --mode auto
```

## Runtime Driver Requirements (Windows)

ProxyBridge loads capture drivers dynamically at runtime (no SDK needed to compile):
- **Transparent Mode**: Place `WinDivert.dll` and `WinDivert64.sys` (WinDivert 2.2+) next to `proxybridge.exe`.
- **TUN Mode**: Place `wintun.dll` (Wintun 0.14+) next to `proxybridge.exe`.

## License

MIT License — See [LICENSE](LICENSE) for details.
