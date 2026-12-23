#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod theme;

use eframe::egui::{self, Color32, Margin, RichText, Stroke};
use parking_lot::Mutex;
use pb_capture::{run_capture, transparent, tun, CaptureOptions};
use pb_core::config::{
    CaptureMode, ChainType, Profile, ProxyChain, ProxyConfig, ProxyType, Rule, RuleAction,
    RuleProtocol,
};
use pb_core::matcher::RuleEngine;
use pb_core::parser::{load_profile_file, parse_profile_str, save_profile_file};
use pb_proxy::relay::RelayContext;
use pb_proxy::test_proxy;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use theme::{apply_theme, badge, card_frame, kpi_card, setup_fonts, Palette};
use tokio::sync::watch;

const MAX_LOG_LINES: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Dashboard,
    Proxies,
    Rules,
    Logs,
}

struct SharedLogs {
    lines: Mutex<VecDeque<String>>,
}

impl SharedLogs {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            lines: Mutex::new(VecDeque::with_capacity(MAX_LOG_LINES)),
        })
    }

    fn push(&self, msg: impl Into<String>) {
        let mut g = self.lines.lock();
        if g.len() >= MAX_LOG_LINES {
            g.pop_front();
        }
        g.push_back(msg.into());
    }

    fn clear(&self) {
        self.lines.lock().clear();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogActionFilter {
    All,
    Proxy,
    Direct,
    DirectNoRule,
    Block,
    WarnErr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogProtoFilter {
    All,
    Tcp,
    Udp,
}

struct ProxyBridgeApp {
    rt: Arc<tokio::runtime::Runtime>,
    dark_mode: bool,
    tab: Tab,
    profile_path: String,
    export_path: String,
    profile: Profile,
    compiled_domains: usize,
    capture_mode: CaptureMode,
    tcp_port: u16,
    udp_port: u16,
    tun_name: String,

    running: bool,
    shutdown_tx: Option<watch::Sender<bool>>,
    relay_ctx: Option<Arc<RelayContext>>,
    engine_status: Arc<Mutex<String>>,

    transparent_avail: bool,
    tun_avail: bool,

    test_host: String,
    test_port: u16,
    proxy_test_status: Arc<Mutex<String>>,

    new_proxy_name: String,
    new_proxy_type: ProxyType,
    new_proxy_host: String,
    new_proxy_port: String,
    new_proxy_user: String,
    new_proxy_pass: String,
    new_proxy_ua: String,
    paste_proxy_url: String,
    paste_proxy_err: String,
    pending_delete_proxy: Option<usize>,

    new_chain_name: String,
    new_chain_type: ChainType,
    new_chain_ids: String,

    last_sample: Instant,
    prev_bytes_up: u64,
    prev_bytes_down: u64,
    up_history_kbps: VecDeque<f32>,
    down_history_kbps: VecDeque<f32>,

    log_font_size: f32,
    log_filter: String,
    log_action_filter: LogActionFilter,
    log_proto_filter: LogProtoFilter,
    rule_search: String,

    match_domain: String,
    match_process: String,
    match_port: u16,
    match_udp: bool,
    match_verdict: Option<(RuleAction, String)>,

    new_rule_name: String,
    new_rule_proc: String,
    new_rule_domains: String,
    new_rule_action: RuleAction,

    logs: Arc<SharedLogs>,
}

impl ProxyBridgeApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        setup_fonts(&cc.egui_ctx);
        apply_theme(&cc.egui_ctx, true);

        let rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("failed to build Tokio runtime"),
        );
        let logs = SharedLogs::new();
        let default_path = "proxy-rules.ppx".to_string();
        let (profile, compiled_domains) = if PathBuf::from(&default_path).exists() {
            match load_profile_file(&default_path) {
                Ok(p) => {
                    let count = RuleEngine::compile(&p.rules).total_compiled_domains();
                    logs.push(format!(
                        "[PROFILE] Loaded '{}' ({} proxies, {} rules, {} compiled domains)",
                        default_path,
                        p.proxies.len(),
                        p.rules.len(),
                        count
                    ));
                    (p, count)
                }
                Err(e) => {
                    logs.push(format!("[WARN] Failed to load '{}': {}", default_path, e));
                    (Profile::default(), 0)
                }
            }
        } else {
            logs.push("[INIT] Ready. Load a .ppx / .xml / .pbprofile / .json profile to begin.");
            (Profile::default(), 0)
        };

        let transparent_avail = transparent::is_available();
        let tun_avail = tun::is_available();
        logs.push(format!(
            "[DRIVERS] Transparent={} | TUN={}",
            if transparent_avail { "READY" } else { "MISSING" },
            if tun_avail { "READY" } else { "MISSING" }
        ));

        Self {
            rt,
            dark_mode: true,
            tab: Tab::Dashboard,
            profile_path: default_path,
            export_path: "proxy-rules.pbprofile".into(),
            profile,
            compiled_domains,
            capture_mode: CaptureMode::Auto,
            tcp_port: 34010,
            udp_port: 34011,
            tun_name: "ProxyBridge".into(),
            running: false,
            shutdown_tx: None,
            relay_ctx: None,
            engine_status: Arc::new(Mutex::new("已停止".into())),
            transparent_avail,
            tun_avail,
            test_host: "example.com".into(),
            test_port: 80,
            proxy_test_status: Arc::new(Mutex::new(String::new())),
            new_proxy_name: "Local SOCKS5".into(),
            new_proxy_type: ProxyType::Socks5,
            new_proxy_host: "127.0.0.1".into(),
            new_proxy_port: "7898".into(),
            new_proxy_user: String::new(),
            new_proxy_pass: String::new(),
            new_proxy_ua: String::new(),
            paste_proxy_url: String::new(),
            paste_proxy_err: String::new(),
            pending_delete_proxy: None,
            new_chain_name: "Failover Chain".into(),
            new_chain_type: ChainType::Redundancy,
            new_chain_ids: "100".into(),
            last_sample: Instant::now(),
            prev_bytes_up: 0,
            prev_bytes_down: 0,
            up_history_kbps: VecDeque::from(vec![0.0; 60]),
            down_history_kbps: VecDeque::from(vec![0.0; 60]),
            log_font_size: 12.5,
            log_filter: String::new(),
            log_action_filter: LogActionFilter::All,
            log_proto_filter: LogProtoFilter::All,
            rule_search: String::new(),
            match_domain: "api.claude.ai".into(),
            match_process: "curl.exe".into(),
            match_port: 443,
            match_udp: false,
            match_verdict: None,
            new_rule_name: "Custom Rule".into(),
            new_rule_proc: "*".into(),
            new_rule_domains: "*.example.com".into(),
            new_rule_action: RuleAction::Proxy,
            logs,
        }
    }

    fn recompute_compiled_domains(&mut self) {
        self.compiled_domains = RuleEngine::compile(&self.profile.rules).total_compiled_domains();
    }

    fn start_engine(&mut self) {
        if self.running {
            return;
        }
        let ctx = RelayContext::new(self.profile.clone());
        let opts = CaptureOptions {
            mode: self.capture_mode,
            local_tcp_relay_port: self.tcp_port,
            local_udp_relay_port: self.udp_port,
            tun_name: self.tun_name.clone(),
            ..CaptureOptions::default()
        };
        let (tx, rx) = watch::channel(false);
        self.shutdown_tx = Some(tx);
        self.relay_ctx = Some(Arc::clone(&ctx));
        self.running = true;
        *self.engine_status.lock() = format!("运行中 ({:?})", self.capture_mode);
        self.logs.push(format!(
            "[ENGINE] Starting ProxyBridge in {:?} mode (TCP:{}, UDP:{}, TUN:{})",
            self.capture_mode, self.tcp_port, self.udp_port, self.tun_name
        ));

        let logs = Arc::clone(&self.logs);
        let status = Arc::clone(&self.engine_status);
        self.rt.spawn(async move {
            match run_capture(ctx, opts, rx).await {
                Ok(()) => {
                    logs.push("[ENGINE] Stopped cleanly.");
                    *status.lock() = "已停止".into();
                }
                Err(e) => {
                    logs.push(format!("[ERROR] Capture backend failed: {}", e));
                    *status.lock() = "启动失败".into();
                }
            }
        });
    }

    fn stop_engine(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        self.running = false;
        self.relay_ctx = None;
        *self.engine_status.lock() = "已停止".into();
        self.logs.push("[ENGINE] Stop signal sent.");
    }

    fn sample_throughput(&mut self) {
        if self.last_sample.elapsed() >= Duration::from_secs(1) {
            let (cur_up, cur_down) = self
                .relay_ctx
                .as_ref()
                .map(|c| {
                    (
                        c.bytes_up.load(Ordering::Relaxed),
                        c.bytes_down.load(Ordering::Relaxed),
                    )
                })
                .unwrap_or((0, 0));
            let dt = self.last_sample.elapsed().as_secs_f32().max(0.1);
            let up_kbps = cur_up.saturating_sub(self.prev_bytes_up) as f32 / 1024.0 / dt;
            let down_kbps = cur_down.saturating_sub(self.prev_bytes_down) as f32 / 1024.0 / dt;
            self.prev_bytes_up = cur_up;
            self.prev_bytes_down = cur_down;
            self.last_sample = Instant::now();
            if self.up_history_kbps.len() >= 60 {
                self.up_history_kbps.pop_front();
                self.down_history_kbps.pop_front();
            }
            self.up_history_kbps.push_back(up_kbps);
            self.down_history_kbps.push_back(down_kbps);
        }
    }

    fn ui_sidebar(&mut self, ctx: &egui::Context, p: &Palette) {
        egui::SidePanel::left("sidebar")
            .resizable(false)
            .exact_width(216.0)
            .frame(
                egui::Frame::none()
                    .fill(p.bg_sidebar)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .inner_margin(Margin::symmetric(14.0, 18.0)),
            )
            .show(ctx, |ui| {
                // Brand header
                ui.horizontal(|ui| {
                    ui.label(RichText::new("◆").color(p.accent).size(20.0));
                    ui.label(RichText::new("ProxyBridge").color(p.text_primary).strong().size(18.0));
                    badge(ui, "v5.1", p.accent, p.accent_soft);
                });
                ui.label(RichText::new("Rust Dual-Mode Proxy").color(p.text_muted).size(11.5));
                ui.add_space(16.0);

                // Hero Start / Stop CTA button
                let status_str = self.engine_status.lock().clone();
                let (btn_text, btn_bg, btn_fg) = if self.running {
                    ("■  停止代理引擎", p.rose, Color32::WHITE)
                } else {
                    ("▶  启动代理引擎", p.emerald, Color32::from_rgb(10, 20, 15))
                };
                let hero_btn = egui::Button::new(RichText::new(btn_text).color(btn_fg).strong().size(13.5))
                    .fill(btn_bg)
                    .rounding(egui::Rounding::same(10.0))
                    .min_size(egui::vec2(ui.available_width(), 38.0));
                if ui.add(hero_btn).clicked() {
                    if self.running {
                        self.stop_engine();
                    } else {
                        self.start_engine();
                    }
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let dot_col = if self.running { p.emerald } else { p.text_muted };
                    ui.label(RichText::new("●").color(dot_col).size(10.0));
                    ui.label(RichText::new(status_str).color(p.text_secondary).size(12.0));
                });

                ui.add_space(18.0);
                ui.label(RichText::new("NAVIGATION").color(p.text_muted).strong().size(10.5));
                ui.add_space(4.0);

                let nav_items = [
                    (Tab::Dashboard, "◈  概览面板  Dashboard"),
                    (Tab::Proxies, "⇄  代理与链  Proxies"),
                    (Tab::Rules, "≡  分流规则  Rules"),
                    (Tab::Logs, "▤  运行日志  Logs"),
                ];
                for (tab, label) in nav_items {
                    let selected = self.tab == tab;
                    let fill = if selected { p.accent_soft } else { Color32::TRANSPARENT };
                    let text_col = if selected { p.accent } else { p.text_secondary };
                    let stroke = if selected {
                        Stroke::new(1.0_f32, p.accent)
                    } else {
                        Stroke::NONE
                    };
                    let btn = egui::Button::new(
                        RichText::new(label)
                            .color(text_col)
                            .size(13.0)
                            .strong(),
                    )
                    .fill(fill)
                    .stroke(stroke)
                    .rounding(egui::Rounding::same(8.0))
                    .min_size(egui::vec2(ui.available_width(), 34.0));
                    if ui.add(btn).clicked() {
                        self.tab = tab;
                    }
                }

                // Bottom footer: Driver status + Theme toggle
                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    let theme_label = if self.dark_mode {
                        "☀  切换浅色主题"
                    } else {
                        "☾  切换深色主题"
                    };
                    let tbtn = egui::Button::new(RichText::new(theme_label).color(p.text_secondary).size(12.0))
                        .fill(p.bg_card)
                        .min_size(egui::vec2(ui.available_width(), 30.0));
                    if ui.add(tbtn).clicked() {
                        self.dark_mode = !self.dark_mode;
                    }

                    ui.add_space(8.0);
                    egui::Frame::none()
                        .fill(p.bg_card)
                        .stroke(Stroke::new(1.0_f32, p.border))
                        .rounding(egui::Rounding::same(8.0))
                        .inner_margin(Margin::same(10.0))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.label(RichText::new("本地驱动状态").color(p.text_muted).size(11.0));
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                let c1 = if self.transparent_avail { p.emerald } else { p.amber };
                                ui.label(RichText::new("●").color(c1).size(10.0));
                                ui.label(
                                    RichText::new(if self.transparent_avail {
                                        "WinDivert 就绪"
                                    } else {
                                        "WinDivert 未安装"
                                    })
                                    .color(p.text_secondary)
                                    .size(11.5),
                                );
                            });
                            ui.horizontal(|ui| {
                                let c2 = if self.tun_avail { p.emerald } else { p.amber };
                                ui.label(RichText::new("●").color(c2).size(10.0));
                                ui.label(
                                    RichText::new(if self.tun_avail {
                                        "Wintun 就绪"
                                    } else {
                                        "Wintun 未安装"
                                    })
                                    .color(p.text_secondary)
                                    .size(11.5),
                                );
                            });
                        });
                });
            });
    }

    fn ui_dashboard(&mut self, ui: &mut egui::Ui, p: &Palette) {
        ui.label(RichText::new("概览面板").color(p.text_primary).strong().size(22.0));
        ui.label(
            RichText::new("实时监控流量吞吐、切换透明代理 / TUN + Fake-IP 模式及防泄漏策略")
                .color(p.text_secondary)
                .size(12.5),
        );
        ui.add_space(12.0);

        let (active, total) = self
            .relay_ctx
            .as_ref()
            .map(|c| {
                (
                    c.active_flows.load(Ordering::Relaxed),
                    c.total_flows.load(Ordering::Relaxed),
                )
            })
            .unwrap_or((0, 0));
        let cur_up = *self.up_history_kbps.back().unwrap_or(&0.0);
        let cur_down = *self.down_history_kbps.back().unwrap_or(&0.0);

        // 4 KPI Cards row
        ui.columns(4, |cols| {
            kpi_card(
                &mut cols[0],
                p,
                "活跃连接",
                &format!("{}", active),
                &format!("累计会话 {}", total),
                p.accent,
            );
            kpi_card(
                &mut cols[1],
                p,
                "预编译域名",
                &format!("{}", self.compiled_domains),
                &format!("{} 条规则 / {} 代理", self.profile.rules.len(), self.profile.proxies.len()),
                p.indigo,
            );
            kpi_card(
                &mut cols[2],
                p,
                "上行速率",
                &format!("{:.1} KB/s", cur_up),
                "TCP / UDP Upload",
                p.accent,
            );
            kpi_card(
                &mut cols[3],
                p,
                "下行速率",
                &format!("{:.1} KB/s", cur_down),
                "TCP / UDP Download",
                p.emerald,
            );
        });

        ui.add_space(12.0);

        // Live Throughput Area Chart Card
        card_frame(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("实时吞吐曲线").color(p.text_primary).strong().size(14.5));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    badge(ui, &format!("↑ {:.1} KB/s", cur_up), p.accent, p.accent_soft);
                    badge(ui, &format!("↓ {:.1} KB/s", cur_down), p.emerald, p.emerald_soft);
                });
            });
            ui.add_space(8.0);

            let (rect, _) = ui.allocate_exact_size(
                egui::vec2(ui.available_width(), 110.0),
                egui::Sense::hover(),
            );
            let painter = ui.painter();
            painter.rect_filled(rect, egui::Rounding::same(8.0), p.bg_input);

            // Subtle horizontal gridlines
            for step in 1..4 {
                let y = rect.top() + rect.height() * (step as f32 / 4.0);
                painter.line_segment(
                    [egui::pos2(rect.left() + 6.0, y), egui::pos2(rect.right() - 6.0, y)],
                    Stroke::new(0.6_f32, p.border),
                );
            }

            let max_val = self
                .up_history_kbps
                .iter()
                .chain(self.down_history_kbps.iter())
                .copied()
                .fold(16.0_f32, f32::max);

            let draw_area = |series: &VecDeque<f32>, stroke_col: Color32, fill_col: Color32| {
                let n = series.len().max(2) as f32;
                let pts: Vec<egui::Pos2> = series
                    .iter()
                    .enumerate()
                    .map(|(i, &v)| {
                        let x = rect.left() + 4.0 + (i as f32 / (n - 1.0)) * (rect.width() - 8.0);
                        let y = rect.bottom() - 4.0 - (v / max_val).clamp(0.0, 1.0) * (rect.height() - 12.0);
                        egui::pos2(x, y)
                    })
                    .collect();
                if pts.len() >= 2 {
                    let mut poly = pts.clone();
                    poly.push(egui::pos2(pts.last().unwrap().x, rect.bottom() - 4.0));
                    poly.push(egui::pos2(pts[0].x, rect.bottom() - 4.0));
                    painter.add(egui::Shape::convex_polygon(poly, fill_col, Stroke::NONE));
                    painter.add(egui::Shape::line(pts, Stroke::new(2.0_f32, stroke_col)));
                }
            };

            draw_area(&self.down_history_kbps, p.emerald, p.emerald_soft);
            draw_area(&self.up_history_kbps, p.accent, p.accent_soft);

            painter.text(
                egui::pos2(rect.left() + 10.0, rect.top() + 8.0),
                egui::Align2::LEFT_TOP,
                format!("Peak {:.0} KB/s", max_val),
                egui::FontId::proportional(11.0),
                p.text_muted,
            );
        });

        ui.add_space(12.0);

        // Two-column bottom settings cards
        ui.columns(2, |cols| {
            // Left: Capture Mode & Privacy
            card_frame(p).show(&mut cols[0], |ui| {
                ui.label(RichText::new("拦截模式与隐私防护").color(p.text_primary).strong().size(14.5));
                ui.add_space(8.0);

                ui.label(RichText::new("流量接管引擎").color(p.text_secondary).size(12.0));
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.capture_mode, CaptureMode::Auto, "Auto 智能");
                    ui.selectable_value(&mut self.capture_mode, CaptureMode::Transparent, "Transparent 透明");
                    ui.selectable_value(&mut self.capture_mode, CaptureMode::Tun, "TUN + Fake-IP");
                });

                ui.add_space(10.0);
                ui.label(RichText::new("安全与防泄漏选项（对标 Proxifier 4.15）").color(p.text_secondary).size(12.0));
                ui.checkbox(&mut self.profile.leak_prevention, "DNS & IP 防泄漏模式（代理失败时严格阻断）");
                ui.checkbox(&mut self.profile.block_non_a_aaaa_dns, "阻止非 A/AAAA DNS 查询（屏蔽 HTTPS/SVCB/TXT）");
                ui.checkbox(&mut self.profile.dns_via_proxy, "通过代理远程解析 DNS");
            });

            // Right: Profile Import / Export / Auto-Update
            card_frame(p).show(&mut cols[1], |ui| {
                ui.label(RichText::new("规则配置与远程自动更新").color(p.text_primary).strong().size(14.5));
                ui.add_space(8.0);

                ui.horizontal(|ui| {
                    ui.label(RichText::new("加载:").color(p.text_secondary).size(12.0));
                    ui.add(egui::TextEdit::singleline(&mut self.profile_path).desired_width(ui.available_width() - 82.0));
                    if ui.button("导入").clicked() {
                        match load_profile_file(&self.profile_path) {
                            Ok(prof) => {
                                self.profile = prof;
                                self.recompute_compiled_domains();
                                self.logs.push(format!(
                                    "[PROFILE] Loaded '{}' ({} rules, {} domains)",
                                    self.profile_path,
                                    self.profile.rules.len(),
                                    self.compiled_domains
                                ));
                            }
                            Err(e) => self.logs.push(format!("[ERROR] Load failed: {}", e)),
                        }
                    }
                });

                ui.horizontal(|ui| {
                    ui.label(RichText::new("导出:").color(p.text_secondary).size(12.0));
                    ui.add(egui::TextEdit::singleline(&mut self.export_path).desired_width(ui.available_width() - 82.0));
                    if ui.button("保存").clicked() {
                        match save_profile_file(&self.export_path, &self.profile) {
                            Ok(()) => self.logs.push(format!("[PROFILE] Saved '{}'", self.export_path)),
                            Err(e) => self.logs.push(format!("[ERROR] Save failed: {}", e)),
                        }
                    }
                });

                ui.horizontal(|ui| {
                    ui.label(RichText::new("订阅:").color(p.text_secondary).size(12.0));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.profile.update_url)
                            .hint_text("https://.../profile.ppx")
                            .desired_width(ui.available_width() - 82.0),
                    );
                    if ui.button("更新").clicked() && !self.profile.update_url.trim().is_empty() {
                        let url = self.profile.update_url.trim().to_string();
                        match std::process::Command::new("curl")
                            .args(["-fsSL", "--max-time", "15", &url])
                            .output()
                        {
                            Ok(out) if out.status.success() => {
                                let raw = String::from_utf8_lossy(&out.stdout);
                                match parse_profile_str(&raw) {
                                    Ok(mut prof) => {
                                        prof.update_url = url.clone();
                                        self.profile = prof;
                                        self.recompute_compiled_domains();
                                        self.logs.push(format!(
                                            "[AUTO-UPDATE] Updated from '{}' ({} domains)",
                                            url, self.compiled_domains
                                        ));
                                    }
                                    Err(e) => self.logs.push(format!("[ERROR] Invalid profile: {}", e)),
                                }
                            }
                            Ok(out) => self.logs.push(format!(
                                "[ERROR] Fetch failed: {}",
                                String::from_utf8_lossy(&out.stderr).trim()
                            )),
                            Err(e) => self.logs.push(format!("[ERROR] curl error: {}", e)),
                        }
                    }
                });
            });
        });
    }

    fn ui_proxies(&mut self, ui: &mut egui::Ui, p: &Palette) {
        ui.label(RichText::new("代理服务器与代理链").color(p.text_primary).strong().size(22.0));
        ui.label(
            RichText::new("支持 SOCKS5 / SOCKS4 / HTTP(S) 代理及多跳链、主备容灾与负载均衡")
                .color(p.text_secondary)
                .size(12.5),
        );
        ui.add_space(12.0);

        // Proxy cards list
        card_frame(p).show(ui, |ui| {
            ui.label(
                RichText::new(format!("上游代理服务器 ({})", self.profile.proxies.len()))
                    .color(p.text_primary)
                    .strong()
                    .size(14.5),
            );
            ui.add_space(6.0);

            let mut remove_idx: Option<usize> = None;
            for (idx, pr) in self.profile.proxies.iter_mut().enumerate() {
                egui::Frame::none()
                    .fill(p.bg_input)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .rounding(egui::Rounding::same(8.0))
                    .inner_margin(Margin::symmetric(12.0, 8.0))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let (proto_txt, proto_fg, proto_bg) = match pr.proxy_type {
                                ProxyType::Socks5 => ("SOCKS5", p.accent, p.accent_soft),
                                ProxyType::Socks4 => ("SOCKS4", p.indigo, p.indigo_soft),
                                ProxyType::Http => ("HTTP", p.amber, p.amber_soft),
                            };
                            badge(ui, proto_txt, proto_fg, proto_bg);
                            ui.label(
                                RichText::new(format!("#{}  {}:{}", pr.id, pr.host, pr.port))
                                    .color(p.text_primary)
                                    .strong(),
                            );
                            ui.checkbox(&mut pr.send_domain_to_proxy, "远程解析域名");

                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.button("删除").clicked() {
                                    remove_idx = Some(idx);
                                }
                                if ui.button("测试连通性").clicked() {
                                    let proxy_clone = pr.clone();
                                    let host = self.test_host.clone();
                                    let port = self.test_port;
                                    let status = Arc::clone(&self.proxy_test_status);
                                    let logs = Arc::clone(&self.logs);
                                    *status.lock() = format!("正在测试 {}:{} ...", proxy_clone.host, proxy_clone.port);
                                    self.rt.spawn(async move {
                                        let res = test_proxy(&proxy_clone, &host, port, Duration::from_secs(5)).await;
                                        *status.lock() = res.detail.clone();
                                        logs.push(format!("[PROXY TEST] {}", res.detail));
                                    });
                                }
                            });
                        });
                    });
            }
            if let Some(i) = remove_idx {
                let pid = self.profile.proxies[i].id;
                let (rules_using, chains_using, is_default) = self.profile.proxy_usage_counts(pid);
                if rules_using > 0 || chains_using > 0 || is_default {
                    self.pending_delete_proxy = Some(i);
                } else {
                    self.profile.proxies.remove(i);
                    self.pending_delete_proxy = None;
                }
            }

            if let Some(pending_idx) = self.pending_delete_proxy {
                if let Some((pid, host, port)) = self
                    .profile
                    .proxies
                    .get(pending_idx)
                    .map(|pr| (pr.id, pr.host.clone(), pr.port))
                {
                    let (rules_using, chains_using, is_default) = self.profile.proxy_usage_counts(pid);
                    ui.add_space(6.0);
                    egui::Frame::none()
                        .fill(p.rose_soft)
                        .stroke(Stroke::new(1.0_f32, p.rose))
                        .rounding(egui::Rounding::same(8.0))
                        .inner_margin(Margin::symmetric(12.0, 8.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "警告: 代理 #{} ({}:{}) 正在被 {} 条规则、{} 条代理链{}引用，删除后相关流量将回退直连或阻断！",
                                        pid,
                                        host,
                                        port,
                                        rules_using,
                                        chains_using,
                                        if is_default { "（且为默认代理）" } else { "" }
                                    ))
                                    .color(p.rose)
                                    .strong()
                                    .size(12.0),
                                );
                                if ui.button("确认删除").clicked() {
                                    self.profile.proxies.remove(pending_idx);
                                    if self.profile.default_proxy_id == pid {
                                        self.profile.default_proxy_id = self.profile.proxies.first().map(|x| x.id).unwrap_or(0);
                                    }
                                    self.logs.push(format!("[WARN] Deleted in-use proxy #{}", pid));
                                    self.pending_delete_proxy = None;
                                }
                                if ui.button("取消").clicked() {
                                    self.pending_delete_proxy = None;
                                }
                            });
                        });
                } else {
                    self.pending_delete_proxy = None;
                }
            }

            let test_msg = self.proxy_test_status.lock().clone();
            if !test_msg.is_empty() {
                ui.add_space(6.0);
                let col = if test_msg.contains("established") { p.emerald } else { p.amber };
                ui.label(RichText::new(format!("测试结果: {}", test_msg)).color(col).size(12.5));
            }

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("快捷粘贴 URL:").color(p.text_secondary).size(12.0));
                ui.add(
                    egui::TextEdit::singleline(&mut self.paste_proxy_url)
                        .hint_text("socks5://user:pass@127.0.0.1:7898 或 http://host:port")
                        .desired_width(300.0),
                );
                if ui.button("解析并填充").clicked() {
                    if let Some(parsed) = ProxyConfig::parse_url(&self.paste_proxy_url, self.new_proxy_type) {
                        self.new_proxy_type = parsed.proxy_type;
                        self.new_proxy_host = parsed.host;
                        self.new_proxy_port = parsed.port.to_string();
                        self.new_proxy_user = parsed.username;
                        self.new_proxy_pass = parsed.password;
                        self.paste_proxy_err.clear();
                    } else {
                        self.paste_proxy_err = "无效代理 URL（支持 socks5/socks4/http://[user:pass@]host:port）".into();
                    }
                }
            });
            if !self.paste_proxy_err.is_empty() {
                ui.label(RichText::new(&self.paste_proxy_err).color(p.rose).size(11.5));
            }

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.new_proxy_type, ProxyType::Socks5, "SOCKS5");
                ui.selectable_value(&mut self.new_proxy_type, ProxyType::Socks4, "SOCKS4");
                ui.selectable_value(&mut self.new_proxy_type, ProxyType::Http, "HTTP");
                ui.add(egui::TextEdit::singleline(&mut self.new_proxy_host).hint_text("127.0.0.1").desired_width(130.0));
                ui.add(egui::TextEdit::singleline(&mut self.new_proxy_port).hint_text("7898").desired_width(64.0));
                if self.new_proxy_type == ProxyType::Http {
                    ui.add(egui::TextEdit::singleline(&mut self.new_proxy_ua).hint_text("Custom User-Agent").desired_width(140.0));
                }
                if ui.button("+ 添加代理").clicked() {
                    if let Ok(port) = self.new_proxy_port.trim().parse::<u16>() {
                        let next_id = self.profile.proxies.iter().map(|x| x.id).max().unwrap_or(99) + 1;
                        self.profile.proxies.push(ProxyConfig {
                            id: next_id,
                            name: self.new_proxy_name.clone(),
                            proxy_type: self.new_proxy_type,
                            host: self.new_proxy_host.trim().to_string(),
                            port,
                            username: self.new_proxy_user.clone(),
                            password: self.new_proxy_pass.clone(),
                            send_domain_to_proxy: true,
                            custom_user_agent: self.new_proxy_ua.trim().to_string(),
                        });
                        self.logs.push(format!(
                            "[PROXY] Added {:?} {}:{} (id={})",
                            self.new_proxy_type, self.new_proxy_host, port, next_id
                        ));
                    }
                }
            });
        });

        ui.add_space(12.0);

        // Proxy Chains card
        card_frame(p).show(ui, |ui| {
            ui.label(
                RichText::new(format!("代理链 Proxy Chains ({})", self.profile.chains.len()))
                    .color(p.text_primary)
                    .strong()
                    .size(14.5),
            );
            ui.add_space(6.0);

            let mut del_chain: Option<usize> = None;
            for (idx, c) in self.profile.chains.iter().enumerate() {
                ui.horizontal(|ui| {
                    let (ct_lbl, fg, bg) = match c.chain_type {
                        ChainType::Simple => ("MULTI-HOP", p.indigo, p.indigo_soft),
                        ChainType::Redundancy => ("FAILOVER", p.emerald, p.emerald_soft),
                        ChainType::LoadBalancing => ("BALANCE", p.accent, p.accent_soft),
                    };
                    badge(ui, ct_lbl, fg, bg);
                    ui.label(RichText::new(format!("#{} {}", c.id, c.name)).color(p.text_primary).strong());
                    let hops = c
                        .proxy_ids
                        .iter()
                        .map(|id| format!("#{}", id))
                        .collect::<Vec<_>>()
                        .join(" → ");
                    ui.label(RichText::new(hops).color(p.text_secondary));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("删除").clicked() {
                            del_chain = Some(idx);
                        }
                    });
                });
            }
            if let Some(i) = del_chain {
                self.profile.chains.remove(i);
            }

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.new_chain_name).hint_text("链名称").desired_width(120.0));
                ui.selectable_value(&mut self.new_chain_type, ChainType::Simple, "多跳链");
                ui.selectable_value(&mut self.new_chain_type, ChainType::Redundancy, "主备容灾");
                ui.selectable_value(&mut self.new_chain_type, ChainType::LoadBalancing, "负载均衡");
                ui.add(egui::TextEdit::singleline(&mut self.new_chain_ids).hint_text("代理ID 如 100,101").desired_width(120.0));
                if ui.button("+ 创建链").clicked() {
                    let ids: Vec<u32> = self
                        .new_chain_ids
                        .split(|c| c == ',' || c == ';' || c == ' ')
                        .filter_map(|s| s.trim().parse::<u32>().ok())
                        .collect();
                    if !ids.is_empty() {
                        let next_id = self.profile.chains.iter().map(|c| c.id).max().unwrap_or(199) + 1;
                        self.profile.chains.push(ProxyChain {
                            id: next_id,
                            name: self.new_chain_name.clone(),
                            chain_type: self.new_chain_type,
                            proxy_ids: ids.clone(),
                        });
                        self.logs.push(format!("[CHAIN] Created '{}' (#{}, {:?})", self.new_chain_name, next_id, ids));
                    }
                }
            });
        });
    }

    fn ui_rules(&mut self, ui: &mut egui::Ui, p: &Palette) {
        ui.label(RichText::new("分流规则引擎").color(p.text_primary).strong().size(22.0));
        ui.label(
            RichText::new(format!(
                "当前已加载 {} 条规则、{} 个预编译域名（O(L) 零分配后缀匹配）",
                self.profile.rules.len(),
                self.compiled_domains
            ))
            .color(p.text_secondary)
            .size(12.5),
        );
        ui.add_space(10.0);

        // Live Match Tester Card
        card_frame(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("规则即时测试").color(p.text_primary).strong().size(13.5));
                ui.add(egui::TextEdit::singleline(&mut self.match_domain).hint_text("域名 如 api.claude.ai").desired_width(180.0));
                ui.add(egui::TextEdit::singleline(&mut self.match_process).hint_text("进程 如 curl.exe").desired_width(120.0));
                ui.checkbox(&mut self.match_udp, "UDP");
                if ui.button("测试匹配").clicked() {
                    let engine = RuleEngine::compile(&self.profile.rules);
                    let doms = if self.match_domain.trim().is_empty() {
                        Vec::new()
                    } else {
                        vec![self.match_domain.trim().to_string()]
                    };
                    let proc_opt = if self.match_process.trim().is_empty() {
                        None
                    } else {
                        Some(self.match_process.trim())
                    };
                    let d = engine.evaluate(proc_opt, None, &doms, self.match_port, self.match_udp);
                    self.match_verdict = Some((
                        d.action,
                        format!("命中规则 '{}' (#{}, proxy={})", d.rule_name, d.rule_id, d.proxy_config_id),
                    ));
                }
            });
            if let Some((act, detail)) = &self.match_verdict {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let (lbl, fg, bg) = match act {
                        RuleAction::Proxy => ("PROXY", p.accent, p.accent_soft),
                        RuleAction::Direct => ("DIRECT", p.emerald, p.emerald_soft),
                        RuleAction::Block => ("BLOCK", p.rose, p.rose_soft),
                    };
                    badge(ui, lbl, fg, bg);
                    ui.label(RichText::new(detail).color(p.text_primary).size(12.5));
                });
            }
        });

        ui.add_space(10.0);

        // Rules List Card with Search
        card_frame(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("规则列表").color(p.text_primary).strong().size(14.0));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.rule_search)
                            .hint_text("搜索规则名 / 进程 / 域名...")
                            .desired_width(220.0),
                    );
                });
            });
            ui.add_space(6.0);

            let query = self.rule_search.trim().to_ascii_lowercase();
            let mut swap_up: Option<usize> = None;
            let mut swap_down: Option<usize> = None;
            let mut del_idx: Option<usize> = None;
            let total = self.profile.rules.len();

            egui::ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
                for (idx, r) in self.profile.rules.iter_mut().enumerate() {
                    if !query.is_empty()
                        && !r.name.to_ascii_lowercase().contains(&query)
                        && !r.process_names.to_ascii_lowercase().contains(&query)
                        && !r.target_domains.to_ascii_lowercase().contains(&query)
                    {
                        continue;
                    }
                    let row_bg = if idx % 2 == 0 { p.bg_input } else { Color32::TRANSPARENT };
                    egui::Frame::none()
                        .fill(row_bg)
                        .rounding(egui::Rounding::same(6.0))
                        .inner_margin(Margin::symmetric(8.0, 5.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.checkbox(&mut r.enabled, "");
                                ui.label(RichText::new(format!("{:2}", idx + 1)).color(p.text_muted).monospace());
                                let (lbl, fg, bg) = match r.action {
                                    RuleAction::Proxy => ("PROXY", p.accent, p.accent_soft),
                                    RuleAction::Direct => ("DIRECT", p.emerald, p.emerald_soft),
                                    RuleAction::Block => ("BLOCK", p.rose, p.rose_soft),
                                };
                                badge(ui, lbl, fg, bg);
                                ui.label(RichText::new(&r.name).color(p.text_primary).strong());
                                if r.process_names != "*" {
                                    ui.label(
                                        RichText::new(format!("proc: {}", truncate_preview(&r.process_names, 32)))
                                            .color(p.text_secondary)
                                            .size(11.5),
                                    );
                                }
                                if r.target_domains != "*" {
                                    let dom_count = r.target_domains.split(';').filter(|s| !s.trim().is_empty()).count();
                                    badge(ui, &format!("{} domains", dom_count), p.text_secondary, p.bg_card);
                                }
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui.small_button("✕").clicked() {
                                        del_idx = Some(idx);
                                    }
                                    if idx + 1 < total && ui.small_button("↓").clicked() {
                                        swap_down = Some(idx);
                                    }
                                    if idx > 0 && ui.small_button("↑").clicked() {
                                        swap_up = Some(idx);
                                    }
                                });
                            });
                        });
                }
            });

            if let Some(i) = swap_up {
                self.profile.rules.swap(i, i - 1);
            } else if let Some(i) = swap_down {
                self.profile.rules.swap(i, i + 1);
            } else if let Some(i) = del_idx {
                self.profile.rules.remove(i);
                self.recompute_compiled_domains();
            }

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.new_rule_name).hint_text("规则名").desired_width(105.0));
                ui.add(egui::TextEdit::singleline(&mut self.new_rule_proc).hint_text("进程 (*)").desired_width(85.0));
                ui.add(egui::TextEdit::singleline(&mut self.new_rule_domains).hint_text("*.example.com").desired_width(160.0));
                ui.selectable_value(&mut self.new_rule_action, RuleAction::Proxy, "Proxy");
                ui.selectable_value(&mut self.new_rule_action, RuleAction::Direct, "Direct");
                ui.selectable_value(&mut self.new_rule_action, RuleAction::Block, "Block");
                if ui.button("+ 新增规则").clicked() {
                    let next_id = self.profile.rules.iter().map(|r| r.id).max().unwrap_or(0) + 1;
                    let proxy_id = if self.new_rule_action == RuleAction::Proxy {
                        self.profile.default_proxy_id
                    } else {
                        0
                    };
                    self.profile.rules.push(Rule {
                        id: next_id,
                        name: self.new_rule_name.clone(),
                        process_names: self.new_rule_proc.clone(),
                        target_hosts: "*".into(),
                        target_domains: self.new_rule_domains.clone(),
                        target_ports: "*".into(),
                        protocol: RuleProtocol::Both,
                        action: self.new_rule_action,
                        proxy_config_id: proxy_id,
                        localhost_via_proxy: false,
                        enabled: true,
                    });
                    self.recompute_compiled_domains();
                }
            });
        });
    }

    fn ui_logs(&mut self, ui: &mut egui::Ui, p: &Palette) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("实时运行日志").color(p.text_primary).strong().size(22.0));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("清空日志").clicked() {
                    self.logs.clear();
                }
                ui.add(egui::Slider::new(&mut self.log_font_size, 10.0..=20.0).fixed_decimals(0).text("字号"));
                ui.add(
                    egui::TextEdit::singleline(&mut self.log_filter)
                        .hint_text("过滤日志关键词...")
                        .desired_width(160.0),
                );
            });
        });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("动作过滤:").color(p.text_secondary).size(12.0));
            ui.selectable_value(&mut self.log_action_filter, LogActionFilter::All, "全部");
            ui.selectable_value(&mut self.log_action_filter, LogActionFilter::Proxy, "PROXY");
            ui.selectable_value(&mut self.log_action_filter, LogActionFilter::Direct, "DIRECT");
            ui.selectable_value(&mut self.log_action_filter, LogActionFilter::DirectNoRule, "Direct (no rule)");
            ui.selectable_value(&mut self.log_action_filter, LogActionFilter::Block, "BLOCK");
            ui.selectable_value(&mut self.log_action_filter, LogActionFilter::WarnErr, "WARN/ERR");
            ui.separator();
            ui.label(RichText::new("协议:").color(p.text_secondary).size(12.0));
            ui.selectable_value(&mut self.log_proto_filter, LogProtoFilter::All, "All");
            ui.selectable_value(&mut self.log_proto_filter, LogProtoFilter::Tcp, "TCP");
            ui.selectable_value(&mut self.log_proto_filter, LogProtoFilter::Udp, "UDP");
        });
        ui.add_space(8.0);

        egui::Frame::none()
            .fill(p.bg_sidebar)
            .stroke(Stroke::new(1.0_f32, p.border))
            .rounding(egui::Rounding::same(10.0))
            .inner_margin(Margin::same(12.0))
            .show(ui, |ui| {
                let q = self.log_filter.trim().to_ascii_lowercase();
                let action_f = self.log_action_filter;
                let proto_f = self.log_proto_filter;
                let lines: Vec<String> = self.logs.lines.lock().iter().cloned().collect();
                egui::ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for line in &lines {
                            let lower = line.to_ascii_lowercase();
                            if !q.is_empty() && !lower.contains(&q) {
                                continue;
                            }
                            let action_ok = match action_f {
                                LogActionFilter::All => true,
                                LogActionFilter::Proxy => lower.contains("proxy") || lower.contains("chain"),
                                LogActionFilter::Direct => lower.contains("direct"),
                                LogActionFilter::DirectNoRule => lower.contains("default direct") || lower.contains("no rule"),
                                LogActionFilter::Block => lower.contains("block"),
                                LogActionFilter::WarnErr => lower.contains("[warn]") || lower.contains("[error]"),
                            };
                            if !action_ok {
                                continue;
                            }
                            let proto_ok = match proto_f {
                                LogProtoFilter::All => true,
                                LogProtoFilter::Tcp => lower.contains("tcp"),
                                LogProtoFilter::Udp => lower.contains("udp"),
                            };
                            if !proto_ok {
                                continue;
                            }
                            let col = if line.contains("[ERROR]") {
                                p.rose
                            } else if line.contains("[WARN]") {
                                p.amber
                            } else if line.contains("[PROXY TEST]") {
                                p.emerald
                            } else if line.contains("[ENGINE]") || line.contains("[PROFILE]") || line.contains("[AUTO-UPDATE]") {
                                p.accent
                            } else {
                                p.text_secondary
                            };
                            ui.label(RichText::new(line).monospace().size(self.log_font_size).color(col));
                        }
                    });
            });
    }
}

fn truncate_preview(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push_str("...");
        out
    }
}

impl eframe::App for ProxyBridgeApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let p = apply_theme(ctx, self.dark_mode);
        self.sample_throughput();
        self.ui_sidebar(ctx, &p);

        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(p.bg_canvas)
                    .inner_margin(Margin::same(22.0)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| match self.tab {
                    Tab::Dashboard => self.ui_dashboard(ui, &p),
                    Tab::Proxies => self.ui_proxies(ui, &p),
                    Tab::Rules => self.ui_rules(ui, &p),
                    Tab::Logs => self.ui_logs(ui, &p),
                });
            });

        ctx.request_repaint_after(Duration::from_millis(250));
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1080.0, 700.0])
            .with_min_inner_size([880.0, 560.0]),
        ..Default::default()
    };
    eframe::run_native(
        "ProxyBridge v5.1 (Rust)",
        options,
        Box::new(|cc| Ok(Box::new(ProxyBridgeApp::new(cc)))),
    )
}
