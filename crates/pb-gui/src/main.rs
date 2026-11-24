#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui;
use parking_lot::Mutex;
use pb_capture::{run_capture, transparent, tun, CaptureOptions};
use pb_core::config::{CaptureMode, Profile, ProxyConfig, ProxyType, Rule, RuleAction, RuleProtocol};
use pb_core::matcher::RuleEngine;
use pb_core::parser::{load_profile_file, save_profile_file};
use pb_proxy::relay::RelayContext;
use pb_proxy::test_proxy;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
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

struct ProxyBridgeApp {
    rt: Arc<tokio::runtime::Runtime>,
    tab: Tab,
    profile_path: String,
    export_path: String,
    profile: Profile,
    compiled_domains: usize,
    capture_mode: CaptureMode,
    tcp_port: u16,
    udp_port: u16,
    tun_name: String,

    // Running engine state
    running: bool,
    shutdown_tx: Option<watch::Sender<bool>>,
    relay_ctx: Option<Arc<RelayContext>>,
    engine_status: Arc<Mutex<String>>,

    // Driver probes
    transparent_avail: bool,
    tun_avail: bool,

    // Proxy test state
    test_host: String,
    test_port: u16,
    proxy_test_status: Arc<Mutex<String>>,

    // Add proxy form
    new_proxy_name: String,
    new_proxy_type: ProxyType,
    new_proxy_host: String,
    new_proxy_port: String,
    new_proxy_user: String,
    new_proxy_pass: String,

    // Rule match tester
    match_domain: String,
    match_process: String,
    match_port: u16,
    match_udp: bool,
    match_result: String,

    // Add rule form
    new_rule_name: String,
    new_rule_proc: String,
    new_rule_domains: String,
    new_rule_action: RuleAction,

    logs: Arc<SharedLogs>,
}

impl ProxyBridgeApp {
    fn new() -> Self {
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
                        "[INIT] Loaded '{}' ({} proxies, {} rules, {} compiled domains)",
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
            "[DRIVERS] Transparent(WinDivert/eBPF)={} | TUN(Wintun/tun)={}",
            if transparent_avail { "AVAILABLE" } else { "NOT FOUND" },
            if tun_avail { "AVAILABLE" } else { "NOT FOUND" }
        ));

        Self {
            rt,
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
            engine_status: Arc::new(Mutex::new("Stopped".into())),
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
            match_domain: "api.claude.ai".into(),
            match_process: "curl.exe".into(),
            match_port: 443,
            match_udp: false,
            match_result: String::new(),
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
        *self.engine_status.lock() = format!("Running ({:?})", self.capture_mode);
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
                    *status.lock() = "Stopped".into();
                }
                Err(e) => {
                    logs.push(format!("[ERROR] Capture backend failed: {}", e));
                    *status.lock() = format!("Error: {}", e);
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
        *self.engine_status.lock() = "Stopping...".into();
        self.logs.push("[ENGINE] Stop signal sent.");
    }

    fn ui_dashboard(&mut self, ui: &mut egui::Ui) {
        ui.heading("Engine Control");
        ui.add_space(6.0);

        ui.horizontal(|ui| {
            let status_text = self.engine_status.lock().clone();
            let status_color = if self.running {
                egui::Color32::from_rgb(46, 204, 113)
            } else {
                egui::Color32::from_rgb(180, 180, 180)
            };
            ui.colored_label(status_color, format!("● {}", status_text));

            ui.separator();
            if !self.running {
                if ui.button("▶ Start Engine").clicked() {
                    self.start_engine();
                }
            } else if ui.button("■ Stop Engine").clicked() {
                self.stop_engine();
            }
        });

        ui.add_space(10.0);
        egui::Grid::new("dash_grid").num_columns(2).spacing([16.0, 8.0]).show(ui, |ui| {
            ui.label("Capture Mode:");
            ui.horizontal(|ui| {
                ui.radio_value(&mut self.capture_mode, CaptureMode::Auto, "Auto");
                ui.radio_value(&mut self.capture_mode, CaptureMode::Transparent, "Transparent");
                ui.radio_value(&mut self.capture_mode, CaptureMode::Tun, "TUN + Fake-IP");
            });
            ui.end_row();

            ui.label("Driver Status:");
            ui.horizontal(|ui| {
                let t_col = if self.transparent_avail {
                    egui::Color32::GREEN
                } else {
                    egui::Color32::YELLOW
                };
                let tun_col = if self.tun_avail {
                    egui::Color32::GREEN
                } else {
                    egui::Color32::YELLOW
                };
                ui.colored_label(
                    t_col,
                    format!(
                        "Transparent: {}",
                        if self.transparent_avail { "Ready" } else { "Missing WinDivert.dll" }
                    ),
                );
                ui.separator();
                ui.colored_label(
                    tun_col,
                    format!(
                        "TUN: {}",
                        if self.tun_avail { "Ready" } else { "Missing wintun.dll" }
                    ),
                );
            });
            ui.end_row();

            ui.label("Profile Summary:");
            ui.label(format!(
                "{} Proxies  |  {} Rules  |  {} Compiled Domains",
                self.profile.proxies.len(),
                self.profile.rules.len(),
                self.compiled_domains
            ));
            ui.end_row();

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
            ui.label("Live Flows:");
            ui.label(format!("Active: {}  |  Total: {}", active, total));
            ui.end_row();
        });

        ui.add_space(14.0);
        ui.separator();
        ui.heading("Profile Import / Export (Dual XML .ppx & JSON .pbprofile)");
        ui.add_space(6.0);

        ui.horizontal(|ui| {
            ui.label("Load Path:");
            ui.text_edit_singleline(&mut self.profile_path);
            if ui.button("Load Profile").clicked() {
                match load_profile_file(&self.profile_path) {
                    Ok(p) => {
                        self.profile = p;
                        self.recompute_compiled_domains();
                        self.logs.push(format!(
                            "[PROFILE] Loaded '{}' ({} rules, {} domains)",
                            self.profile_path,
                            self.profile.rules.len(),
                            self.compiled_domains
                        ));
                    }
                    Err(e) => {
                        self.logs
                            .push(format!("[ERROR] Load '{}' failed: {}", self.profile_path, e));
                    }
                }
            }
        });

        ui.horizontal(|ui| {
            ui.label("Save Path:");
            ui.text_edit_singleline(&mut self.export_path);
            if ui.button("Save / Convert").clicked() {
                match save_profile_file(&self.export_path, &self.profile) {
                    Ok(()) => {
                        self.logs
                            .push(format!("[PROFILE] Saved '{}'", self.export_path));
                    }
                    Err(e) => {
                        self.logs
                            .push(format!("[ERROR] Save '{}' failed: {}", self.export_path, e));
                    }
                }
            }
        });
    }

    fn ui_proxies(&mut self, ui: &mut egui::Ui) {
        ui.heading("Upstream Proxy Servers");
        ui.add_space(6.0);

        let mut remove_idx: Option<usize> = None;
        for (idx, p) in self.profile.proxies.iter_mut().enumerate() {
            ui.horizontal(|ui| {
                ui.label(format!("[id={}] {:?} {}:{}", p.id, p.proxy_type, p.host, p.port));
                ui.checkbox(&mut p.send_domain_to_proxy, "Send Domain");
                if ui.button("Test").clicked() {
                    let proxy_clone = p.clone();
                    let host = self.test_host.clone();
                    let port = self.test_port;
                    let status = Arc::clone(&self.proxy_test_status);
                    let logs = Arc::clone(&self.logs);
                    *status.lock() = format!("Testing {}:{}...", proxy_clone.host, proxy_clone.port);
                    self.rt.spawn(async move {
                        let res = test_proxy(&proxy_clone, &host, port, Duration::from_secs(5)).await;
                        *status.lock() = res.detail.clone();
                        logs.push(format!("[PROXY TEST] {}", res.detail));
                    });
                }
                if ui.button("Delete").clicked() {
                    remove_idx = Some(idx);
                }
            });
        }
        if let Some(i) = remove_idx {
            self.profile.proxies.remove(i);
        }

        let test_msg = self.proxy_test_status.lock().clone();
        if !test_msg.is_empty() {
            ui.add_space(4.0);
            ui.label(format!("Test Result: {}", test_msg));
        }

        ui.add_space(12.0);
        ui.separator();
        ui.heading("Add Proxy");
        ui.horizontal(|ui| {
            ui.radio_value(&mut self.new_proxy_type, ProxyType::Socks5, "SOCKS5");
            ui.radio_value(&mut self.new_proxy_type, ProxyType::Http, "HTTP");
            ui.label("Host:");
            ui.text_edit_singleline(&mut self.new_proxy_host);
            ui.label("Port:");
            ui.add(egui::TextEdit::singleline(&mut self.new_proxy_port).desired_width(64.0));
            if ui.button("+ Add").clicked() {
                if let Ok(port) = self.new_proxy_port.trim().parse::<u16>() {
                    let next_id = self
                        .profile
                        .proxies
                        .iter()
                        .map(|p| p.id)
                        .max()
                        .unwrap_or(99)
                        + 1;
                    self.profile.proxies.push(ProxyConfig {
                        id: next_id,
                        name: self.new_proxy_name.clone(),
                        proxy_type: self.new_proxy_type,
                        host: self.new_proxy_host.trim().to_string(),
                        port,
                        username: self.new_proxy_user.clone(),
                        password: self.new_proxy_pass.clone(),
                        send_domain_to_proxy: true,
                    });
                    self.logs.push(format!(
                        "[PROXY] Added {:?} {}:{} (id={})",
                        self.new_proxy_type, self.new_proxy_host, port, next_id
                    ));
                }
            }
        });
    }

    fn ui_rules(&mut self, ui: &mut egui::Ui) {
        ui.heading("Live Rule Match Tester");
        ui.horizontal(|ui| {
            ui.label("Domain:");
            ui.add(egui::TextEdit::singleline(&mut self.match_domain).desired_width(180.0));
            ui.label("Process:");
            ui.add(egui::TextEdit::singleline(&mut self.match_process).desired_width(130.0));
            ui.checkbox(&mut self.match_udp, "UDP");
            if ui.button("Evaluate").clicked() {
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
                self.match_result = format!(
                    "Action: {:?}  |  Matched Rule: '{}' (id={}, proxy={})",
                    d.action, d.rule_name, d.rule_id, d.proxy_config_id
                );
            }
        });
        if !self.match_result.is_empty() {
            ui.colored_label(egui::Color32::LIGHT_BLUE, &self.match_result);
        }

        ui.add_space(8.0);
        ui.separator();
        ui.heading(format!(
            "Routing Rules ({} rules, {} compiled domains)",
            self.profile.rules.len(),
            self.compiled_domains
        ));

        let mut swap_up: Option<usize> = None;
        let mut swap_down: Option<usize> = None;
        let mut del_idx: Option<usize> = None;
        let total = self.profile.rules.len();

        egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
            for (idx, r) in self.profile.rules.iter_mut().enumerate() {
                ui.horizontal(|ui| {
                    ui.checkbox(&mut r.enabled, "");
                    ui.label(format!("{:2}.", idx + 1));
                    let action_color = match r.action {
                        RuleAction::Proxy => egui::Color32::from_rgb(80, 180, 255),
                        RuleAction::Direct => egui::Color32::from_rgb(100, 220, 120),
                        RuleAction::Block => egui::Color32::from_rgb(255, 100, 100),
                    };
                    ui.colored_label(action_color, format!("{:?}", r.action));
                    ui.strong(&r.name);
                    if r.process_names != "*" {
                        ui.label(format!("proc=[{}]", truncate_preview(&r.process_names, 40)));
                    }
                    if r.target_domains != "*" {
                        ui.label(format!("domains=[{}]", truncate_preview(&r.target_domains, 45)));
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
        ui.separator();
        ui.horizontal(|ui| {
            ui.label("Add Rule:");
            ui.add(egui::TextEdit::singleline(&mut self.new_rule_name).desired_width(110.0));
            ui.label("Proc:");
            ui.add(egui::TextEdit::singleline(&mut self.new_rule_proc).desired_width(90.0));
            ui.label("Domains:");
            ui.add(egui::TextEdit::singleline(&mut self.new_rule_domains).desired_width(160.0));
            ui.radio_value(&mut self.new_rule_action, RuleAction::Proxy, "Proxy");
            ui.radio_value(&mut self.new_rule_action, RuleAction::Direct, "Direct");
            ui.radio_value(&mut self.new_rule_action, RuleAction::Block, "Block");
            if ui.button("+ Add").clicked() {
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
    }

    fn ui_logs(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Runtime Logs");
            if ui.button("Clear").clicked() {
                self.logs.clear();
            }
        });
        ui.separator();
        let lines: Vec<String> = self.logs.lines.lock().iter().cloned().collect();
        egui::ScrollArea::vertical()
            .stick_to_bottom(true)
            .show(ui, |ui| {
                for line in &lines {
                    ui.monospace(line);
                }
            });
    }
}

fn truncate_preview(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}...", &s[..max])
    }
}

impl eframe::App for ProxyBridgeApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        egui::TopBottomPanel::top("top_nav").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.strong("ProxyBridge v5.0 (Rust)");
                ui.separator();
                ui.selectable_value(&mut self.tab, Tab::Dashboard, "Dashboard");
                ui.selectable_value(&mut self.tab, Tab::Proxies, "Proxies");
                ui.selectable_value(&mut self.tab, Tab::Rules, "Rules");
                ui.selectable_value(&mut self.tab, Tab::Logs, "Logs");
            });
        });

        egui::CentralPanel::default().show(ctx, |ui| match self.tab {
            Tab::Dashboard => self.ui_dashboard(ui),
            Tab::Proxies => self.ui_proxies(ui),
            Tab::Rules => self.ui_rules(ui),
            Tab::Logs => self.ui_logs(ui),
        });

        ctx.request_repaint_after(Duration::from_millis(250));
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([920.0, 620.0])
            .with_min_inner_size([720.0, 480.0]),
        ..Default::default()
    };
    eframe::run_native(
        "ProxyBridge v5.0 (Rust)",
        options,
        Box::new(|_cc| Ok(Box::new(ProxyBridgeApp::new()))),
    )
}
