use eframe::egui::{self, Color32, FontData, FontDefinitions, FontFamily, Margin, Stroke};

#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub bg_canvas: Color32,
    pub bg_sidebar: Color32,
    pub bg_card: Color32,
    pub bg_card_hover: Color32,
    pub bg_input: Color32,
    pub border: Color32,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub text_muted: Color32,
    pub accent: Color32,
    pub accent_soft: Color32,
    pub emerald: Color32,
    pub emerald_soft: Color32,
    pub rose: Color32,
    pub rose_soft: Color32,
    pub amber: Color32,
    pub amber_soft: Color32,
    pub indigo: Color32,
    pub indigo_soft: Color32,
}

impl Palette {
    pub fn dark() -> Self {
        Self {
            bg_canvas: Color32::from_rgb(15, 23, 42),      // #0F172A Slate 900
            bg_sidebar: Color32::from_rgb(11, 17, 32),     // #0B1120 Slate 950
            bg_card: Color32::from_rgb(30, 41, 59),        // #1E293B Slate 800
            bg_card_hover: Color32::from_rgb(38, 52, 74),
            bg_input: Color32::from_rgb(15, 23, 42),
            border: Color32::from_rgb(51, 65, 85),         // #334155 Slate 700
            text_primary: Color32::from_rgb(241, 245, 249),// #F1F5F9 Slate 100
            text_secondary: Color32::from_rgb(148, 163, 184), // #94A3B8 Slate 400
            text_muted: Color32::from_rgb(100, 116, 139),  // #64748B Slate 500
            accent: Color32::from_rgb(56, 189, 248),       // #38BDF8 Sky 400
            accent_soft: Color32::from_rgba_unmultiplied(56, 189, 248, 32),
            emerald: Color32::from_rgb(52, 211, 153),      // #34D399 Emerald 400
            emerald_soft: Color32::from_rgba_unmultiplied(52, 211, 153, 30),
            rose: Color32::from_rgb(251, 113, 133),        // #FB7185 Rose 400
            rose_soft: Color32::from_rgba_unmultiplied(251, 113, 133, 30),
            amber: Color32::from_rgb(251, 191, 36),        // #FBBF24 Amber 400
            amber_soft: Color32::from_rgba_unmultiplied(251, 191, 36, 30),
            indigo: Color32::from_rgb(129, 140, 248),      // #818CF8 Indigo 400
            indigo_soft: Color32::from_rgba_unmultiplied(129, 140, 248, 32),
        }
    }

    pub fn light() -> Self {
        Self {
            bg_canvas: Color32::from_rgb(248, 250, 252),   // #F8FAFC Slate 50
            bg_sidebar: Color32::from_rgb(241, 245, 249),  // #F1F5F9 Slate 100
            bg_card: Color32::WHITE,
            bg_card_hover: Color32::from_rgb(241, 245, 249),
            bg_input: Color32::from_rgb(248, 250, 252),
            border: Color32::from_rgb(226, 232, 240),      // #E2E8F0 Slate 200
            text_primary: Color32::from_rgb(15, 23, 42),   // #0F172A Slate 900
            text_secondary: Color32::from_rgb(71, 85, 105),// #475569 Slate 600
            text_muted: Color32::from_rgb(148, 163, 184),
            accent: Color32::from_rgb(2, 132, 199),        // #0284C7 Sky 600
            accent_soft: Color32::from_rgba_unmultiplied(2, 132, 199, 26),
            emerald: Color32::from_rgb(5, 150, 105),       // #059669 Emerald 600
            emerald_soft: Color32::from_rgba_unmultiplied(5, 150, 105, 26),
            rose: Color32::from_rgb(225, 29, 72),          // #E11D48 Rose 600
            rose_soft: Color32::from_rgba_unmultiplied(225, 29, 72, 24),
            amber: Color32::from_rgb(217, 119, 6),         // #D97706 Amber 600
            amber_soft: Color32::from_rgba_unmultiplied(217, 119, 6, 26),
            indigo: Color32::from_rgb(79, 70, 229),        // #4F46E5 Indigo 600
            indigo_soft: Color32::from_rgba_unmultiplied(79, 70, 229, 26),
        }
    }
}

/// Loads native OS CJK + UI font so Chinese and English render crisply with zero tofu glyphs.
pub fn setup_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let candidates: &[&str] = &[
        "C:\\Windows\\Fonts\\msyh.ttc",
        "C:\\Windows\\Fonts\\msyh.ttf",
        "C:\\Windows\\Fonts\\simhei.ttf",
        "/System/Library/Fonts/PingFang.ttc",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
    ];
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("os_cjk".to_owned(), FontData::from_owned(bytes));
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, "os_cjk".to_owned());
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .push("os_cjk".to_owned());
            break;
        }
    }
    ctx.set_fonts(fonts);
}

pub fn apply_theme(ctx: &egui::Context, dark: bool) -> Palette {
    let p = if dark { Palette::dark() } else { Palette::light() };
    let mut visuals = if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };

    visuals.panel_fill = p.bg_canvas;
    visuals.window_fill = p.bg_card;
    visuals.extreme_bg_color = p.bg_input;
    visuals.faint_bg_color = p.bg_sidebar;
    visuals.override_text_color = Some(p.text_primary);
    visuals.selection.bg_fill = p.accent_soft;
    visuals.selection.stroke = Stroke::new(1.0_f32, p.accent);

    let r = egui::Rounding::same(8.0);
    visuals.widgets.noninteractive.bg_fill = p.bg_card;
    visuals.widgets.noninteractive.weak_bg_fill = p.bg_card;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.noninteractive.rounding = r;

    visuals.widgets.inactive.bg_fill = p.bg_input;
    visuals.widgets.inactive.weak_bg_fill = p.bg_card;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.inactive.rounding = r;

    visuals.widgets.hovered.bg_fill = p.bg_card_hover;
    visuals.widgets.hovered.weak_bg_fill = p.bg_card_hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.accent);
    visuals.widgets.hovered.rounding = r;

    visuals.widgets.active.bg_fill = p.accent_soft;
    visuals.widgets.active.weak_bg_fill = p.accent_soft;
    visuals.widgets.active.bg_stroke = Stroke::new(1.2_f32, p.accent);
    visuals.widgets.active.rounding = r;

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(10.0, 10.0);
    style.spacing.button_padding = egui::vec2(14.0, 7.0);
    style.spacing.interact_size.y = 30.0;
    style.spacing.window_margin = Margin::same(16.0);
    ctx.set_style(style);

    p
}

/// Renders an elevated rounded card container with subtle border and comfortable padding.
pub fn card_frame(p: &Palette) -> egui::Frame {
    egui::Frame::none()
        .fill(p.bg_card)
        .stroke(Stroke::new(1.0_f32, p.border))
        .rounding(egui::Rounding::same(12.0))
        .inner_margin(Margin::same(16.0))
}

/// Renders a colored translucent pill badge (e.g. PROXY / DIRECT / BLOCK / SOCKS5).
pub fn badge(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) {
    egui::Frame::none()
        .fill(bg)
        .rounding(egui::Rounding::same(6.0))
        .inner_margin(Margin::symmetric(8.0, 3.0))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).color(fg).strong().size(11.5));
        });
}

/// Renders a modern KPI metric card.
pub fn kpi_card(
    ui: &mut egui::Ui,
    p: &Palette,
    title: &str,
    value: &str,
    subtitle: &str,
    accent: Color32,
) {
    card_frame(p).show(ui, |ui| {
        ui.set_min_width(150.0);
        ui.label(egui::RichText::new(title).color(p.text_secondary).size(12.0));
        ui.add_space(4.0);
        ui.label(egui::RichText::new(value).color(accent).strong().size(24.0));
        ui.add_space(2.0);
        ui.label(egui::RichText::new(subtitle).color(p.text_muted).size(11.5));
    });
}
