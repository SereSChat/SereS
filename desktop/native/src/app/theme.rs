//! Colours, icons and small widgets in the look of the website
//! (`src/public/style.css`: the calm grey-green palette, Material Symbols).

use std::sync::atomic::{AtomicBool, Ordering};

use eframe::egui::{
    self, Color32, CornerRadius, FontFamily, FontId, Margin, Response, RichText, Sense, Stroke,
    TextEdit, Vec2,
};

static DARK: AtomicBool = AtomicBool::new(true);

/// The website's colours (`--ui-*` in style.css), dark and light.
#[derive(Clone, Copy)]
pub struct Palette {
    pub main: Color32,
    pub sidebar: Color32,
    pub raised: Color32,
    pub control: Color32,
    pub hover: Color32,
    pub border: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub accent: Color32,
    pub accent_soft: Color32,
    pub own_bubble: Color32,
    pub own_text: Color32,
    pub bubble: Color32,
    pub bubble_text: Color32,
    pub banner: Color32,
    pub banner_text: Color32,
    pub danger: Color32,
    pub warn: Color32,
    pub overlay: Color32,
}

const DARK_PALETTE: Palette = Palette {
    main: Color32::from_rgb(0x19, 0x1e, 0x1f),
    sidebar: Color32::from_rgb(0x20, 0x25, 0x26),
    raised: Color32::from_rgb(0x25, 0x2c, 0x2d),
    control: Color32::from_rgb(0x2b, 0x32, 0x33),
    hover: Color32::from_rgb(0x34, 0x3c, 0x3d),
    border: Color32::from_rgb(0x30, 0x38, 0x38),
    text: Color32::from_rgb(0xe2, 0xe6, 0xe5),
    muted: Color32::from_rgb(0xaa, 0xb5, 0xb3),
    accent: Color32::from_rgb(0x71, 0x97, 0x90),
    accent_soft: Color32::from_rgb(0x83, 0xa9, 0xa3),
    own_bubble: Color32::from_rgb(0x00, 0xa8, 0x84),
    own_text: Color32::WHITE,
    bubble: Color32::from_rgb(0x2a, 0x33, 0x35),
    bubble_text: Color32::from_rgb(0xdb, 0xde, 0xe1),
    banner: Color32::from_rgb(0x1f, 0x29, 0x2b),
    banner_text: Color32::from_rgb(0xe9, 0xb5, 0x4c),
    danger: Color32::from_rgb(0xea, 0x4c, 0x5f),
    warn: Color32::from_rgb(0xff, 0xc8, 0x57),
    overlay: Color32::from_rgba_premultiplied(6, 9, 9, 133),
};

const LIGHT_PALETTE: Palette = Palette {
    main: Color32::from_rgb(0xfa, 0xfa, 0xfa),
    sidebar: Color32::from_rgb(0xff, 0xff, 0xff),
    raised: Color32::from_rgb(0xf4, 0xf7, 0xf6),
    control: Color32::from_rgb(0xef, 0xf3, 0xf2),
    hover: Color32::from_rgb(0xe2, 0xea, 0xe7),
    border: Color32::from_rgb(0xdc, 0xe5, 0xe2),
    text: Color32::from_rgb(0x24, 0x31, 0x2f),
    muted: Color32::from_rgb(0x53, 0x62, 0x5f),
    accent: Color32::from_rgb(0x71, 0x97, 0x90),
    accent_soft: Color32::from_rgb(0x5f, 0x85, 0x7e),
    own_bubble: Color32::from_rgb(0x00, 0xa8, 0x84),
    own_text: Color32::WHITE,
    bubble: Color32::WHITE,
    bubble_text: Color32::from_rgb(0x11, 0x1b, 0x21),
    banner: Color32::from_rgb(0xfd, 0xf4, 0xdc),
    banner_text: Color32::from_rgb(0x7a, 0x5a, 0x10),
    danger: Color32::from_rgb(0xd0, 0x1f, 0x3c),
    warn: Color32::from_rgb(0xb7, 0x7b, 0x00),
    overlay: Color32::from_rgba_premultiplied(9, 13, 12, 82),
};

pub fn set_dark(dark: bool) {
    DARK.store(dark, Ordering::Relaxed);
}

pub fn pal() -> Palette {
    if DARK.load(Ordering::Relaxed) {
        DARK_PALETTE
    } else {
        LIGHT_PALETTE
    }
}

/// Material Symbols Rounded, the icon font of the website (code points of
/// the glyphs; `assets/material-symbols-subset.ttf` holds just these).
pub mod icon {
    pub const CHAT: &str = "\u{e0ca}";
    pub const GROUP: &str = "\u{e7ef}";
    pub const PERSON_ADD: &str = "\u{e7fe}";
    pub const HUB: &str = "\u{e9f4}";
    pub const SETTINGS: &str = "\u{e8b8}";
    pub const EDIT_SQUARE: &str = "\u{f88d}";
    pub const CALL: &str = "\u{e0b0}";
    pub const VIDEOCAM: &str = "\u{e04b}";
    pub const SEARCH: &str = "\u{e8b6}";
    pub const MORE_VERT: &str = "\u{e5d4}";
    pub const MOOD: &str = "\u{e24e}";
    pub const ATTACH: &str = "\u{e226}";
    pub const BALLOT: &str = "\u{e172}";
    pub const SEND: &str = "\u{e163}";
    pub const MIC: &str = "\u{e029}";
    pub const LINK: &str = "\u{e157}";
    pub const HISTORY: &str = "\u{e889}";
    pub const SHIELD: &str = "\u{e9e0}";
    pub const LOGOUT: &str = "\u{e9ba}";
    pub const CLOSE: &str = "\u{e5cd}";
    pub const PUSH_PIN: &str = "\u{f10d}";
    pub const NOTIFICATIONS_OFF: &str = "\u{e7f6}";
    pub const ARCHIVE: &str = "\u{e149}";
    pub const BLOCK: &str = "\u{e14b}";
    pub const DELETE: &str = "\u{e872}";
    pub const REPLY: &str = "\u{e15e}";
    pub const COPY: &str = "\u{e14d}";
    pub const EDIT: &str = "\u{e150}";
    pub const FORWARD: &str = "\u{e154}";
    pub const INFO: &str = "\u{e88e}";
    pub const PIN_DROP: &str = "\u{e55e}";
    pub const MAP: &str = "\u{e55b}";
    pub const SCHEDULE_SEND: &str = "\u{ea0a}";
    pub const SCHEDULE: &str = "\u{e8ae}";
    pub const CHECK: &str = "\u{e5ca}";
    pub const DONE_ALL: &str = "\u{e877}";
    pub const LOCK: &str = "\u{e897}";
    pub const DEVICES: &str = "\u{e1b1}";
    pub const PERSON: &str = "\u{e7fd}";
    pub const PERSON_REMOVE: &str = "\u{ef66}";
    pub const CHECK_CIRCLE: &str = "\u{e86c}";
    pub const ARROW_BACK: &str = "\u{e5c4}";
    pub const ADD: &str = "\u{e145}";
    pub const QR_CODE: &str = "\u{ef6b}";
    pub const DOWNLOAD: &str = "\u{f090}";
    pub const DESCRIPTION: &str = "\u{e873}";
    pub const DARK_MODE: &str = "\u{e51c}";
    pub const LANGUAGE: &str = "\u{e894}";
    pub const KEY: &str = "\u{e73c}";
    pub const PASSWORD: &str = "\u{f042}";
    pub const PASSKEY: &str = "\u{f87f}";
    pub const BADGE: &str = "\u{ea67}";
    pub const ACCOUNT: &str = "\u{e853}";
    pub const PHOTO: &str = "\u{e412}";
    pub const GROUP_ADD: &str = "\u{e7f0}";
    pub const EXIT: &str = "\u{e879}";
    pub const FLAG: &str = "\u{e153}";
    pub const VOLUME_OFF: &str = "\u{e04f}";
    pub const ARROW_DOWN: &str = "\u{e313}";
    pub const OPEN_IN_NEW: &str = "\u{e89e}";
    pub const TIMER: &str = "\u{e425}";
    pub const COMPUTER: &str = "\u{e30a}";
    pub const RADIO_ON: &str = "\u{e837}";
    pub const RADIO_OFF: &str = "\u{e836}";
    pub const CHECK_BOX: &str = "\u{e834}";
    pub const CHECK_BOX_OFF: &str = "\u{e835}";
    pub const NOTIFICATIONS: &str = "\u{e7f4}";
    pub const VISIBILITY: &str = "\u{e8f4}";
    pub const PALETTE: &str = "\u{e40a}";
    pub const WARNING: &str = "\u{e002}";
    pub const DISCORD: &str = "\u{e0bf}";
    pub const CODE: &str = "\u{e86f}";
    pub const STOP: &str = "\u{e047}";
    pub const PLAY: &str = "\u{e037}";
    pub const UNARCHIVE: &str = "\u{e169}";
    pub const DONE: &str = "\u{e876}";
    pub const SHARE_LOCATION: &str = "\u{f05f}";
    pub const PAUSE: &str = "\u{e034}";
    pub const CALL_END: &str = "\u{f0bc}";
    pub const MIC_OFF: &str = "\u{e02b}";
    pub const VIDEOCAM_OFF: &str = "\u{e04c}";
    pub const SCREEN_SHARE: &str = "\u{e0e2}";
    pub const STOP_SCREEN_SHARE: &str = "\u{e0e3}";
    pub const VOLUME_UP: &str = "\u{e050}";
    pub const FULLSCREEN: &str = "\u{e5d0}";
    pub const REFRESH: &str = "\u{e5d5}";
    pub const HEADPHONES: &str = "\u{f01f}";
    pub const LOCATION_ON: &str = "\u{f1db}";
}

pub fn icon_family() -> FontFamily {
    FontFamily::Name("icons".into())
}

pub fn icon_font(size: f32) -> FontId {
    FontId::new(size, icon_family())
}

pub fn icon_text(glyph: &str, size: f32) -> RichText {
    RichText::new(glyph).font(icon_font(size))
}

/// Round icon button like `.header-icon-button` / `.rail-nav`.
pub fn icon_button(ui: &mut egui::Ui, glyph: &str, size: f32, hint: &str) -> Response {
    icon_button_ex(ui, glyph, size, hint, false, None)
}

pub fn icon_button_ex(
    ui: &mut egui::Ui,
    glyph: &str,
    size: f32,
    hint: &str,
    active: bool,
    color: Option<Color32>,
) -> Response {
    let p = pal();
    let side = size + 16.0;
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(side), Sense::click());
    if ui.is_rect_visible(rect) {
        let bg = if active || response.hovered() {
            p.hover
        } else {
            Color32::TRANSPARENT
        };
        ui.painter().rect_filled(rect, CornerRadius::same(10), bg);
        let fg = color.unwrap_or(if active || response.hovered() {
            p.text
        } else {
            p.muted
        });
        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            glyph,
            icon_font(size),
            fg,
        );
    }
    if response.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if hint.is_empty() {
        response
    } else {
        response.on_hover_text(hint)
    }
}

/// Filled accent button (`.modal-btn.confirm-btn`, `.pill-btn`).
pub fn primary_button(ui: &mut egui::Ui, text: &str, enabled: bool) -> Response {
    let p = pal();
    ui.add_enabled(
        enabled,
        egui::Button::new(RichText::new(text).strong().color(Color32::WHITE))
            .fill(p.accent)
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(10))
            .min_size(Vec2::new(0.0, 36.0)),
    )
}

/// Grey button (`.secondary-btn`, `.cancel-btn`).
pub fn secondary_button(ui: &mut egui::Ui, text: &str) -> Response {
    let p = pal();
    ui.add(
        egui::Button::new(RichText::new(text).color(p.text))
            .fill(p.control)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(10))
            .min_size(Vec2::new(0.0, 36.0)),
    )
}

pub fn danger_button(ui: &mut egui::Ui, text: &str) -> Response {
    let p = pal();
    ui.add(
        egui::Button::new(RichText::new(text).strong().color(Color32::WHITE))
            .fill(p.danger)
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(10))
            .min_size(Vec2::new(0.0, 36.0)),
    )
}

/// Button with an icon and a text, as in the dropdown and settings.
pub fn icon_text_button(ui: &mut egui::Ui, glyph: &str, text: &str) -> Response {
    let p = pal();
    let mut job = egui::text::LayoutJob::default();
    job.append(
        glyph,
        0.0,
        egui::TextFormat {
            font_id: icon_font(19.0),
            color: p.text,
            valign: egui::Align::Center,
            ..Default::default()
        },
    );
    job.append(
        text.trim(),
        8.0,
        egui::TextFormat {
            font_id: FontId::proportional(14.5),
            color: p.text,
            valign: egui::Align::Center,
            ..Default::default()
        },
    );
    ui.add(
        egui::Button::new(job)
            .fill(p.control)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(10))
            .min_size(Vec2::new(0.0, 36.0)),
    )
}

/// A menu entry with an icon (user menu, context menus).
pub fn menu_item(ui: &mut egui::Ui, glyph: &str, text: &str, color: Option<Color32>) -> Response {
    let p = pal();
    let color = color.unwrap_or(p.text);
    let width = ui.available_width().max(200.0);
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 34.0), Sense::click());
    if response.hovered() {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(8), p.hover);
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let mut x = rect.left() + 10.0;
    if !glyph.is_empty() {
        ui.painter().text(
            egui::pos2(x, rect.center().y),
            egui::Align2::LEFT_CENTER,
            glyph,
            icon_font(19.0),
            color,
        );
        x += 30.0;
    }
    ui.painter().text(
        egui::pos2(x, rect.center().y),
        egui::Align2::LEFT_CENTER,
        text.trim(),
        FontId::proportional(14.5),
        color,
    );
    response
}

/// Text field in the website's style (rounded, control surface).
pub fn input(ui: &mut egui::Ui, value: &mut String, hint: &str) -> Response {
    input_ex(ui, value, hint, Field::Plain)
}

pub fn password_input(ui: &mut egui::Ui, value: &mut String, hint: &str) -> Response {
    input_ex(ui, value, hint, Field::Hidden)
}

/// Whether the typed characters are shown or replaced by dots.
#[derive(Clone, Copy, PartialEq)]
enum Field {
    Plain,
    Hidden,
}

fn input_ex(ui: &mut egui::Ui, value: &mut String, hint: &str, field: Field) -> Response {
    let p = pal();
    let dots = field == Field::Hidden;
    egui::Frame::new()
        .fill(p.control)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(12, 9))
        .show(ui, |ui| {
            ui.add(
                TextEdit::singleline(value)
                    .password(dots)
                    .frame(egui::Frame::NONE)
                    .hint_text(RichText::new(hint).color(p.muted))
                    .text_color(p.text)
                    .desired_width(f32::INFINITY),
            )
        })
        .inner
}

/// A rounded card like `.settings-section`.
pub fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let p = pal();
    egui::Frame::new()
        .fill(p.raised)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::same(16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

pub fn section_title(ui: &mut egui::Ui, glyph: &str, text: &str) {
    let p = pal();
    ui.horizontal(|ui| {
        if !glyph.is_empty() {
            ui.label(icon_text(glyph, 19.0).color(p.text));
        }
        ui.label(
            RichText::new(text.trim().trim_end_matches(':'))
                .strong()
                .size(15.0)
                .color(p.text),
        );
    });
    ui.add_space(4.0);
}

pub fn hint(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text.trim()).size(13.0).color(pal().muted));
}

pub fn warning(ui: &mut egui::Ui, text: &str) {
    if !text.is_empty() {
        ui.label(RichText::new(text).color(pal().danger));
    }
}

/// A switch like the website's toggles.
pub fn toggle(ui: &mut egui::Ui, on: &mut bool, text: &str) -> Response {
    let p = pal();
    let response = ui
        .horizontal(|ui| {
            let (rect, mut response) =
                ui.allocate_exact_size(Vec2::new(38.0, 22.0), Sense::click());
            if response.clicked() {
                *on = !*on;
                response.mark_changed();
            }
            let t = ui.ctx().animate_bool(response.id, *on);
            let bg = if *on { p.accent } else { p.hover };
            ui.painter().rect_filled(rect, CornerRadius::same(11), bg);
            let x = egui::lerp(rect.left() + 11.0..=rect.right() - 11.0, t);
            ui.painter()
                .circle_filled(egui::pos2(x, rect.center().y), 8.0, Color32::WHITE);
            let label = ui.add(
                egui::Label::new(RichText::new(text.trim()).color(p.text))
                    .sense(Sense::click())
                    .wrap(),
            );
            if label.clicked() {
                *on = !*on;
                response.mark_changed();
            }
            response
        })
        .inner;
    if response.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    response
}

/// Badge with a number (`.rail-badge`, `.tab-badge`).
pub fn badge(ui: &mut egui::Ui, count: i64) {
    if count <= 0 {
        return;
    }
    let text = if count > 99 {
        "99+".to_string()
    } else {
        count.to_string()
    };
    ui.label(
        RichText::new(format!(" {text} "))
            .small()
            .strong()
            .background_color(pal().own_bubble)
            .color(Color32::WHITE),
    );
}

/// Colour of a name's avatar (same idea as the website: stable per name).
pub fn avatar_color(name: &str) -> Color32 {
    const COLORS: [Color32; 8] = [
        Color32::from_rgb(0x3b, 0xa5, 0x5c),
        Color32::from_rgb(0x00, 0xa3, 0x8a),
        Color32::from_rgb(0xe8, 0x4c, 0x9b),
        Color32::from_rgb(0x58, 0x65, 0xf2),
        Color32::from_rgb(0xed, 0x42, 0x45),
        Color32::from_rgb(0xf0, 0x8c, 0x2a),
        Color32::from_rgb(0x8e, 0x5c, 0xd9),
        Color32::from_rgb(0x2b, 0x8c, 0xc4),
    ];
    let hash = name
        .bytes()
        .fold(0u32, |a, b| a.wrapping_mul(31).wrapping_add(u32::from(b)));
    COLORS[(hash % COLORS.len() as u32) as usize]
}

/// Sets egui's own colours to the palette (windows, buttons, text fields).
pub fn apply(ctx: &egui::Context, dark: bool) {
    set_dark(dark);
    let p = pal();
    ctx.set_theme(if dark {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    });
    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = Vec2::new(8.0, 6.0);
        style.spacing.button_padding = Vec2::new(12.0, 6.0);
        style.spacing.menu_margin = Margin::same(8);
        style.spacing.window_margin = Margin::same(22);
        style.spacing.scroll.floating = true;
        style.spacing.scroll.bar_width = 6.0;
        for (text_style, size) in [
            (egui::TextStyle::Body, 15.0),
            (egui::TextStyle::Button, 14.5),
            (egui::TextStyle::Small, 12.0),
            (egui::TextStyle::Heading, 21.0),
        ] {
            if let Some(font) = style.text_styles.get_mut(&text_style) {
                font.size = size;
            }
        }
        let v = &mut style.visuals;
        v.dark_mode = dark;
        v.override_text_color = Some(p.text);
        v.panel_fill = p.main;
        v.window_fill = p.main;
        v.window_stroke = Stroke::new(1.0, p.border);
        v.window_corner_radius = CornerRadius::same(20);
        v.menu_corner_radius = CornerRadius::same(12);
        v.extreme_bg_color = p.control;
        v.faint_bg_color = p.raised;
        v.selection.bg_fill = p.accent;
        v.selection.stroke = Stroke::new(1.0, Color32::WHITE);
        v.hyperlink_color = p.accent_soft;
        v.warn_fg_color = p.warn;
        v.error_fg_color = p.danger;
        v.text_cursor.stroke = Stroke::new(2.0, p.accent_soft);
        v.widgets.noninteractive.bg_fill = p.raised;
        v.widgets.noninteractive.weak_bg_fill = p.raised;
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
        v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
        for w in [
            &mut v.widgets.inactive,
            &mut v.widgets.hovered,
            &mut v.widgets.active,
            &mut v.widgets.open,
        ] {
            w.corner_radius = CornerRadius::same(10);
            w.fg_stroke = Stroke::new(1.0, p.text);
        }
        v.widgets.inactive.bg_fill = p.control;
        v.widgets.inactive.weak_bg_fill = p.control;
        v.widgets.inactive.bg_stroke = Stroke::new(1.0, p.border);
        v.widgets.hovered.bg_fill = p.hover;
        v.widgets.hovered.weak_bg_fill = p.hover;
        v.widgets.hovered.bg_stroke = Stroke::new(1.0, p.border);
        v.widgets.active.bg_fill = p.hover;
        v.widgets.active.weak_bg_fill = p.hover;
        v.widgets.active.bg_stroke = Stroke::new(1.0, p.accent);
        v.widgets.open.bg_fill = p.hover;
        v.widgets.open.weak_bg_fill = p.hover;
        v.popup_shadow = egui::Shadow {
            offset: [0, 12],
            blur: 32,
            spread: 0,
            color: Color32::from_black_alpha(if dark { 110 } else { 40 }),
        };
        v.window_shadow = v.popup_shadow;
    });
}

/// Font set-up: Segoe UI on Windows (like the website's system font) and the
/// icon font.
pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".into());
    for (name, file) in [("segoe", "segoeui.ttf"), ("segoe-symbol", "seguisym.ttf")] {
        let path = std::path::Path::new(&windir).join("Fonts").join(file);
        if let Ok(data) = std::fs::read(path) {
            fonts.font_data.insert(
                name.into(),
                std::sync::Arc::new(egui::FontData::from_owned(data)),
            );
            let family = fonts.families.entry(FontFamily::Proportional).or_default();
            if name == "segoe" {
                family.insert(0, name.into());
            } else {
                family.push(name.into());
            }
        }
    }
    fonts.font_data.insert(
        "icons".into(),
        std::sync::Arc::new(
            egui::FontData::from_static(include_bytes!("../../assets/material-symbols-subset.ttf"))
                .tweak(egui::FontTweak {
                    y_offset_factor: 0.0,
                    ..Default::default()
                }),
        ),
    );
    fonts.families.insert(icon_family(), vec!["icons".into()]);
    ctx.set_fonts(fonts);
}
