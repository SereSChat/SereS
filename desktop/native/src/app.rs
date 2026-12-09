//! The window (egui). Everything slow happens on the worker thread; this
//! file only draws the current state and sends commands.

use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use chrono::Local;
use eframe::egui::{
    self, Align, Color32, CornerRadius, FontId, Key, Layout, Margin, RichText, ScrollArea, Stroke,
    TextEdit, TextureHandle, Vec2,
};

use crate::{
    api::clean_server,
    client::{device_name, parse_time, LinkRequest, LoginStep, ShownKind, MESSAGE_LIMIT},
    i18n::{self, t, tf, Lang},
    models::{DeviceInfo, FileRef, Me, Member, UserRef},
    platform,
    storage::{Settings, Storage},
    update::{Release, VERSION},
    worker::{ChatRow, Cmd, Event, MsgRow, OpenedChat, Worker},
};

type Action = Box<dyn FnOnce(&mut SeresApp)>;

const ACCENT: Color32 = Color32::from_rgb(0x6c, 0x5c, 0xe7);

/// Set from other threads (tray, notification click): show the window.
static SHOW_REQUESTED: AtomicBool = AtomicBool::new(false);
static QUIT_REQUESTED: AtomicBool = AtomicBool::new(false);

enum Screen {
    Loading,
    Offline(String),
    Login,
    TwoFactor {
        token: String,
        methods: Vec<String>,
        backup_codes: bool,
    },
    Approval {
        main: Option<String>,
    },
    Link {
        qr: Option<TextureHandle>,
        url: String,
        code: String,
        check: String,
    },
    Main,
}

#[derive(Default)]
struct LoginForm {
    register: bool,
    name: String,
    email: String,
    password: String,
    code: String,
    /// Registration: waiting for the code from the e-mail.
    awaiting_email_code: bool,
    email_code: String,
    use_backup: bool,
    error: String,
    busy: bool,
    editing_server: bool,
    server: String,
}

#[derive(Default)]
struct ChatView {
    opened: Option<OpenedChat>,
    rows: Vec<MsgRow>,
    more: bool,
    typing: Vec<UserRef>,
    read_seq: i64,
    composer: String,
    reply_to: Option<MsgRow>,
    editing: Option<String>,
    sending: bool,
    error: String,
    show_info: bool,
    scroll_to_bottom: bool,
}

pub struct SeresApp {
    storage: Storage,
    settings: Settings,
    cmd: Sender<Cmd>,
    events: Receiver<Event>,
    screen: Screen,
    form: LoginForm,
    me: Option<Me>,
    chats: Vec<ChatRow>,
    search: String,
    selected: Option<String>,
    view: ChatView,
    images: HashMap<String, TextureHandle>,
    requested_images: HashSet<String>,
    devices: Vec<DeviceInfo>,
    is_main: bool,
    show_devices: bool,
    show_settings: bool,
    link_code: String,
    link_found: Option<LinkRequest>,
    friends: Option<Vec<UserRef>>,
    backup_codes: Option<Vec<String>>,
    update: Option<Release>,
    update_progress: Option<u8>,
    update_error: String,
    toasts: Vec<(String, Instant)>,
    focused: bool,
    last_typing: Instant,
    pending_open: Arc<Mutex<Option<String>>>,
    #[cfg(windows)]
    _tray: Option<tray_icon::TrayIcon>,
    start_hidden: bool,
}

fn apply_style(ctx: &egui::Context, dark: bool) {
    ctx.set_theme(if dark {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    });
    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = Vec2::new(8.0, 6.0);
        style.spacing.button_padding = Vec2::new(10.0, 5.0);
        style.visuals.selection.bg_fill = ACCENT;
        style.visuals.hyperlink_color = Color32::from_rgb(0x9b, 0x8f, 0xff);
        for (text_style, size) in [
            (egui::TextStyle::Body, 15.0),
            (egui::TextStyle::Button, 14.5),
            (egui::TextStyle::Small, 12.0),
            (egui::TextStyle::Heading, 22.0),
        ] {
            if let Some(font) = style.text_styles.get_mut(&text_style) {
                font.size = size;
            }
        }
    });
}

/// Uses Windows' own font (Segoe UI) when it is there; egui's emoji font stays as fallback.
fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".into());
    for (name, file) in [("segoe", "segoeui.ttf"), ("segoe-symbol", "seguisym.ttf")] {
        let path = std::path::Path::new(&windir).join("Fonts").join(file);
        if let Ok(data) = std::fs::read(path) {
            fonts
                .font_data
                .insert(name.into(), Arc::new(egui::FontData::from_owned(data)));
            let family = fonts
                .families
                .entry(egui::FontFamily::Proportional)
                .or_default();
            if name == "segoe" {
                family.insert(0, name.into());
            } else {
                family.push(name.into());
            }
        }
    }
    ctx.set_fonts(fonts);
}

fn qr_texture(ctx: &egui::Context, text: &str) -> Option<TextureHandle> {
    let code = qrcode::QrCode::new(text.as_bytes()).ok()?;
    let width = code.width();
    let colors = code.to_colors();
    let scale = 6;
    let quiet = 4;
    let size = (width + quiet * 2) * scale;
    let mut pixels = vec![Color32::WHITE; size * size];
    for y in 0..width {
        for x in 0..width {
            if colors[y * width + x] == qrcode::Color::Dark {
                for dy in 0..scale {
                    for dx in 0..scale {
                        let px = (x + quiet) * scale + dx;
                        let py = (y + quiet) * scale + dy;
                        pixels[py * size + px] = Color32::BLACK;
                    }
                }
            }
        }
    }
    let image = egui::ColorImage::new([size, size], pixels);
    Some(ctx.load_texture("link-qr", image, egui::TextureOptions::NEAREST))
}

fn format_time(iso: &str) -> String {
    parse_time(iso)
        .map(|t| t.with_timezone(&Local).format("%H:%M").to_string())
        .unwrap_or_default()
}

fn format_day(iso: &str) -> String {
    let Some(time) = parse_time(iso).map(|t| t.with_timezone(&Local)) else {
        return String::new();
    };
    let today = Local::now().date_naive();
    let day = time.date_naive();
    if day == today {
        t("chat.today")
    } else if Some(day) == today.pred_opt() {
        t("chat.yesterday")
    } else {
        time.format("%d.%m.%Y").to_string()
    }
}

fn initials(name: &str) -> String {
    name.chars()
        .find(|c| c.is_alphanumeric())
        .map(|c| c.to_uppercase().to_string())
        .unwrap_or_else(|| "?".into())
}

fn avatar(ui: &mut egui::Ui, name: &str, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    let hue = name
        .bytes()
        .fold(0u32, |a, b| a.wrapping_mul(31).wrapping_add(u32::from(b)))
        % 360;
    let color = egui::ecolor::Hsva::new(hue as f32 / 360.0, 0.45, 0.65, 1.0);
    ui.painter()
        .circle_filled(rect.center(), size / 2.0, Color32::from(color));
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        initials(name),
        FontId::proportional(size * 0.45),
        Color32::WHITE,
    );
}

fn find_urls(text: &str) -> Vec<String> {
    text.split_whitespace()
        .filter(|w| {
            w.split_once("://").is_some_and(|(scheme, rest)| {
                matches!(scheme, "https" | "http") && !rest.is_empty()
            })
        })
        .map(|w| w.trim_end_matches(['.', ',', ')', '!', '?']).to_string())
        .take(3)
        .collect()
}

impl SeresApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        storage: Storage,
        settings: Settings,
        start_hidden: bool,
    ) -> Self {
        install_fonts(&cc.egui_ctx);
        apply_style(&cc.egui_ctx, settings.dark);
        egui_extras::install_image_loaders(&cc.egui_ctx);
        Self::remember_window(cc);

        let (cmd_tx, cmd_rx) = mpsc::channel();
        let (event_tx, event_rx) = mpsc::channel();
        let ctx = cc.egui_ctx.clone();
        Worker::spawn(
            storage.clone(),
            settings.clone(),
            event_tx,
            cmd_rx,
            Box::new(move || ctx.request_repaint()),
        );
        let _ = cmd_tx.send(Cmd::Restore);

        let pending_open = Arc::new(Mutex::new(None));
        {
            let pending = pending_open.clone();
            let ctx = cc.egui_ctx.clone();
            platform::on_notification_click(move |chat_id| {
                if !chat_id.is_empty() {
                    if let Ok(mut p) = pending.lock() {
                        *p = Some(chat_id);
                    }
                }
                SHOW_REQUESTED.store(true, Ordering::SeqCst);
                platform::show_window();
                ctx.request_repaint();
            });
        }

        let form = LoginForm {
            server: settings.server.clone(),
            ..Default::default()
        };
        Self {
            #[cfg(windows)]
            _tray: create_tray(&cc.egui_ctx),
            storage,
            settings,
            cmd: cmd_tx,
            events: event_rx,
            screen: Screen::Loading,
            form,
            me: None,
            chats: Vec::new(),
            search: String::new(),
            selected: None,
            view: ChatView::default(),
            images: HashMap::new(),
            requested_images: HashSet::new(),
            devices: Vec::new(),
            is_main: false,
            show_devices: false,
            show_settings: false,
            link_code: String::new(),
            link_found: None,
            friends: None,
            backup_codes: None,
            update: None,
            update_progress: None,
            update_error: String::new(),
            toasts: Vec::new(),
            focused: true,
            last_typing: Instant::now(),
            pending_open,
            start_hidden,
        }
    }

    fn remember_window(cc: &eframe::CreationContext<'_>) {
        #[cfg(windows)]
        {
            use raw_window_handle::{HasWindowHandle, RawWindowHandle};
            if let Ok(handle) = cc.window_handle() {
                if let RawWindowHandle::Win32(h) = handle.as_raw() {
                    platform::set_hwnd(h.hwnd.get());
                }
            }
        }
        #[cfg(not(windows))]
        let _ = cc;
    }

    fn send(&self, cmd: Cmd) {
        let _ = self.cmd.send(cmd);
    }

    fn toast(&mut self, text: impl Into<String>) {
        let text = text.into();
        if !text.is_empty() {
            self.toasts.push((text, Instant::now()));
        }
    }

    fn handle_events(&mut self, ctx: &egui::Context) {
        while let Ok(event) = self.events.try_recv() {
            match event {
                Event::LoggedOut { reason } => {
                    self.reset_account();
                    self.screen = Screen::Login;
                    self.form.busy = false;
                    self.form.error = reason.unwrap_or_default();
                }
                Event::Offline(message) => self.screen = Screen::Offline(message),
                Event::Ready { me } => {
                    if self.settings.lang.is_empty() {
                        if let Some(lang) = me.lang.as_deref().and_then(Lang::parse) {
                            i18n::set_lang(lang);
                        }
                    }
                    self.me = Some(me);
                    self.form = LoginForm {
                        server: self.settings.server.clone(),
                        ..Default::default()
                    };
                    self.screen = Screen::Main;
                }
                Event::LoginStep(LoginStep::TwoFactor {
                    token,
                    methods,
                    backup_codes,
                }) => {
                    self.form.busy = false;
                    self.form.error.clear();
                    self.form.code.clear();
                    self.form.use_backup = !methods.iter().any(|m| m == "totp") && backup_codes;
                    self.screen = Screen::TwoFactor {
                        token,
                        methods,
                        backup_codes,
                    };
                }
                Event::LoginStep(_) => {}
                Event::LoginError(message) => {
                    self.form.busy = false;
                    self.form.error = message;
                    if matches!(self.screen, Screen::Approval { .. }) {
                        self.screen = Screen::Login;
                    }
                }
                Event::EmailCodeSent { resent } => {
                    self.form.busy = false;
                    self.form.awaiting_email_code = true;
                    if !resent {
                        self.form.email_code.clear();
                    }
                    self.form.error = if resent {
                        t("verify.resent")
                    } else {
                        String::new()
                    };
                }
                Event::BackupCodes(codes) => self.backup_codes = Some(codes),
                Event::Approval { main } => {
                    self.form.busy = false;
                    self.screen = Screen::Approval { main };
                }
                Event::Link {
                    qr,
                    url,
                    code,
                    check,
                } => {
                    self.form.error.clear();
                    self.screen = Screen::Link {
                        qr: qr_texture(ctx, &qr),
                        url,
                        code,
                        check,
                    };
                }
                Event::LinkError(message) => {
                    self.form.error = message;
                    self.screen = Screen::Login;
                }
                Event::Chats(rows) => {
                    self.chats = rows;
                    if let Some(selected) = &self.selected {
                        if let Some(row) = self.chats.iter().find(|r| &r.chat.id == selected) {
                            if let Some(opened) = &mut self.view.opened {
                                opened.chat.typing = row.chat.typing.clone();
                                opened.chat.presence = row.chat.presence.clone();
                            }
                        }
                    }
                }
                Event::Opened(opened) => {
                    if self.selected.as_deref() == Some(opened.chat.id.as_str()) {
                        self.view.opened = Some(*opened);
                    }
                }
                Event::Messages {
                    chat_id,
                    rows,
                    receipts,
                    typing,
                    more,
                } => {
                    if self.selected.as_deref() == Some(chat_id.as_str()) {
                        let grew =
                            rows.last().map(|r| r.seq) != self.view.rows.last().map(|r| r.seq);
                        self.view.rows = rows;
                        self.view.more = more;
                        self.view.typing = typing;
                        self.view.read_seq = receipts.map(|r| r.read_seq).unwrap_or(0);
                        if grew {
                            self.view.scroll_to_bottom = true;
                        }
                    }
                }
                Event::Sent { chat_id } => {
                    if self.selected.as_deref() == Some(chat_id.as_str()) {
                        self.view.sending = false;
                        self.view.error.clear();
                        self.view.scroll_to_bottom = true;
                    }
                }
                Event::SendFailed(message) => {
                    self.view.sending = false;
                    self.view.error = message;
                }
                Event::Toast(message) => self.toast(message),
                Event::Image { file_id, bytes } => {
                    if let Ok(image) = image::load_from_memory(&bytes) {
                        let image = image.thumbnail(640, 640).to_rgba8();
                        let size = [image.width() as usize, image.height() as usize];
                        let color = egui::ColorImage::from_rgba_unmultiplied(size, image.as_raw());
                        let texture = ctx.load_texture(
                            format!("img-{file_id}"),
                            color,
                            egui::TextureOptions::LINEAR,
                        );
                        self.images.insert(file_id, texture);
                    }
                }
                Event::Friends(friends) => self.friends = Some(friends),
                Event::OpenChat(id) => {
                    self.friends = None;
                    self.open_chat(id);
                }
                Event::Devices { devices, is_main } => {
                    self.devices = devices;
                    self.is_main = is_main;
                }
                Event::LinkFound(request) => self.link_found = Some(request),
                Event::UpdateRequired(release) => self.update = Some(release),
                Event::UpdateProgress(p) => self.update_progress = Some(p),
                Event::UpdateFailed(e) => {
                    self.update_progress = None;
                    self.update_error = tf("native.updateFailed", &[("error", &e)]);
                }
            }
        }
    }

    fn reset_account(&mut self) {
        self.me = None;
        self.chats.clear();
        self.selected = None;
        self.view = ChatView::default();
        self.images.clear();
        self.requested_images.clear();
        self.devices.clear();
        self.is_main = false;
        self.show_devices = false;
        self.show_settings = false;
        self.friends = None;
    }

    fn open_chat(&mut self, id: String) {
        if self.selected.as_deref() == Some(id.as_str()) {
            return;
        }
        let draft = std::mem::take(&mut self.view.composer);
        let _ = draft;
        self.view = ChatView {
            scroll_to_bottom: true,
            ..Default::default()
        };
        self.selected = Some(id.clone());
        self.send(Cmd::OpenChat(id));
    }

    fn save_settings(&mut self) {
        self.storage.save_settings(&self.settings);
        self.send(Cmd::Settings(self.settings.clone()));
    }

    // ------------------------------------------------------------- screens

    fn centered(ui: &mut egui::Ui, width: f32, add: impl FnOnce(&mut egui::Ui)) {
        egui::CentralPanel::default().show(ui, |ui| {
            ScrollArea::vertical().show(ui, |ui| {
                ui.add_space((ui.available_height() * 0.08).max(16.0));
                ui.vertical_centered(|ui| {
                    ui.set_max_width(width);
                    egui::Frame::group(ui.style())
                        .inner_margin(Margin::same(24))
                        .corner_radius(CornerRadius::same(12))
                        .show(ui, |ui| {
                            ui.set_width(width - 50.0);
                            add(ui);
                        });
                });
            });
        });
    }

    fn brand(ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.label(RichText::new("SereS").size(34.0).strong().color(ACCENT));
            ui.label(RichText::new(t("login.tagline")).weak());
        });
        ui.add_space(12.0);
    }

    /// Registration, second step: the code that was mailed to the address.
    fn email_code_step(ui: &mut egui::Ui, form: &mut LoginForm, enter: bool) -> Option<Cmd> {
        let mut action = None;
        ui.heading(t("verify.title"));
        ui.add_space(4.0);
        ui.label(tf("verify.hint", &[("email", form.email.trim())]));
        ui.add_space(6.0);
        ui.add(
            TextEdit::singleline(&mut form.email_code)
                .hint_text(t("verify.placeholder"))
                .char_limit(13)
                .desired_width(f32::INFINITY),
        );
        ui.add_space(4.0);
        let clicked = ui
            .add_enabled(
                !form.busy,
                egui::Button::new(RichText::new(t("verify.submit")).strong())
                    .fill(ACCENT)
                    .min_size(Vec2::new(ui.available_width(), 34.0)),
            )
            .clicked();
        if (clicked || enter) && !form.busy {
            let code: String = form
                .email_code
                .chars()
                .filter(|c| !c.is_whitespace() && *c != '-')
                .collect::<String>()
                .to_ascii_uppercase();
            if !(8..=12).contains(&code.len()) || !code.chars().all(|c| c.is_ascii_alphanumeric()) {
                form.error = t("verify.invalid");
            } else {
                form.busy = true;
                form.error = t("login.creating");
                action = Some(Cmd::Register {
                    username: form.name.trim().to_string(),
                    email: form.email.trim().to_string(),
                    password: form.password.clone(),
                    email_code: Some(code),
                });
            }
        }
        if !form.error.is_empty() {
            ui.add_space(4.0);
            ui.colored_label(Color32::from_rgb(0xf0, 0x8a, 0x5d), &form.error);
        }
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(!form.busy, egui::Link::new(t("verify.resend")))
                .clicked()
            {
                form.busy = true;
                action = Some(Cmd::ResendEmailCode {
                    username: form.name.trim().to_string(),
                    email: form.email.trim().to_string(),
                });
            }
            if ui
                .add_enabled(!form.busy, egui::Link::new(t("verify.back")))
                .clicked()
            {
                form.awaiting_email_code = false;
                form.error.clear();
            }
        });
        action
    }

    fn login_screen(&mut self, ui: &mut egui::Ui) {
        let mut action: Option<Cmd> = None;
        let mut start_link = false;
        let form = &mut self.form;
        let settings = &mut self.settings;
        let mut server_changed: Option<String> = None;
        Self::centered(ui, 420.0, |ui| {
            Self::brand(ui);
            ui.heading(t(if form.register {
                "login.registerTitle"
            } else {
                "login.title"
            }));
            ui.add_space(6.0);
            let enter = ui.input(|i| i.key_pressed(Key::Enter));
            if form.register && form.awaiting_email_code {
                action = Self::email_code_step(ui, form, enter);
                return;
            }
            if form.register {
                ui.add(
                    TextEdit::singleline(&mut form.name)
                        .hint_text(t("login.username"))
                        .desired_width(f32::INFINITY),
                );
                ui.add(
                    TextEdit::singleline(&mut form.email)
                        .hint_text(t("login.email"))
                        .desired_width(f32::INFINITY),
                );
                ui.add(
                    TextEdit::singleline(&mut form.password)
                        .password(true)
                        .hint_text(t("login.passwordNew"))
                        .desired_width(f32::INFINITY),
                );
            } else {
                ui.add(
                    TextEdit::singleline(&mut form.name)
                        .hint_text(t("login.usernameOrEmail"))
                        .desired_width(f32::INFINITY),
                );
                ui.add(
                    TextEdit::singleline(&mut form.password)
                        .password(true)
                        .hint_text(t("login.password"))
                        .desired_width(f32::INFINITY),
                );
            }
            ui.add_space(4.0);
            let label = t(if form.register {
                "login.registerButton"
            } else {
                "login.loginButton"
            });
            let clicked = ui
                .add_enabled(
                    !form.busy,
                    egui::Button::new(RichText::new(label).strong())
                        .fill(ACCENT)
                        .min_size(Vec2::new(ui.available_width(), 34.0)),
                )
                .clicked();
            if (clicked || (enter && !form.busy)) && !form.busy {
                let name = form.name.trim().to_string();
                if form.register {
                    let valid = name.len() >= 3
                        && name.len() <= 20
                        && name
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
                    if !valid {
                        form.error = t("login.invalidUsername");
                    } else if form.password.chars().count() < 8 {
                        form.error = t("login.passwordTooShort");
                    } else if !form.email.contains('@') {
                        form.error = t("login.missingFields");
                    } else {
                        form.busy = true;
                        form.error = t("verify.sending");
                        action = Some(Cmd::Register {
                            username: name,
                            email: form.email.trim().to_string(),
                            password: form.password.clone(),
                            email_code: None,
                        });
                    }
                } else if name.is_empty() || form.password.is_empty() {
                    form.error = t("login.missingFields");
                } else {
                    form.busy = true;
                    form.error = t("login.loggingIn");
                    action = Some(Cmd::Login {
                        name,
                        password: form.password.clone(),
                    });
                }
            }
            if !form.register
                && ui
                    .add_enabled(
                        !form.busy,
                        egui::Button::new(t("link.start"))
                            .min_size(Vec2::new(ui.available_width(), 30.0)),
                    )
                    .clicked()
            {
                start_link = true;
            }
            if !form.error.is_empty() {
                ui.add_space(4.0);
                ui.colored_label(Color32::from_rgb(0xf0, 0x8a, 0x5d), &form.error);
            }
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                let switch = if form.register {
                    t("login.haveAccount")
                } else {
                    t("login.registerTitle")
                };
                if ui.link(switch).clicked() {
                    form.register = !form.register;
                    form.awaiting_email_code = false;
                    form.error.clear();
                }
                if !form.register && ui.link(t("native.forgot")).clicked() {
                    platform::open_url(&format!("{}/login.html", settings.server));
                }
            });
            if form.register {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(t("login.tosPrefix")).small());
                    if ui.link(RichText::new(t("login.tosLink")).small()).clicked() {
                        platform::open_url(&format!("{}/tos.html", settings.server));
                    }
                    if ui
                        .link(RichText::new(t("login.privacyLink")).small())
                        .clicked()
                    {
                        platform::open_url(&format!("{}/privacy.html", settings.server));
                    }
                });
            }
            ui.separator();
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("{}:", t("native.server")))
                        .small()
                        .weak(),
                );
                if form.editing_server {
                    ui.add(TextEdit::singleline(&mut form.server).desired_width(200.0));
                    if ui.small_button("✔").clicked() {
                        match clean_server(&form.server) {
                            Some(server) => {
                                form.editing_server = false;
                                form.server = server.clone();
                                server_changed = Some(server);
                            }
                            None => form.error = t("native.serverInvalid"),
                        }
                    }
                } else {
                    ui.label(RichText::new(&settings.server).small().weak());
                    if ui.small_button(t("settings.edit")).clicked() {
                        form.editing_server = true;
                    }
                }
            });
            ui.horizontal(|ui| {
                for lang in Lang::ALL {
                    if ui
                        .selectable_label(i18n::lang() == lang, RichText::new(lang.label()).small())
                        .clicked()
                    {
                        i18n::set_lang(lang);
                        settings.lang = lang.code().into();
                    }
                }
            });
        });
        if let Some(server) = server_changed {
            self.settings.server = server.clone();
            self.save_settings();
            self.send(Cmd::SetServer(server));
            self.toast(t("native.serverSaved"));
        }
        if let Some(cmd) = action {
            self.send(cmd);
        }
        if start_link {
            self.form.error.clear();
            self.send(Cmd::StartLink);
        }
    }

    fn twofa_screen(&mut self, ui: &mut egui::Ui) {
        let Screen::TwoFactor {
            token,
            methods,
            backup_codes,
        } = &self.screen
        else {
            return;
        };
        let token = token.clone();
        let has_totp = methods.iter().any(|m| m == "totp");
        let only_passkey = !has_totp && !*backup_codes;
        let backup_codes = *backup_codes;
        let mut action = None;
        let mut back = false;
        let form = &mut self.form;
        Self::centered(ui, 420.0, |ui| {
            Self::brand(ui);
            ui.heading(t("twofa.loginTitle"));
            if only_passkey || methods.iter().any(|m| m == "passkey") {
                ui.label(RichText::new(t("native.passkeyHint")).weak());
            }
            if !only_passkey {
                let hint = if form.use_backup {
                    t("native.backupCode")
                } else {
                    t("twofa.codePlaceholder")
                };
                let response = ui.add(
                    TextEdit::singleline(&mut form.code)
                        .hint_text(hint)
                        .desired_width(f32::INFINITY),
                );
                let enter = response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                if (ui
                    .add_enabled(
                        !form.busy,
                        egui::Button::new(t("twofa.confirm"))
                            .fill(ACCENT)
                            .min_size(Vec2::new(ui.available_width(), 32.0)),
                    )
                    .clicked()
                    || enter)
                    && !form.busy
                {
                    form.busy = true;
                    form.error = t("login.loggingIn");
                    action = Some(if form.use_backup {
                        Cmd::Backup {
                            token: token.clone(),
                            code: form.code.clone(),
                        }
                    } else {
                        Cmd::Totp {
                            token: token.clone(),
                            code: form.code.clone(),
                        }
                    });
                }
                if backup_codes && has_totp {
                    let label = if form.use_backup {
                        t("twofa.codePlaceholder")
                    } else {
                        t("twofa.useBackup")
                    };
                    if ui.link(label).clicked() {
                        form.use_backup = !form.use_backup;
                        form.code.clear();
                    }
                }
            }
            if !form.error.is_empty() {
                ui.colored_label(Color32::from_rgb(0xf0, 0x8a, 0x5d), &form.error);
            }
            if ui.button(t("native.back")).clicked() {
                back = true;
            }
        });
        if let Some(cmd) = action {
            self.send(cmd);
        }
        if back {
            self.send(Cmd::CancelLogin);
            self.form.error.clear();
            self.form.busy = false;
            self.screen = Screen::Login;
        }
    }

    fn approval_screen(&mut self, ui: &mut egui::Ui) {
        let Screen::Approval { main } = &self.screen else {
            return;
        };
        let main = main.clone();
        let mut cancel = false;
        let mut link = false;
        Self::centered(ui, 440.0, |ui| {
            Self::brand(ui);
            ui.heading(t("approval.title"));
            ui.label(t("approval.hint"));
            if let Some(main) = &main {
                ui.label(RichText::new(tf("approval.mainIs", &[("device", main)])).strong());
            }
            ui.add_space(6.0);
            ui.spinner();
            ui.add_space(6.0);
            if ui.button(t("approval.useQr")).clicked() {
                link = true;
            }
            if ui.button(t("common.cancel")).clicked() {
                cancel = true;
            }
        });
        if link {
            self.send(Cmd::StartLink);
        }
        if cancel {
            self.send(Cmd::CancelLogin);
            self.screen = Screen::Login;
        }
    }

    fn link_screen(&mut self, ui: &mut egui::Ui) {
        let Screen::Link {
            qr,
            url,
            code,
            check,
        } = &self.screen
        else {
            return;
        };
        let (qr, url, code, check) = (qr.clone(), url.clone(), code.clone(), check.clone());
        let mut back = false;
        let mut copied = None;
        Self::centered(ui, 460.0, |ui| {
            ui.heading(t("link.title"));
            ui.label(t("link.hint"));
            ui.add_space(8.0);
            ui.vertical_centered(|ui| {
                if let Some(qr) = &qr {
                    ui.add(egui::Image::new(qr).fit_to_exact_size(Vec2::splat(240.0)));
                }
            });
            ui.add_space(8.0);
            ui.label(t("link.codeLabel"));
            ui.horizontal(|ui| {
                ui.label(RichText::new(&code).monospace().size(22.0).strong());
                if ui.small_button(t("native.copyCode")).clicked() {
                    copied = Some(code.replace('-', ""));
                }
            });
            ui.label(t("link.checkLabel"));
            ui.label(
                RichText::new(&check)
                    .monospace()
                    .size(22.0)
                    .strong()
                    .color(ACCENT),
            );
            ui.label(RichText::new(t("link.checkHint")).weak());
            ui.horizontal(|ui| {
                if ui.button(t("link.copy")).clicked() {
                    copied = Some(url.clone());
                }
                ui.spinner();
            });
            if ui.button(t("native.back")).clicked() {
                back = true;
            }
        });
        if let Some(text) = copied {
            ui.ctx().copy_text(text);
            self.toast(t("link.copied"));
        }
        if back {
            self.send(Cmd::StopLink);
            self.screen = Screen::Login;
        }
    }

    // ---------------------------------------------------------------- main

    fn sidebar(&mut self, ui: &mut egui::Ui) {
        egui::Panel::left("chats")
            .default_size(320.0)
            .size_range(240.0..=480.0)
            .frame(egui::Frame::side_top_panel(ui.style()).inner_margin(Margin::same(10)))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if let Some(me) = &self.me {
                        avatar(ui, me.name(), 34.0);
                        ui.vertical(|ui| {
                            ui.label(RichText::new(me.name()).strong());
                            ui.label(RichText::new(format!("@{}", me.username)).small().weak());
                        });
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("⚙").on_hover_text(t("menu.settings")).clicked() {
                            self.show_settings = true;
                        }
                        let waiting = if self.is_main {
                            self.devices.iter().filter(|d| !d.approved).count()
                        } else {
                            0
                        };
                        let label = if waiting > 0 {
                            format!("🖥 {waiting}")
                        } else {
                            "🖥".into()
                        };
                        if ui
                            .button(label)
                            .on_hover_text(t("native.devices"))
                            .clicked()
                        {
                            self.show_devices = true;
                            self.send(Cmd::LoadDevices);
                        }
                        if ui.button("✚").on_hover_text(t("native.newChat")).clicked() {
                            self.friends = Some(Vec::new());
                            self.send(Cmd::LoadFriends);
                        }
                    });
                });
                if self.is_main && self.devices.iter().any(|d| !d.approved) {
                    let count = self
                        .devices
                        .iter()
                        .filter(|d| !d.approved)
                        .count()
                        .to_string();
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new(tf("native.waitingDevice", &[("count", &count)]))
                                    .color(Color32::BLACK),
                            )
                            .fill(Color32::from_rgb(0xff, 0xc8, 0x57)),
                        )
                        .clicked()
                    {
                        self.show_devices = true;
                    }
                }
                ui.add(
                    TextEdit::singleline(&mut self.search)
                        .hint_text(t("app.search"))
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(4.0);
                let query = self.search.trim().to_lowercase();
                let mut open = None;
                ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let mut rows: Vec<&ChatRow> = self
                            .chats
                            .iter()
                            .filter(|r| r.chat.archived != Some(true))
                            .filter(|r| {
                                query.is_empty() || r.chat.name.to_lowercase().contains(&query)
                            })
                            .collect();
                        rows.sort_by_key(|r| std::cmp::Reverse(r.chat.pinned == Some(true)));
                        if rows.is_empty() {
                            ui.label(
                                RichText::new(t(if query.is_empty() {
                                    "list.noChats"
                                } else {
                                    "list.noChatsFound"
                                }))
                                .weak(),
                            );
                        }
                        for row in rows {
                            let selected = self.selected.as_deref() == Some(row.chat.id.as_str());
                            let fill = if selected {
                                ui.visuals().selection.bg_fill.gamma_multiply(0.35)
                            } else {
                                Color32::TRANSPARENT
                            };
                            let response = egui::Frame::new()
                                .fill(fill)
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::symmetric(8, 6))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        avatar(ui, &row.chat.name, 40.0);
                                        ui.vertical(|ui| {
                                            ui.horizontal(|ui| {
                                                let mut name =
                                                    RichText::new(&row.chat.name).strong();
                                                if row.chat.unread > 0 {
                                                    name = name
                                                        .color(ui.visuals().strong_text_color());
                                                }
                                                ui.label(name);
                                                if row.chat.muted == Some(true) {
                                                    ui.label(RichText::new("🔕").small());
                                                }
                                                if row.chat.pinned == Some(true) {
                                                    ui.label(RichText::new("📌").small());
                                                }
                                                ui.with_layout(
                                                    Layout::right_to_left(Align::Center),
                                                    |ui| {
                                                        if row.chat.unread > 0 {
                                                            ui.label(
                                                                RichText::new(format!(
                                                                    " {} ",
                                                                    row.chat.unread
                                                                ))
                                                                .small()
                                                                .strong()
                                                                .background_color(ACCENT)
                                                                .color(Color32::WHITE),
                                                            );
                                                        }
                                                        if let Some(m) = &row.chat.last_message {
                                                            ui.label(
                                                                RichText::new(format_time(
                                                                    &m.created_at,
                                                                ))
                                                                .small()
                                                                .weak(),
                                                            );
                                                        }
                                                    },
                                                );
                                            });
                                            let preview = if !row.chat.typing.is_empty() {
                                                format!(
                                                    "✍ {}",
                                                    row.chat
                                                        .typing
                                                        .iter()
                                                        .map(|u| u.name().to_string())
                                                        .collect::<Vec<_>>()
                                                        .join(", ")
                                                )
                                            } else {
                                                row.preview.clone()
                                            };
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(preview).small().weak(),
                                                )
                                                .truncate(),
                                            );
                                        });
                                    });
                                })
                                .response
                                .interact(egui::Sense::click());
                            if response.clicked() {
                                open = Some(row.chat.id.clone());
                            }
                            if response.hovered() {
                                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                            }
                        }
                    });
                if let Some(id) = open {
                    self.open_chat(id);
                }
            });
    }

    fn chat_area(&mut self, ui: &mut egui::Ui) {
        let Some(chat_id) = self.selected.clone() else {
            egui::CentralPanel::default().show(ui, |ui| {
                ui.centered_and_justified(|ui| {
                    ui.label(RichText::new(t("app.emptyState")).weak().size(18.0));
                });
            });
            return;
        };
        let title = self
            .view
            .opened
            .as_ref()
            .map(|o| o.chat.name.clone())
            .or_else(|| {
                self.chats
                    .iter()
                    .find(|r| r.chat.id == chat_id)
                    .map(|r| r.chat.name.clone())
            })
            .unwrap_or_default();

        // Header
        egui::Panel::top("chat-header")
            .frame(egui::Frame::side_top_panel(ui.style()).inner_margin(Margin::symmetric(14, 8)))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    avatar(ui, &title, 36.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&title).strong().size(17.0));
                        let sub = if !self.view.typing.is_empty() {
                            format!(
                                "✍ {}",
                                self.view
                                    .typing
                                    .iter()
                                    .map(|u| u.name().to_string())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            )
                        } else if let Some(opened) = &self.view.opened {
                            if opened.chat.is_group() {
                                format!(
                                    "🔒{}",
                                    tf(
                                        "chat.groupSub",
                                        &[("count", &opened.chat.members.len().to_string())]
                                    )
                                )
                            } else if opened.chat.presence.as_ref().is_some_and(|p| p.online) {
                                "● online".to_string()
                            } else {
                                format!("🔒{}", t("chat.dmSub"))
                            }
                        } else {
                            String::new()
                        };
                        ui.label(RichText::new(sub).small().weak());
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .selectable_label(self.view.show_info, "ℹ")
                            .on_hover_text(t("app.chatInfo"))
                            .clicked()
                        {
                            self.view.show_info = !self.view.show_info;
                        }
                    });
                });
            });

        if self.view.show_info {
            self.info_panel(ui);
        }

        // Composer
        egui::Panel::bottom("composer")
            .frame(egui::Frame::side_top_panel(ui.style()).inner_margin(Margin::symmetric(12, 8)))
            .show(ui, |ui| self.composer(ui, &chat_id));

        egui::CentralPanel::default().show(ui, |ui| {
            if let Some(opened) = &self.view.opened {
                if !opened.changed.is_empty() {
                    let names = opened
                        .changed
                        .iter()
                        .map(|m| m.name().to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    let changed = opened.changed.clone();
                    egui::Frame::new()
                        .fill(Color32::from_rgb(0x5a, 0x2a, 0x1a))
                        .corner_radius(8)
                        .inner_margin(10)
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(tf("chat.keyChanged", &[("names", &names)]))
                                    .color(Color32::WHITE),
                            );
                            if ui.button(t("chat.acceptKey")).clicked() {
                                self.send(Cmd::AcceptKeys(changed));
                            }
                        });
                }
                if !opened.missing.is_empty() {
                    let names = opened
                        .missing
                        .iter()
                        .map(|m| m.name().to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    ui.colored_label(
                        Color32::from_rgb(0xff, 0xc8, 0x57),
                        tf("chat.keyMissing", &[("names", &names)]),
                    );
                }
            }
            self.messages(ui, &chat_id);
        });
    }

    fn info_panel(&mut self, ui: &mut egui::Ui) {
        let Some(opened) = &self.view.opened else {
            return;
        };
        let members = opened.chat.members.clone();
        let safety = opened.safety.clone();
        let my_id = self.me.as_ref().map(|m| m.id.clone()).unwrap_or_default();
        let mut toggle = None;
        egui::Panel::right("chat-info")
            .default_size(300.0)
            .frame(egui::Frame::side_top_panel(ui.style()).inner_margin(Margin::same(12)))
            .show(ui, |ui| {
                ScrollArea::vertical().show(ui, |ui| {
                    ui.label(RichText::new(t("chat.banner")).small().weak());
                    ui.add_space(6.0);
                    ui.heading(t("native.members"));
                    for member in members.iter().filter(|m| m.id != my_id) {
                        ui.horizontal(|ui| {
                            avatar(ui, member.name(), 28.0);
                            ui.label(RichText::new(member.name()).strong());
                            ui.label(
                                RichText::new(format!("@{}", member.username))
                                    .small()
                                    .weak(),
                            );
                        });
                        if let Some((code, fp, verified)) = safety.get(&member.id) {
                            ui.label(RichText::new(t("native.safety")).small());
                            ui.label(RichText::new(code).monospace().small());
                            ui.label(
                                RichText::new(tf("native.safetyHint", &[("name", member.name())]))
                                    .small()
                                    .weak(),
                            );
                            let label = if *verified {
                                format!("✔ {}", t("native.verified"))
                            } else {
                                t("native.markVerified")
                            };
                            if ui.selectable_label(*verified, label).clicked() {
                                toggle = Some((member.id.clone(), fp.clone()));
                            }
                        }
                        ui.separator();
                    }
                });
            });
        if let Some((user_id, fp)) = toggle {
            self.send(Cmd::ToggleVerified { user_id, fp });
        }
    }

    fn composer(&mut self, ui: &mut egui::Ui, chat_id: &str) {
        let blocked = self
            .view
            .opened
            .as_ref()
            .is_some_and(|o| o.chat.blocked == Some(true));
        if blocked {
            ui.label(RichText::new(t("chat.blocked")).weak());
            return;
        }
        if let Some(reply) = &self.view.reply_to {
            let mut cancel = false;
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "↩ {}: {}",
                        reply.sender_name,
                        crate::client::content_preview(&reply.shown)
                    ))
                    .small()
                    .weak(),
                );
                if ui.small_button("✖").clicked() {
                    cancel = true;
                }
            });
            if cancel {
                self.view.reply_to = None;
            }
        }
        if self.view.editing.is_some() {
            let mut cancel = false;
            ui.horizontal(|ui| {
                ui.label(RichText::new(t("msg.editing")).small().weak());
                if ui.small_button("✖").clicked() {
                    cancel = true;
                }
            });
            if cancel {
                self.view.editing = None;
                self.view.composer.clear();
            }
        }
        if !self.view.error.is_empty() {
            ui.colored_label(Color32::from_rgb(0xf0, 0x8a, 0x5d), &self.view.error);
        }
        let mut send_now = false;
        let mut attach = false;
        ui.horizontal(|ui| {
            if ui.button("📎").on_hover_text(t("file.attach")).clicked() {
                attach = true;
            }
            let width = ui.available_width() - 80.0;
            let response = ui.add(
                TextEdit::multiline(&mut self.view.composer)
                    .hint_text(t("chat.placeholder"))
                    .desired_rows(1)
                    .desired_width(width)
                    .lock_focus(true)
                    .return_key(None),
            );
            if response.has_focus() {
                let enter = ui.input(|i| i.key_pressed(Key::Enter) && !i.modifiers.shift);
                if enter {
                    // Remove the line break the key added.
                    if self.view.composer.ends_with('\n') {
                        self.view.composer.pop();
                    }
                    send_now = true;
                }
            }
            if response.changed() && self.last_typing.elapsed() > Duration::from_secs(3) {
                self.last_typing = Instant::now();
                self.send(Cmd::Typing(chat_id.to_string()));
            }
            if ui
                .add_enabled(
                    !self.view.sending,
                    egui::Button::new(RichText::new(t("chat.send")).strong()).fill(ACCENT),
                )
                .clicked()
            {
                send_now = true;
            }
        });
        if attach {
            if let Some(paths) = rfd::FileDialog::new().pick_files() {
                self.view.sending = true;
                self.send(Cmd::SendFiles {
                    chat_id: chat_id.to_string(),
                    paths,
                });
            }
        }
        // Files dropped onto the window.
        let dropped: Vec<std::path::PathBuf> = ui.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .map(|f| f.path().to_path_buf())
                .filter(|p| !p.as_os_str().is_empty())
                .collect()
        });
        if !dropped.is_empty() {
            self.view.sending = true;
            self.send(Cmd::SendFiles {
                chat_id: chat_id.to_string(),
                paths: dropped,
            });
        }
        if send_now {
            let text = self.view.composer.trim().to_string();
            if text.is_empty() || self.view.sending {
                return;
            }
            if text.chars().count() > MESSAGE_LIMIT {
                self.view.error = tf("msg.tooLong", &[("limit", &MESSAGE_LIMIT.to_string())]);
                return;
            }
            let reply = self.view.reply_to.take().map(|r| {
                let preview: String = crate::client::content_preview(&r.shown)
                    .chars()
                    .take(120)
                    .collect();
                (r.id, r.sender_id, preview)
            });
            self.view.sending = true;
            self.view.error.clear();
            let edit = self.view.editing.take();
            self.send(Cmd::Send {
                chat_id: chat_id.to_string(),
                text,
                reply,
                edit,
            });
            self.view.composer.clear();
        }
    }

    fn messages(&mut self, ui: &mut egui::Ui, chat_id: &str) {
        let mut load_older = false;
        let mut actions: Vec<Action> = Vec::new();
        let is_group = self.view.opened.as_ref().is_some_and(|o| o.chat.is_group());
        let stick = std::mem::take(&mut self.view.scroll_to_bottom);
        let area = ScrollArea::vertical()
            .auto_shrink([false, false])
            .stick_to_bottom(true);
        let mut need_images = Vec::new();
        area.show(ui, |ui| {
            ui.add_space(6.0);
            if self.view.more && ui.button(t("chat.loadOlder")).clicked() {
                load_older = true;
            }
            let mut last_day = String::new();
            let max_width = (ui.available_width() * 0.72).max(240.0);
            for row in &self.view.rows {
                let day = format_day(&row.created_at);
                if day != last_day {
                    ui.vertical_centered(|ui| {
                        ui.label(RichText::new(&day).small().weak());
                    });
                    last_day = day;
                }
                if row.shown.kind == ShownKind::System {
                    ui.vertical_centered(|ui| {
                        ui.label(RichText::new(&row.shown.text).small().italics().weak());
                    });
                    continue;
                }
                let layout = if row.mine {
                    Layout::right_to_left(Align::Min)
                } else {
                    Layout::left_to_right(Align::Min)
                };
                ui.with_layout(layout, |ui| {
                    let fill = if row.mine {
                        ACCENT.gamma_multiply(0.55)
                    } else {
                        ui.visuals().faint_bg_color.gamma_multiply(2.5)
                    };
                    let response = egui::Frame::new()
                        .fill(fill)
                        .stroke(Stroke::new(
                            0.5,
                            ui.visuals().widgets.noninteractive.bg_stroke.color,
                        ))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.set_max_width(max_width);
                            ui.with_layout(Layout::top_down(Align::Min), |ui| {
                                if is_group && !row.mine {
                                    ui.label(
                                        RichText::new(&row.sender_name)
                                            .small()
                                            .strong()
                                            .color(ACCENT),
                                    );
                                }
                                if let Some(content) = &row.shown.content {
                                    if content.forwarded == Some(true) {
                                        ui.label(
                                            RichText::new(format!("↪ {}", t("msg.forwarded")))
                                                .small()
                                                .weak(),
                                        );
                                    }
                                    if let Some(reply) = &content.reply {
                                        egui::Frame::new()
                                            .fill(ui.visuals().extreme_bg_color)
                                            .corner_radius(6)
                                            .inner_margin(6)
                                            .show(ui, |ui| {
                                                ui.label(
                                                    RichText::new(&reply.preview).small().weak(),
                                                );
                                            });
                                    }
                                    if let Some(file) = &content.file {
                                        Self::file_view(
                                            ui,
                                            file,
                                            &self.images,
                                            &mut need_images,
                                            chat_id,
                                            &mut actions,
                                        );
                                    }
                                    if content.poll.is_some() || content.location.is_some() {
                                        ui.label(
                                            RichText::new(crate::client::content_preview(
                                                &row.shown,
                                            ))
                                            .strong(),
                                        );
                                        ui.label(
                                            RichText::new(t("native.unsupported")).small().weak(),
                                        );
                                    }
                                }
                                match row.shown.kind {
                                    ShownKind::Deleted => {
                                        ui.label(RichText::new(&row.shown.text).italics().weak());
                                    }
                                    ShownKind::Error => {
                                        ui.label(
                                            RichText::new(format!("⚠ {}", row.shown.text))
                                                .color(Color32::from_rgb(0xf0, 0x8a, 0x5d)),
                                        );
                                    }
                                    ShownKind::Legacy => {
                                        ui.label(
                                            RichText::new(format!("⚠ {}", t("msg.notEncrypted")))
                                                .small()
                                                .weak(),
                                        );
                                        ui.add(egui::Label::new(&row.shown.text).selectable(true));
                                    }
                                    _ => {
                                        if !row.shown.text.is_empty() {
                                            ui.add(
                                                egui::Label::new(RichText::new(&row.shown.text))
                                                    .selectable(true)
                                                    .wrap(),
                                            );
                                            for url in find_urls(&row.shown.text) {
                                                ui.hyperlink_to(RichText::new(&url).small(), &url);
                                            }
                                        }
                                    }
                                }
                                ui.horizontal(|ui| {
                                    let mut meta = format_time(&row.created_at);
                                    if row.edited {
                                        meta = format!("{} · {meta}", t("msg.edited"));
                                    }
                                    if row.mine {
                                        meta.push_str(if self.view.read_seq >= row.seq {
                                            "  ✔✔"
                                        } else {
                                            "  ✔"
                                        });
                                    }
                                    ui.label(RichText::new(meta).small().weak());
                                });
                                if !row.reactions.is_empty() {
                                    ui.horizontal_wrapped(|ui| {
                                        for (emoji, count, mine) in &row.reactions {
                                            let text = if *count > 1 {
                                                format!("{emoji} {count}")
                                            } else {
                                                emoji.clone()
                                            };
                                            let _ = ui.selectable_label(*mine, text);
                                        }
                                    });
                                }
                            });
                        })
                        .response;
                    let row_c = row.clone();
                    let chat = chat_id.to_string();
                    response.interact(egui::Sense::click()).context_menu(|ui| {
                        let deleted =
                            matches!(row_c.shown.kind, ShownKind::Deleted | ShownKind::Error);
                        if !deleted {
                            ui.horizontal(|ui| {
                                for emoji in ["👍", "❤", "😂", "😮", "😢", "🙏"] {
                                    if ui.button(emoji).clicked() {
                                        let (chat, target, emoji) =
                                            (chat.clone(), row_c.id.clone(), emoji.to_string());
                                        actions.push(Box::new(move |app: &mut SeresApp| {
                                            app.send(Cmd::React {
                                                chat_id: chat,
                                                target,
                                                emoji,
                                            })
                                        }));
                                        ui.close();
                                    }
                                }
                            });
                            if ui.button(t("msg.menuReply").trim()).clicked() {
                                let r = row_c.clone();
                                actions.push(Box::new(move |app: &mut SeresApp| {
                                    app.view.reply_to = Some(r)
                                }));
                                ui.close();
                            }
                            if !row_c.shown.text.is_empty()
                                && ui.button(t("msg.menuCopy").trim()).clicked()
                            {
                                ui.ctx().copy_text(row_c.shown.text.clone());
                                ui.close();
                            }
                            if row_c.mine
                                && row_c.shown.kind == ShownKind::Text
                                && row_c
                                    .shown
                                    .content
                                    .as_ref()
                                    .is_some_and(|c| c.file.is_none() && c.poll.is_none())
                                && ui.button(t("msg.menuEdit").trim()).clicked()
                            {
                                let (id, text) = (row_c.id.clone(), row_c.shown.text.clone());
                                actions.push(Box::new(move |app: &mut SeresApp| {
                                    app.view.editing = Some(id);
                                    app.view.composer = text;
                                }));
                                ui.close();
                            }
                        }
                        if row_c.mine
                            && row_c.shown.kind != ShownKind::Deleted
                            && ui.button(t("msg.menuDelete").trim()).clicked()
                        {
                            let (chat, id) = (chat.clone(), row_c.id.clone());
                            actions.push(Box::new(move |app: &mut SeresApp| {
                                app.send(Cmd::Delete {
                                    chat_id: chat,
                                    message_id: id,
                                })
                            }));
                            ui.close();
                        }
                    });
                });
                ui.add_space(2.0);
            }
            ui.add_space(8.0);
            if stick {
                ui.scroll_to_cursor(Some(Align::BOTTOM));
            }
        });
        if load_older {
            self.send(Cmd::LoadOlder);
        }
        for file in need_images {
            if self.requested_images.insert(file.id.clone()) {
                self.send(Cmd::LoadImage {
                    chat_id: chat_id.to_string(),
                    file,
                });
            }
        }
        for action in actions {
            action(self);
        }
    }

    fn file_view(
        ui: &mut egui::Ui,
        file: &FileRef,
        images: &HashMap<String, TextureHandle>,
        need: &mut Vec<FileRef>,
        chat_id: &str,
        actions: &mut Vec<Action>,
    ) {
        if file.kind == "image" {
            match images.get(&file.id) {
                Some(texture) => {
                    ui.add(
                        egui::Image::new(texture)
                            .max_size(Vec2::new(320.0, 320.0))
                            .corner_radius(6),
                    );
                }
                None => {
                    need.push(file.clone());
                    ui.spinner();
                }
            }
        }
        ui.horizontal(|ui| {
            let size = if file.size > 1024 * 1024 {
                format!("{:.1} MB", file.size as f64 / 1048576.0)
            } else {
                format!("{} KB", (file.size / 1024).max(1))
            };
            ui.label(format!("📎 {} ({size})", file.name));
            if ui.small_button(t("native.saveFile")).clicked() {
                let file = file.clone();
                let chat = chat_id.to_string();
                actions.push(Box::new(move |app: &mut SeresApp| {
                    if let Some(path) = rfd::FileDialog::new().set_file_name(&file.name).save_file()
                    {
                        app.send(Cmd::SaveFile {
                            chat_id: chat,
                            file,
                            path,
                        });
                    }
                }));
            }
        });
    }

    // ------------------------------------------------------------- windows

    fn devices_window(&mut self, ctx: &egui::Context) {
        if !self.show_devices {
            return;
        }
        let mut open = true;
        let mut cmds = Vec::new();
        egui::Window::new(t("native.devices"))
            .open(&mut open)
            .collapsible(false)
            .default_width(460.0)
            .show(ctx, |ui| {
                ui.label(RichText::new(t("devices.hint")).weak());
                for device in &self.devices {
                    ui.separator();
                    ui.horizontal(|ui| {
                        let name = device
                            .user_agent
                            .as_deref()
                            .map(device_name)
                            .unwrap_or_else(|| "?".into());
                        ui.label(RichText::new(name).strong());
                        if device.current {
                            ui.label(RichText::new(t("devices.thisDevice")).small().color(ACCENT));
                        }
                        if device.main {
                            ui.label(RichText::new(t("devices.main")).small().weak());
                        }
                    });
                    if let Some(seen) = &device.last_seen {
                        ui.label(
                            RichText::new(tf(
                                "devices.lastActive",
                                &[(
                                    "time",
                                    &format!("{} {}", format_day(seen), format_time(seen)),
                                )],
                            ))
                            .small()
                            .weak(),
                        );
                    }
                    if !device.approved {
                        ui.label(
                            RichText::new(t("devices.waiting"))
                                .color(Color32::from_rgb(0xff, 0xc8, 0x57)),
                        );
                        if self.is_main {
                            ui.horizontal(|ui| {
                                if ui.button(t("devices.allow")).clicked() {
                                    cmds.push(Cmd::ApproveDevice {
                                        id: device.id.clone(),
                                        allow: true,
                                    });
                                }
                                if ui.button(t("devices.deny")).clicked() {
                                    cmds.push(Cmd::ApproveDevice {
                                        id: device.id.clone(),
                                        allow: false,
                                    });
                                }
                            });
                        }
                    } else if self.is_main
                        && !device.current
                        && ui.small_button(t("devices.logOut")).clicked()
                    {
                        cmds.push(Cmd::LogOutDevice(device.id.clone()));
                    }
                }
                ui.separator();
                ui.heading(t("native.linkDevice"));
                if self.is_main {
                    ui.label(t("native.linkCodeHint"));
                    ui.horizontal(|ui| {
                        ui.add(
                            TextEdit::singleline(&mut self.link_code)
                                .hint_text("ABCD-EFGH")
                                .desired_width(200.0),
                        );
                        if ui.button(t("link.continue")).clicked()
                            && !self.link_code.trim().is_empty()
                        {
                            cmds.push(Cmd::FindLink(self.link_code.trim().to_string()));
                        }
                    });
                } else {
                    ui.label(RichText::new(t("link.mainOnly")).weak());
                }
            });
        if !open {
            self.show_devices = false;
        }
        for cmd in cmds {
            self.send(cmd);
        }
        if let Some(request) = self.link_found.clone() {
            let mut decided = None;
            egui::Modal::new(egui::Id::unique("link-confirm")).show(ctx, |ui| {
                ui.set_width(420.0);
                ui.heading(t("link.confirmTitle"));
                let device = request
                    .user_agent
                    .as_deref()
                    .map(device_name)
                    .unwrap_or_else(|| "?".into());
                ui.label(tf("link.confirmText", &[("device", &device)]));
                ui.label(
                    RichText::new(tf("link.checkCompare", &[("code", &request.check)])).strong(),
                );
                ui.horizontal(|ui| {
                    if ui
                        .add(egui::Button::new(t("native.allowLink")).fill(ACCENT))
                        .clicked()
                    {
                        decided = Some(true);
                    }
                    if ui.button(t("devices.deny")).clicked() {
                        decided = Some(false);
                    }
                });
            });
            if let Some(allow) = decided {
                self.link_found = None;
                self.link_code.clear();
                self.send(if allow {
                    Cmd::ApproveLink(request)
                } else {
                    Cmd::DenyLink(request)
                });
            }
        }
    }

    fn settings_window(&mut self, ctx: &egui::Context) {
        if !self.show_settings {
            return;
        }
        let mut open = true;
        let mut changed = false;
        let mut logout = false;
        let mut lang_changed = None;
        let fingerprint = self
            .me
            .as_ref()
            .map(|m| crate::crypto::fingerprint(&m.pub_ecdh, &m.pub_sign))
            .unwrap_or_default();
        egui::Window::new(t("settings.title"))
            .open(&mut open)
            .collapsible(false)
            .default_width(440.0)
            .show(ctx, |ui| {
                ui.label(t("settings.languageText"));
                ui.horizontal(|ui| {
                    for lang in Lang::ALL {
                        if ui
                            .selectable_label(i18n::lang() == lang, lang.label())
                            .clicked()
                        {
                            lang_changed = Some(lang);
                        }
                    }
                });
                ui.separator();
                changed |= ui
                    .checkbox(&mut self.settings.dark, t("native.dark"))
                    .changed();
                changed |= ui
                    .checkbox(&mut self.settings.notifications, t("native.notifications"))
                    .changed();
                changed |= ui
                    .checkbox(
                        &mut self.settings.notification_text,
                        t("native.notificationText"),
                    )
                    .changed();
                // Store build: no autostart (the package can't register itself).
                if !cfg!(feature = "store")
                    && ui
                        .checkbox(&mut self.settings.autostart, t("native.autostart"))
                        .changed()
                {
                    platform::set_autostart(self.settings.autostart);
                    changed = true;
                }
                changed |= ui
                    .checkbox(&mut self.settings.close_to_tray, t("native.closeToTray"))
                    .changed();
                ui.separator();
                ui.label(t("settings.fingerprintText"));
                ui.label(
                    RichText::new(
                        fingerprint
                            .as_bytes()
                            .chunks(4)
                            .map(|c| String::from_utf8_lossy(c).to_string())
                            .collect::<Vec<_>>()
                            .join(" "),
                    )
                    .monospace()
                    .small(),
                );
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    if ui.link(t("native.openWebsite")).clicked() {
                        platform::open_url(&self.settings.server);
                    }
                    if ui.link(t("menu.privacy").trim()).clicked() {
                        platform::open_url(&format!("{}/privacy.html", self.settings.server));
                    }
                });
                ui.label(
                    RichText::new(tf("native.about", &[("version", VERSION)]))
                        .small()
                        .weak(),
                );
                ui.label(
                    RichText::new(format!("{}: {}", t("native.server"), self.settings.server))
                        .small()
                        .weak(),
                );
                ui.add_space(6.0);
                if ui.button(t("menu.logout")).clicked() {
                    logout = true;
                }
            });
        if let Some(lang) = lang_changed {
            i18n::set_lang(lang);
            self.settings.lang = lang.code().into();
            changed = true;
        }
        if changed {
            apply_style(ctx, self.settings.dark);
            self.save_settings();
        }
        if logout {
            self.show_settings = false;
            self.send(Cmd::Logout);
        }
        if !open {
            self.show_settings = false;
        }
    }

    fn new_chat_window(&mut self, ctx: &egui::Context) {
        let Some(friends) = self.friends.clone() else {
            return;
        };
        let mut open = true;
        let mut pick = None;
        egui::Window::new(t("native.newChat"))
            .open(&mut open)
            .collapsible(false)
            .default_width(320.0)
            .show(ctx, |ui| {
                if friends.is_empty() {
                    ui.label(RichText::new(t("native.noFriends")).weak());
                }
                ScrollArea::vertical().max_height(400.0).show(ui, |ui| {
                    for friend in &friends {
                        ui.horizontal(|ui| {
                            avatar(ui, friend.name(), 28.0);
                            if ui
                                .link(format!("{} (@{})", friend.name(), friend.username))
                                .clicked()
                            {
                                pick = Some(friend.username.clone());
                            }
                        });
                    }
                });
            });
        if let Some(username) = pick {
            self.send(Cmd::OpenDm(username));
        }
        if !open {
            self.friends = None;
        }
    }

    fn backup_codes_window(&mut self, ctx: &egui::Context) {
        let Some(codes) = self.backup_codes.clone() else {
            return;
        };
        let mut close = false;
        egui::Modal::new(egui::Id::unique("backup-codes")).show(ctx, |ui| {
            ui.set_width(400.0);
            ui.heading(t("settings.codesText").trim());
            for code in &codes {
                ui.label(RichText::new(code).monospace().size(16.0));
            }
            ui.horizontal(|ui| {
                if ui.button(t("link.copy")).clicked() {
                    ui.ctx().copy_text(codes.join("\n"));
                }
                if ui.button(t("common.close")).clicked() {
                    close = true;
                }
            });
        });
        if close {
            self.backup_codes = None;
        }
    }

    fn update_screen(&mut self, ui: &mut egui::Ui) -> bool {
        let Some(release) = self.update.clone() else {
            return false;
        };
        let mut start = false;
        let progress = self.update_progress;
        let error = self.update_error.clone();
        Self::centered(ui, 420.0, |ui| {
            Self::brand(ui);
            ui.heading(t("native.updateTitle"));
            ui.label(RichText::new(format!("{VERSION} → {}", release.version)).weak());
            match progress {
                Some(p) => {
                    ui.label(tf("native.updating", &[("percent", &p.to_string())]));
                    ui.add(egui::ProgressBar::new(f32::from(p) / 100.0));
                }
                None => {
                    if ui
                        .add(
                            egui::Button::new(RichText::new(t("native.updateNow")).strong())
                                .fill(ACCENT)
                                .min_size(Vec2::new(ui.available_width(), 34.0)),
                        )
                        .clicked()
                    {
                        start = true;
                    }
                }
            }
            if !error.is_empty() {
                ui.colored_label(Color32::from_rgb(0xf0, 0x8a, 0x5d), error);
            }
        });
        if start {
            self.update_error.clear();
            // Store build: the Store app does the update, the button stays.
            if !cfg!(feature = "store") {
                self.update_progress = Some(0);
            }
            self.send(Cmd::Update(release));
        }
        true
    }

    fn toasts(&mut self, ctx: &egui::Context) {
        self.toasts
            .retain(|(_, at)| at.elapsed() < Duration::from_secs(4));
        if self.toasts.is_empty() {
            return;
        }
        egui::Area::new(egui::Id::unique("toasts"))
            .anchor(egui::Align2::CENTER_BOTTOM, Vec2::new(0.0, -90.0))
            .show(ctx, |ui| {
                for (text, _) in &self.toasts {
                    egui::Frame::popup(ui.style()).show(ui, |ui| {
                        ui.label(text);
                    });
                }
            });
        ctx.request_repaint_after(Duration::from_millis(500));
    }
}

#[cfg(windows)]
fn create_tray(ctx: &egui::Context) -> Option<tray_icon::TrayIcon> {
    use tray_icon::{
        menu::{Menu, MenuEvent, MenuItem},
        Icon, MouseButton, TrayIconBuilder, TrayIconEvent,
    };
    let png = image::load_from_memory(include_bytes!("../assets/icon-64.png"))
        .ok()?
        .to_rgba8();
    let (w, h) = png.dimensions();
    let icon = Icon::from_rgba(png.into_raw(), w, h).ok()?;
    let menu = Menu::new();
    let open = MenuItem::new(t("native.open"), true, None);
    let quit = MenuItem::new(t("native.quit"), true, None);
    menu.append(&open).ok()?;
    menu.append(&quit).ok()?;
    let (open_id, quit_id) = (open.id().clone(), quit.id().clone());
    let tray = TrayIconBuilder::new()
        .with_icon(icon)
        .with_tooltip("SereS")
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .build()
        .ok()?;
    let c = ctx.clone();
    MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
        if event.id == open_id {
            SHOW_REQUESTED.store(true, Ordering::SeqCst);
            platform::show_window();
        } else if event.id == quit_id {
            QUIT_REQUESTED.store(true, Ordering::SeqCst);
        }
        c.request_repaint();
    }));
    let c = ctx.clone();
    TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
        if let TrayIconEvent::Click {
            button: MouseButton::Left,
            ..
        }
        | TrayIconEvent::DoubleClick {
            button: MouseButton::Left,
            ..
        } = event
        {
            SHOW_REQUESTED.store(true, Ordering::SeqCst);
            platform::show_window();
            c.request_repaint();
        }
    }));
    Some(tray)
}

impl eframe::App for SeresApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.handle_events(ctx);
        if self.start_hidden {
            self.start_hidden = false;
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }
        if QUIT_REQUESTED.load(Ordering::SeqCst) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if SHOW_REQUESTED.swap(false, Ordering::SeqCst) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            let pending = self.pending_open.lock().ok().and_then(|mut p| p.take());
            if let Some(chat_id) = pending {
                if matches!(self.screen, Screen::Main) {
                    self.open_chat(chat_id);
                }
            }
        }
        // Closing the window keeps SereS running in the tray.
        if ctx.input(|i| i.viewport().close_requested())
            && self.settings.close_to_tray
            && cfg!(windows)
            && !QUIT_REQUESTED.load(Ordering::SeqCst)
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }
        let focused = ctx.input(|i| {
            i.viewport().focused.unwrap_or(true) && !i.viewport().minimized.unwrap_or(false)
        });
        if focused != self.focused {
            self.focused = focused;
            self.send(Cmd::Focus(focused));
        }
        #[cfg(windows)]
        if let Some(tray) = &self._tray {
            let count = platform::badge_count();
            let tip = if count > 0 {
                format!("SereS ({count})")
            } else {
                "SereS".into()
            };
            let _ = tray.set_tooltip(Some(tip));
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        if self.update_screen(ui) {
            return;
        }
        match &self.screen {
            Screen::Loading => {
                egui::CentralPanel::default().show(ui, |ui| {
                    ui.centered_and_justified(|ui| {
                        ui.vertical_centered(|ui| {
                            ui.label(RichText::new("SereS").size(34.0).strong().color(ACCENT));
                            ui.spinner();
                        });
                    });
                });
            }
            Screen::Offline(message) => {
                let message = message.clone();
                let mut retry = false;
                Self::centered(ui, 420.0, |ui| {
                    Self::brand(ui);
                    ui.label(t("native.offline"));
                    ui.label(RichText::new(message).small().weak());
                    if ui.button(t("native.retry")).clicked() {
                        retry = true;
                    }
                });
                if retry {
                    self.screen = Screen::Loading;
                    self.send(Cmd::Restore);
                }
                ctx.request_repaint_after(Duration::from_secs(10));
            }
            Screen::Login => self.login_screen(ui),
            Screen::TwoFactor { .. } => self.twofa_screen(ui),
            Screen::Approval { .. } => self.approval_screen(ui),
            Screen::Link { .. } => self.link_screen(ui),
            Screen::Main => {
                self.sidebar(ui);
                self.chat_area(ui);
                self.devices_window(&ctx);
                self.settings_window(&ctx);
                self.new_chat_window(&ctx);
            }
        }
        self.backup_codes_window(&ctx);
        self.toasts(&ctx);
        // Keep the list fresh while the window is open (the worker sends events).
        ctx.request_repaint_after(Duration::from_secs(2));
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.storage.save_settings(&self.settings);
    }
}

#[allow(dead_code)]
fn member_names(members: &[Member]) -> String {
    members
        .iter()
        .map(|m| m.name().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}
