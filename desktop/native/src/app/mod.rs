//! The window (egui). Everything slow happens on the worker thread; these
//! files only draw the current state and send commands. The layout follows
//! the website: a rail on the left (chats, friends, requests, Matrix,
//! settings), the list, and the open chat.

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
    self, Color32, CornerRadius, Key, Margin, RichText, ScrollArea, Stroke, TextEdit,
    TextureHandle, Vec2,
};

use crate::{
    client::{parse_time, LinkRequest, LoginStep, Scheduled, Social},
    i18n::{self, t, tf, Lang},
    models::{Content, DeviceInfo, Me, UserRef},
    platform,
    storage::{Settings, Storage},
    update::{Release, VERSION},
    worker::{ChatRow, Cmd, Event, Form, MsgRow, OpenedChat, Worker},
};

mod call;
mod chat;
mod dialogs;
mod facts;
mod matrix_call_ui;
mod matrix_ui;
mod nav;
mod recover;
mod settings;
pub mod theme;

use theme::{icon, pal};

type Action = Box<dyn FnOnce(&mut SeresApp)>;

/// Set from other threads (tray, notification click): show the window.
static SHOW_REQUESTED: AtomicBool = AtomicBool::new(false);
static QUIT_REQUESTED: AtomicBool = AtomicBool::new(false);

enum Screen {
    Loading,
    Offline(String),
    Login,
    /// Forgot the password.
    Recover,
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
        check: Option<String>,
    },
    Main,
}

/// The views of the rail on the left (like the website).
#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Chats,
    Friends,
    Requests,
    Matrix,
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
    recover_mail: bool,
    recover_code: String,
    recover_new: String,
    recover_repeat: String,
    error: String,
    busy: bool,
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
    scroll_to_bottom: bool,
    /// Search in this chat (the bar under the header).
    search: Option<String>,
    search_index: usize,
    /// Scroll to this message (search hit, pinned message).
    jump_to: Option<String>,
    emoji_open: bool,
    scheduled: Vec<Scheduled>,
}

/// The modal dialogs (one at a time, like on the website).
enum Dialog {
    NewChat {
        selected: Vec<String>,
        name: String,
        filter: String,
        error: String,
    },
    AddFriend {
        username: String,
        message: String,
        error: bool,
    },
    Invite {
        url: String,
        qr: Option<TextureHandle>,
    },
    ChatInfo {
        rename: String,
        add: Vec<String>,
    },
    Profile(UserRef),
    Forward {
        content: Box<Content>,
        preview: String,
        selected: Vec<String>,
    },
    Poll {
        question: String,
        options: Vec<String>,
        multi: bool,
        error: String,
    },
    Schedule {
        day: String,
        time: String,
        error: String,
    },
    ScheduledList,
    Location {
        busy: bool,
        error: String,
    },
    Pins,
    MessageInfo(Box<MsgRow>),
    Report {
        user: UserRef,
        message: Option<(String, String, String)>,
        reason: usize,
        details: String,
        include: bool,
        block: bool,
        error: String,
    },
    /// Add people to the running call.
    CallAdd {
        selected: Vec<String>,
    },
}

/// Something to confirm first ("Remove friend?").
struct Confirm {
    text: String,
    button: String,
    danger: bool,
    action: Action,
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
    nav: View,
    show_archived: bool,
    social: Social,
    dialog: Option<Dialog>,
    confirm: Option<Confirm>,
    settings_ui: Option<settings::SettingsUi>,
    images: HashMap<String, TextureHandle>,
    /// Messages found in all chats for the text in the search box.
    search_hits: Vec<crate::worker::SearchHit>,
    /// (query, chats done, chats in all, still running)
    search_state: (String, usize, usize, bool),
    search_sent: String,
    /// Calls ringing for me, calls I could join, and the one I am in.
    calls_incoming: Vec<crate::models::CallInfo>,
    calls_joinable: Vec<crate::models::CallInfo>,
    call: Option<Box<crate::worker::calls::CallView>>,
    call_textures: HashMap<String, (u64, TextureHandle)>,
    /// The picture shown large in the call window.
    call_large: Option<String>,
    ring: Option<(&'static str, crate::audio::Player)>,
    matrix: matrix_ui::MatrixUi,
    /// Decoded sounds (voice messages), by file id.
    voices: HashMap<String, std::sync::Arc<crate::audio::Pcm>>,
    voice_loading: HashSet<String>,
    /// The sound that is playing or paused.
    player: Option<(String, crate::audio::Player)>,
    /// A voice message being recorded.
    recorder: Option<crate::audio::Recorder>,
    /// Messages whose live location this app is sending.
    live_shares: HashSet<String>,
    /// The picture shown large (file and its chat).
    lightbox: Option<(crate::models::FileRef, String)>,
    /// Text typed but not sent yet, per chat.
    drafts: HashMap<String, String>,
    requested_images: HashSet<String>,
    avatars: HashMap<String, Option<TextureHandle>>,
    avatar_requested: std::cell::RefCell<HashSet<String>>,
    devices: Vec<DeviceInfo>,
    is_main: bool,
    link_found: Option<LinkRequest>,
    backup_codes: Option<Vec<String>>,
    update: Option<Release>,
    /// "New version available" popup (not required yet).
    update_offer: Option<Release>,
    /// Version whose popup was closed with "Later" (until the app restarts).
    update_offer_later: Option<String>,
    update_progress: Option<u8>,
    update_error: String,
    toasts: Vec<(String, Instant)>,
    focused: bool,
    last_typing: Instant,
    /// The send button was held down long enough to open "send later";
    /// the release that follows must not send.
    send_held: bool,
    last_social: Instant,
    pending_open: Arc<Mutex<Option<String>>>,
    #[cfg(windows)]
    _tray: Option<tray_icon::TrayIcon>,
    start_hidden: bool,
    facts: facts::Facts,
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
    Some(ctx.load_texture(
        format!("qr-{}", text.len()),
        image,
        egui::TextureOptions::NEAREST,
    ))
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

fn format_date_time(iso: &str) -> String {
    format!("{} {}", format_day(iso), format_time(iso))
}

/// Time for the chat list: today the time, otherwise the day.
fn list_time(iso: &str) -> String {
    let Some(time) = parse_time(iso).map(|t| t.with_timezone(&Local)) else {
        return String::new();
    };
    if time.date_naive() == Local::now().date_naive() {
        time.format("%H:%M").to_string()
    } else {
        format_day(iso)
    }
}

fn initials(name: &str) -> String {
    name.chars()
        .find(|c| c.is_alphanumeric())
        .map(|c| c.to_uppercase().to_string())
        .unwrap_or_else(|| "?".into())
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
        theme::install_fonts(&cc.egui_ctx);
        theme::apply(&cc.egui_ctx, settings.dark);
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

        {
            let cmd_tx = cmd_tx.clone();
            platform::on_notification_reply(move |chat_id, text| {
                let _ = cmd_tx.send(Cmd::QuickReply { chat_id, text });
            });
        }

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

        let form = LoginForm::default();
        Self {
            #[cfg(windows)]
            _tray: create_tray(&cc.egui_ctx),
            storage,
            settings,
            cmd: cmd_tx,
            events: event_rx,
            screen: Screen::Loading,
            facts: facts::Facts::default(),
            form,
            me: None,
            chats: Vec::new(),
            search: String::new(),
            selected: None,
            view: ChatView::default(),
            nav: View::Chats,
            show_archived: false,
            social: Social::default(),
            dialog: None,
            confirm: None,
            settings_ui: None,
            images: HashMap::new(),
            lightbox: None,
            calls_incoming: Vec::new(),
            calls_joinable: Vec::new(),
            call: None,
            call_textures: HashMap::new(),
            call_large: None,
            ring: None,
            matrix: Default::default(),
            voices: HashMap::new(),
            voice_loading: HashSet::new(),
            player: None,
            recorder: None,
            live_shares: HashSet::new(),
            search_hits: Vec::new(),
            search_state: Default::default(),
            search_sent: String::new(),
            drafts: HashMap::new(),
            requested_images: HashSet::new(),
            avatars: HashMap::new(),
            avatar_requested: Default::default(),
            devices: Vec::new(),
            is_main: false,
            link_found: None,
            backup_codes: None,
            update: None,
            update_offer: None,
            update_offer_later: None,
            update_progress: None,
            update_error: String::new(),
            toasts: Vec::new(),
            focused: true,
            last_typing: Instant::now(),
            send_held: false,
            last_social: Instant::now(),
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
        self.matrix_events();
        while let Ok(event) = self.events.try_recv() {
            match event {
                Event::LoggedOut { reason } => {
                    self.reset_account();
                    self.screen = Screen::Login;
                    self.form.busy = false;
                    self.form.error = reason.unwrap_or_default();
                }
                Event::Offline(message) => {
                    self.facts.restoring = false;
                    self.facts.last_retry = Instant::now();
                    self.screen = Screen::Offline(message);
                }
                Event::Connection(online) => {
                    self.facts.connection_lost = !online;
                    if online {
                        self.facts.hidden = false;
                    }
                }
                Event::Ready { me } => {
                    self.facts.reset_connection();
                    if self.settings.lang.is_empty() {
                        if let Some(lang) = me.lang.as_deref().and_then(Lang::parse) {
                            i18n::set_lang(lang);
                        }
                    }
                    self.me = Some(me);
                    self.form = LoginForm::default();
                    self.screen = Screen::Main;
                    self.send(Cmd::LoadSocial);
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
                Event::LinkCheck(new_check) => {
                    if let Screen::Link { check, .. } = &mut self.screen {
                        *check = Some(new_check);
                    }
                }
                Event::LinkCleared => {
                    self.link_found = None;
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
                        let image = image.thumbnail(1600, 1600).to_rgba8();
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
                Event::SearchHits {
                    query,
                    hits,
                    done,
                    total,
                    running,
                } => {
                    self.search_hits = hits;
                    self.search_state = (query, done, total, running);
                }
                Event::JumpTo(id) => self.view.jump_to = Some(id),
                Event::Calls {
                    incoming,
                    joinable,
                    active,
                } => {
                    self.calls_incoming = incoming;
                    self.calls_joinable = joinable;
                    self.call = active;
                }
                Event::Voice { file_id, sound } => {
                    self.voice_loading.remove(&file_id);
                    match sound {
                        Ok(pcm) => {
                            self.voices.insert(file_id.clone(), pcm);
                            self.play_voice(ctx, &file_id);
                        }
                        Err(e) => self.toast(e),
                    }
                }
                Event::LiveShares(ids) => self.live_shares = ids.into_iter().collect(),
                Event::Friends(friends) => self.social.friends = friends,
                Event::OpenChat(id) => {
                    self.nav = View::Chats;
                    self.open_chat(id);
                }
                Event::Devices { devices, is_main } => {
                    self.devices = devices;
                    self.is_main = is_main;
                }
                Event::LinkFound(request) => self.link_found = Some(request),
                Event::UpdateRequired(release) => {
                    self.update_offer = None;
                    self.update = Some(release);
                }
                Event::UpdateOffered(release) => {
                    if self.update_offer_later.as_deref() != Some(release.version.as_str()) {
                        self.update_offer = Some(release);
                    }
                }
                Event::UpdateProgress(p) => self.update_progress = Some(p),
                Event::UpdateFailed(e) => {
                    self.update_progress = None;
                    self.update_error = tf("native.updateFailed", &[("error", &e)]);
                }
                Event::Social(social) => self.social = social,
                Event::Me(me) => {
                    if let Some(old) = &mut self.me {
                        old.display_name = me.display_name;
                        old.status = me.status;
                        old.show_last_seen = me.show_last_seen;
                        old.friend_requests_from = me.friend_requests_from;
                    }
                }
                Event::Invite(url) => {
                    let qr = qr_texture(ctx, &url);
                    self.dialog = Some(Dialog::Invite { url, qr });
                }
                Event::Scheduled { chat_id, list } => {
                    if self.selected.as_deref() == Some(chat_id.as_str()) {
                        self.view.scheduled = list;
                    }
                }
                Event::Avatar { username, bytes } => {
                    let texture = bytes
                        .and_then(|b| image::load_from_memory(&b).ok())
                        .map(|img| {
                            let img = img.thumbnail(128, 128).to_rgba8();
                            let size = [img.width() as usize, img.height() as usize];
                            ctx.load_texture(
                                format!("avatar-{username}"),
                                egui::ColorImage::from_rgba_unmultiplied(size, img.as_raw()),
                                egui::TextureOptions::LINEAR,
                            )
                        });
                    self.avatars.insert(username, texture);
                }
                Event::Twofa(status) => {
                    if let Some(ui) = &mut self.settings_ui {
                        ui.twofa = Some(status);
                    }
                }
                Event::Codes(unused, total) => {
                    if let Some(ui) = &mut self.settings_ui {
                        ui.codes = Some((unused, total));
                    }
                }
                Event::TotpSetup { uri, secret } => {
                    if let Some(ui) = &mut self.settings_ui {
                        ui.totp = Some((qr_texture(ctx, &uri), secret));
                        ui.busy = false;
                        ui.twofa_message = (String::new(), false);
                        ui.totp_started();
                    }
                }
                Event::FormResult { form, result } => self.form_result(form, result),
                Event::ChatGone(id) => {
                    if self.selected.as_deref() == Some(id.as_str()) {
                        self.selected = None;
                        self.view = ChatView::default();
                    }
                    if matches!(self.dialog, Some(Dialog::ChatInfo { .. })) {
                        self.dialog = None;
                    }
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
        self.social = Social::default();
        self.dialog = None;
        self.confirm = None;
        self.settings_ui = None;
        self.avatars.clear();
        self.avatar_requested.borrow_mut().clear();
        self.nav = View::Chats;
        self.matrix_reset();
        self.facts.reset_connection();
    }

    fn open_chat(&mut self, id: String) {
        if self.selected.as_deref() == Some(id.as_str()) {
            return;
        }
        self.keep_draft();
        self.view = ChatView {
            scroll_to_bottom: true,
            composer: self.drafts.get(&id).cloned().unwrap_or_default(),
            ..Default::default()
        };
        self.selected = Some(id.clone());
        self.send(Cmd::OpenChat(id.clone()));
        self.send(Cmd::LoadScheduled(id));
    }

    /// Plays a decoded sound from the start (stops any other).
    fn play_voice(&mut self, ctx: &egui::Context, file_id: &str) {
        let Some(pcm) = self.voices.get(file_id).cloned() else {
            return;
        };
        self.player = None;
        let repaint = ctx.clone();
        match crate::audio::Player::new(pcm, move || repaint.request_repaint()) {
            Ok(player) => self.player = Some((file_id.to_string(), player)),
            Err(e) => self.toast(e),
        }
    }

    /// Remembers what is typed in the open chat (not an edit) for later.
    fn keep_draft(&mut self) {
        let Some(chat) = self.selected.clone() else {
            return;
        };
        let text = self.view.composer.trim();
        if text.is_empty() || self.view.editing.is_some() {
            self.drafts.remove(&chat);
        } else {
            self.drafts.insert(chat, self.view.composer.clone());
        }
    }

    fn form_result(&mut self, form: Form, result: Result<String, String>) {
        match (form, &mut self.dialog) {
            (
                Form::AddFriend,
                Some(Dialog::AddFriend {
                    message,
                    error,
                    username,
                }),
            ) => {
                *error = result.is_err();
                if result.is_ok() {
                    username.clear();
                }
                *message = result.unwrap_or_else(|e| e);
                return;
            }
            (Form::NewChat, Some(Dialog::NewChat { error, .. })) => {
                match result {
                    Ok(_) => self.dialog = None,
                    Err(e) => *error = e,
                }
                return;
            }
            (Form::Schedule, Some(Dialog::Schedule { error, .. })) => {
                match result {
                    Ok(_) => {
                        self.dialog = None;
                        self.view.composer.clear();
                        self.view.reply_to = None;
                    }
                    Err(e) => *error = e,
                }
                return;
            }
            (Form::Location, Some(Dialog::Location { busy, error })) => {
                match result {
                    Ok(_) => self.dialog = None,
                    Err(e) => {
                        *busy = false;
                        *error = e;
                    }
                }
                return;
            }
            (Form::Report, Some(Dialog::Report { error, .. })) => {
                match result {
                    Ok(text) => {
                        self.dialog = None;
                        self.toast(text);
                    }
                    Err(e) => *error = e,
                }
                return;
            }
            _ => {}
        }
        if let Some(ui) = &mut self.settings_ui {
            ui.result(form, result);
        } else if let Err(e) = result {
            self.toast(e);
        }
    }

    fn save_settings(&mut self) {
        self.storage.save_settings(&self.settings);
        self.send(Cmd::Settings(self.settings.clone()));
    }

    // ------------------------------------------------------------- screens

    fn centered(ui: &mut egui::Ui, width: f32, add: impl FnOnce(&mut egui::Ui)) {
        let p = pal();
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(p.main))
            .show(ui, |ui| {
                ScrollArea::vertical().show(ui, |ui| {
                    ui.add_space((ui.available_height() * 0.08).max(24.0));
                    ui.vertical_centered(|ui| {
                        ui.set_max_width(width);
                        egui::Frame::new()
                            .fill(p.sidebar)
                            .stroke(Stroke::new(1.0, p.border))
                            .inner_margin(Margin::same(28))
                            .corner_radius(CornerRadius::same(20))
                            .shadow(ui.visuals().popup_shadow)
                            .show(ui, |ui| {
                                ui.set_width(width - 58.0);
                                ui.style_mut().spacing.item_spacing.y = 8.0;
                                add(ui);
                            });
                    });
                    ui.add_space(24.0);
                });
            });
    }

    fn logo(ui: &mut egui::Ui, size: f32) {
        let id = egui::Id::unique("seres-logo");
        let texture = ui
            .ctx()
            .data(|d| d.get_temp::<TextureHandle>(id))
            .or_else(|| {
                let img = image::load_from_memory(include_bytes!("../../assets/icon-256.png"))
                    .ok()?
                    .to_rgba8();
                let size = [img.width() as usize, img.height() as usize];
                let texture = ui.ctx().load_texture(
                    "seres-logo",
                    egui::ColorImage::from_rgba_unmultiplied(size, img.as_raw()),
                    egui::TextureOptions::LINEAR,
                );
                ui.ctx().data_mut(|d| d.insert_temp(id, texture.clone()));
                Some(texture)
            });
        if let Some(texture) = texture {
            ui.add(
                egui::Image::new(&texture)
                    .fit_to_exact_size(Vec2::splat(size))
                    .corner_radius(CornerRadius::same((size * 0.22) as u8)),
            );
        }
    }

    fn brand(ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            Self::logo(ui, 64.0);
            ui.label(RichText::new("SereS").size(30.0).strong().color(pal().text));
            ui.label(RichText::new(t("login.tagline")).color(pal().muted));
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
                    .fill(pal().accent)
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
        let mut forgot = false;
        let form = &mut self.form;
        let settings = &mut self.settings;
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
                        .fill(pal().accent)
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
                if !form.register && ui.link(t("recover.forgot")).clicked() {
                    forgot = true;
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
        if let Some(cmd) = action {
            self.send(cmd);
        }
        if forgot {
            self.form.error.clear();
            self.screen = Screen::Recover;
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
                if crate::passkey::supported() {
                    if ui
                        .add_enabled(
                            !form.busy,
                            egui::Button::new(t("twofa.usePasskey").trim())
                                .min_size(Vec2::new(ui.available_width(), 32.0)),
                        )
                        .clicked()
                    {
                        form.busy = true;
                        form.error = t("login.loggingIn");
                        action = Some(Cmd::Passkey {
                            token: token.clone(),
                        });
                    }
                } else {
                    ui.label(RichText::new(t("native.passkeyHint")).weak());
                }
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
                            .fill(pal().accent)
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
            if let Some(code) = &check {
                ui.label(
                    RichText::new(code)
                        .monospace()
                        .size(22.0)
                        .strong()
                        .color(pal().accent_soft),
                );
                ui.label(RichText::new(t("link.checkHint")).weak());
            } else {
                ui.label(RichText::new(t("link.waitingCheck")).weak());
            }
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
                                .fill(pal().accent)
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

    /// "A new version is available" with "Later": the update is required
    /// from `required_at` on (then the server locks the app).
    fn update_offer_window(&mut self, ctx: &egui::Context) {
        let Some(release) = self.update_offer.clone() else {
            return;
        };
        let mut later = false;
        let mut now = false;
        dialogs::modal(ctx, "update-offer", 400.0, |ui| {
            dialogs::title(ui, icon::DOWNLOAD, &t("native.updateTitle"));
            ui.label(RichText::new(format!("{VERSION} → {}", release.version)).weak());
            let text = match release.required_at.as_deref() {
                Some(at) if parse_time(at).is_some() => {
                    tf("native.updateDeadline", &[("time", &format_date_time(at))])
                }
                _ => t("native.updateSoon"),
            };
            ui.label(text);
            let (cancel, confirm) = dialogs::buttons(
                ui,
                &t("native.updateLater"),
                Some(&t("native.updateNow")),
                true,
            );
            later = cancel;
            now = confirm;
        });
        if later {
            self.update_offer_later = Some(release.version.clone());
            self.update_offer = None;
        }
        if now {
            self.update_offer_later = Some(release.version.clone());
            self.update_offer = None;
            if !cfg!(feature = "store") {
                self.update = Some(release.clone());
                self.update_progress = Some(0);
            }
            self.send(Cmd::Update(release));
        }
    }

    fn toasts(&mut self, ctx: &egui::Context) {
        self.toasts
            .retain(|(_, at)| at.elapsed() < Duration::from_secs(4));
        if self.toasts.is_empty() {
            return;
        }
        let p = pal();
        egui::Area::new(egui::Id::unique("toasts"))
            .order(egui::Order::Tooltip)
            .anchor(egui::Align2::RIGHT_BOTTOM, Vec2::new(-24.0, -96.0))
            .show(ctx, |ui| {
                for (text, _) in &self.toasts {
                    egui::Frame::new()
                        .fill(p.raised)
                        .stroke(Stroke::new(1.0, p.border))
                        .corner_radius(CornerRadius::same(12))
                        .inner_margin(Margin::symmetric(14, 10))
                        .shadow(ui.visuals().popup_shadow)
                        .show(ui, |ui| {
                            ui.set_max_width(360.0);
                            ui.horizontal(|ui| {
                                ui.label(theme::icon_text(icon::INFO, 20.0).color(p.accent_soft));
                                ui.add(egui::Label::new(RichText::new(text).color(p.text)).wrap());
                            });
                        });
                    ui.add_space(6.0);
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
    let png = image::load_from_memory(include_bytes!("../../assets/icon-64.png"))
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
                    // Logo, name and spinner in the middle; a fact below them.
                    ui.add_space((ui.available_height() * 0.5 - 90.0).max(16.0));
                    ui.vertical_centered(|ui| {
                        ui.set_max_width(440.0);
                        Self::logo(ui, 72.0);
                        ui.label(RichText::new("SereS").size(30.0).strong());
                        ui.spinner();
                        self.fact_line(ui);
                    });
                });
            }
            Screen::Offline(message) => {
                let message = message.clone();
                self.offline_screen(ui, &message);
            }
            Screen::Login => self.login_screen(ui),
            Screen::TwoFactor { .. } => self.twofa_screen(ui),
            Screen::Approval { .. } => self.approval_screen(ui),
            Screen::Link { .. } => self.link_screen(ui),
            Screen::Recover => self.recover_screen(ui),
            Screen::Main => {
                if self.last_social.elapsed() > Duration::from_secs(20) {
                    self.last_social = Instant::now();
                    self.send(Cmd::LoadSocial);
                }
                self.matrix_start(&ctx);
                self.rail(ui);
                self.sidebar(ui);
                if self.nav == View::Matrix {
                    self.matrix_area(ui);
                } else {
                    self.chat_area(ui);
                }
                self.dialogs(&ctx);
                self.matrix_dialogs(&ctx);
                self.matrix_call_window(&ctx);
                self.settings_window(&ctx);
                self.link_confirm(&ctx);
                self.lightbox_window(&ctx);
                self.call_window(&ctx);
                self.incoming_calls(&ctx);
                self.call_tones(&ctx);
                self.confirm_window(&ctx);
                self.offline_window(&ctx);
            }
        }
        self.backup_codes_window(&ctx);
        self.update_offer_window(&ctx);
        self.toasts(&ctx);
        // Keep the list fresh while the window is open (the worker sends events).
        ctx.request_repaint_after(Duration::from_secs(2));
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.storage.save_settings(&self.settings);
    }
}
