//! Matrix in the window: sign in, the room list, a room with its messages
//! and the small dialogs (new room, join, invite, recovery key).

use eframe::egui::{
    self, Align, CornerRadius, Key, Layout, Margin, RichText, ScrollArea, Sense, Stroke, Vec2,
};

use super::{
    dialogs::{buttons, modal, title},
    theme::{self, icon, pal},
    SeresApp,
};
use crate::{
    i18n::{t, tf},
    matrix::{Matrix, MatrixCmd, MatrixEvent, MatrixMessage, MatrixRoom, VerifyStep, VerifyUpdate},
    matrix_call::MatrixCalls,
};

#[derive(Default, PartialEq)]
enum Phase {
    #[default]
    LoggedOut,
    Connecting,
    Ready,
}

enum MatrixDialog {
    Create { name: String, encrypted: bool },
    Join(String),
    Invite(String),
    Recover(String),
    Jitsi(String),
}

#[derive(Default)]
pub(super) struct MatrixUi {
    handle: Option<Matrix>,
    phase: Phase,
    user: String,
    error: String,
    server: String,
    name: String,
    password: String,
    rooms: Vec<MatrixRoom>,
    open: Option<String>,
    messages: Vec<MatrixMessage>,
    loading: bool,
    draft: String,
    /// The message the shown thread began with.
    thread: Option<String>,
    thread_messages: Vec<MatrixMessage>,
    thread_draft: String,
    /// Whether this device is confirmed as mine (unknown until the first sync).
    verified: Option<bool>,
    /// The comparison of emojis that is on the screen.
    verify: Option<VerifyUpdate>,
    dialog: Option<MatrixDialog>,
    pub(super) calls: Option<MatrixCalls>,
    /// Pictures of the call: number of the picture, texture, when it changed.
    pub(super) call_textures:
        std::collections::HashMap<String, (u64, egui::TextureHandle, std::time::Instant)>,
}

impl MatrixUi {
    /// Unread messages and invitations, for the badge on the rail.
    pub(super) fn badge(&self) -> i64 {
        self.rooms
            .iter()
            .map(|r| {
                if r.invited {
                    1
                } else {
                    r.unread.min(99) as i64
                }
            })
            .sum()
    }
}

fn clock(ms: u64) -> String {
    chrono::DateTime::from_timestamp_millis(ms as i64)
        .map(|t| t.with_timezone(&chrono::Local).format("%H:%M").to_string())
        .unwrap_or_default()
}

fn day(ms: u64) -> String {
    chrono::DateTime::from_timestamp_millis(ms as i64)
        .map(|t| {
            t.with_timezone(&chrono::Local)
                .format("%d.%m.%Y")
                .to_string()
        })
        .unwrap_or_default()
}

impl SeresApp {
    /// Starts the Matrix thread once the main screen is shown.
    pub(super) fn matrix_start(&mut self, ctx: &egui::Context) {
        if self.matrix.handle.is_some() {
            return;
        }
        let ctx = ctx.clone();
        let wake = ctx.clone();
        self.matrix.calls = Some(MatrixCalls::new(std::sync::Arc::new(move || {
            wake.request_repaint()
        })));
        self.matrix.handle = Some(Matrix::start(self.storage.clone(), move || {
            ctx.request_repaint()
        }));
    }

    pub(super) fn matrix_room_name(&self, id: &str) -> Option<String> {
        self.matrix
            .rooms
            .iter()
            .find(|r| r.id == id)
            .map(|r| r.name.clone())
    }

    pub(super) fn matrix_send(&self, command: MatrixCmd) {
        if let Some(handle) = &self.matrix.handle {
            handle.send(command);
        }
    }

    /// Signs out of Matrix when the SereS account changes.
    pub(super) fn matrix_reset(&mut self) {
        if self.matrix.phase != Phase::LoggedOut {
            self.matrix_send(MatrixCmd::Logout);
        }
        let handle = self.matrix.handle.take();
        let calls = self.matrix.calls.take().map(|mut calls| {
            calls.call = None;
            calls
        });
        self.matrix = MatrixUi {
            handle,
            calls,
            ..Default::default()
        };
    }

    pub(super) fn matrix_events(&mut self) {
        let mut events = Vec::new();
        if let Some(handle) = &self.matrix.handle {
            while let Ok(event) = handle.events.try_recv() {
                events.push(event);
            }
        }
        let mut commands = Vec::new();
        let mut notices = Vec::new();
        if let Some(calls) = self.matrix.calls.as_mut() {
            for event in &events {
                commands.extend(calls.on_event(event));
            }
            commands.extend(calls.tick());
            notices.append(&mut calls.notices);
        }
        for command in commands {
            self.matrix_send(command);
        }
        for notice in notices {
            self.toast(notice);
        }
        for event in events {
            match event {
                MatrixEvent::LoggedOut(reason) => {
                    let m = &mut self.matrix;
                    m.phase = Phase::LoggedOut;
                    m.error = reason.unwrap_or_default();
                    m.rooms.clear();
                    m.messages.clear();
                    m.open = None;
                    m.user.clear();
                    m.dialog = None;
                    m.thread = None;
                    m.thread_messages.clear();
                    m.verified = None;
                    m.verify = None;
                }
                MatrixEvent::Connecting => self.matrix.phase = Phase::Connecting,
                MatrixEvent::CallReady { .. } | MatrixEvent::Call { .. } => {}
                MatrixEvent::Ready { user, .. } => {
                    let m = &mut self.matrix;
                    m.phase = Phase::Ready;
                    m.user = user;
                    m.error.clear();
                    m.password.clear();
                }
                MatrixEvent::Rooms(rooms) => {
                    let m = &mut self.matrix;
                    if m.open
                        .as_ref()
                        .is_some_and(|open| !rooms.iter().any(|r| &r.id == open))
                    {
                        m.open = None;
                        m.messages.clear();
                        m.thread = None;
                        m.thread_messages.clear();
                    }
                    m.rooms = rooms;
                }
                MatrixEvent::Thread {
                    room,
                    root,
                    messages,
                } => {
                    let m = &mut self.matrix;
                    if m.open.as_deref() == Some(room.as_str())
                        && m.thread.as_deref() == Some(root.as_str())
                    {
                        m.thread_messages = messages;
                    }
                }
                MatrixEvent::Verified(verified) => self.matrix.verified = Some(verified),
                MatrixEvent::Verify(update) => {
                    // One comparison at a time: a second request waits its turn out.
                    let busy = self.matrix.verify.as_ref().is_some_and(|shown| {
                        shown.flow != update.flow
                            && !matches!(shown.step, VerifyStep::Done | VerifyStep::Cancelled(_))
                    });
                    if busy {
                        if update.step == VerifyStep::Incoming {
                            self.matrix_send(MatrixCmd::VerifyCancel {
                                user: update.user,
                                flow: update.flow,
                            });
                        }
                    } else {
                        self.matrix.verify = Some(update);
                    }
                }
                MatrixEvent::Messages { room, messages } => {
                    if self.matrix.open.as_deref() == Some(room.as_str()) {
                        self.matrix.messages = messages;
                        self.matrix.loading = false;
                    }
                }
                MatrixEvent::Notice(text) => {
                    self.matrix.loading = false;
                    self.toast(text);
                }
                MatrixEvent::Opened(room) => self.matrix_open(room),
            }
        }
    }

    fn matrix_open(&mut self, room: String) {
        if self.matrix.open.as_deref() == Some(room.as_str()) {
            return;
        }
        self.matrix.messages.clear();
        self.matrix.draft.clear();
        self.matrix.thread = None;
        self.matrix.thread_messages.clear();
        self.matrix.thread_draft.clear();
        self.matrix.loading = true;
        self.matrix.open = Some(room.clone());
        self.matrix_send(MatrixCmd::OpenRoom(room));
    }

    /// Shows a thread: the message it began with and the answers.
    fn matrix_open_thread(&mut self, room: &str, root: String) {
        let m = &mut self.matrix;
        // The first message is known already; the answers follow.
        m.thread_messages = m
            .messages
            .iter()
            .filter(|message| message.id == root)
            .cloned()
            .collect();
        m.thread_draft.clear();
        m.thread = Some(root.clone());
        self.matrix_send(MatrixCmd::OpenThread {
            room: room.to_string(),
            root,
        });
    }

    fn matrix_close_thread(&mut self) {
        self.matrix.thread = None;
        self.matrix.thread_messages.clear();
        self.matrix_send(MatrixCmd::CloseThread);
    }

    /// Asks to compare emojis, with my other devices or with a person.
    fn matrix_verify_start(&mut self, user: Option<String>) {
        if user.is_none() && self.matrix.verified == Some(true) {
            self.toast(t("native.matrixVerified"));
            return;
        }
        self.matrix_send(MatrixCmd::VerifyStart { user });
    }

    // ------------------------------------------------------------ side list

    pub(super) fn matrix_list(&mut self, ui: &mut egui::Ui) {
        match self.matrix.phase {
            Phase::LoggedOut => {
                self.list_header(ui, "Matrix", None);
                self.matrix_login(ui);
            }
            Phase::Connecting => {
                self.list_header(ui, "Matrix", None);
                theme::card(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(RichText::new(t("native.matrixConnecting")).color(pal().text));
                    });
                    theme::hint(ui, &t("native.matrixSsoWait"));
                    if theme::secondary_button(ui, &t("common.cancel")).clicked() {
                        self.matrix_send(MatrixCmd::Logout);
                    }
                });
            }
            Phase::Ready => self.matrix_rooms(ui),
        }
    }

    fn matrix_login(&mut self, ui: &mut egui::Ui) {
        let mut login = false;
        let mut sso = false;
        theme::card(ui, |ui| {
            ui.label(theme::icon_text(icon::HUB, 36.0).color(pal().accent_soft));
            ui.label(
                RichText::new(t("native.matrixTitle"))
                    .strong()
                    .color(pal().text),
            );
            theme::hint(ui, &t("native.matrixText"));
            ui.add_space(6.0);
            let m = &mut self.matrix;
            theme::input(ui, &mut m.server, &t("native.matrixServer"));
            theme::input(ui, &mut m.name, &t("native.matrixUser"));
            let password = theme::password_input(ui, &mut m.password, &t("native.matrixPassword"));
            let enter = password.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            if !m.error.is_empty() {
                theme::warning(ui, &m.error);
            }
            ui.add_space(4.0);
            let ready =
                !m.server.trim().is_empty() && !m.name.trim().is_empty() && !m.password.is_empty();
            if theme::primary_button(ui, &t("native.matrixLogin"), ready).clicked()
                || (enter && ready)
            {
                login = true;
            }
            if theme::icon_text_button(ui, icon::OPEN_IN_NEW, &t("native.matrixSso")).clicked() {
                sso = true;
            }
        });
        if login {
            let m = &mut self.matrix;
            m.error.clear();
            let command = MatrixCmd::Login {
                server: m.server.clone(),
                user: m.name.clone(),
                password: std::mem::take(&mut m.password),
            };
            self.matrix_send(command);
        } else if sso {
            if self.matrix.server.trim().is_empty() {
                self.matrix.error = t("native.matrixServerInvalid");
            } else {
                self.matrix.error.clear();
                self.matrix_send(MatrixCmd::LoginSso {
                    server: self.matrix.server.clone(),
                });
            }
        }
    }

    fn matrix_rooms(&mut self, ui: &mut egui::Ui) {
        let p = pal();
        ui.horizontal(|ui| {
            ui.add_space(6.0);
            ui.label(RichText::new("Matrix").size(22.0).color(p.text));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let more = theme::icon_button(ui, icon::MORE_VERT, 22.0, &t("native.matrixMenu"));
                egui::Popup::menu(&more).show(|ui| {
                    ui.set_max_width(260.0);
                    if theme::menu_item(ui, icon::KEY, &t("native.matrixRecovery"), None).clicked()
                    {
                        self.matrix.dialog = Some(MatrixDialog::Recover(String::new()));
                    }
                    if theme::menu_item(ui, icon::SHIELD, &t("native.matrixVerifyDevice"), None)
                        .clicked()
                    {
                        self.matrix_verify_start(None);
                    }
                    if theme::menu_item(ui, icon::LOGOUT, &t("native.matrixLogout"), Some(p.danger))
                        .clicked()
                    {
                        self.ask(
                            t("native.matrixLogoutAsk"),
                            t("native.matrixLogout"),
                            true,
                            |app| app.matrix_send(MatrixCmd::Logout),
                        );
                    }
                });
                if theme::icon_button(ui, icon::LINK, 22.0, &t("native.matrixJoin")).clicked() {
                    self.matrix.dialog = Some(MatrixDialog::Join(String::new()));
                }
                if theme::icon_button(ui, icon::ADD, 22.0, &t("native.matrixNewRoom")).clicked() {
                    self.matrix.dialog = Some(MatrixDialog::Create {
                        name: String::new(),
                        encrypted: true,
                    });
                }
            });
        });
        ui.horizontal(|ui| {
            ui.add_space(6.0);
            ui.add(
                egui::Label::new(RichText::new(&self.matrix.user).size(12.5).color(p.muted))
                    .truncate(),
            );
        });
        if self.matrix.verified == Some(false) {
            ui.horizontal(|ui| {
                ui.add_space(6.0);
                let text = RichText::new(t("native.matrixUnverified"))
                    .size(12.5)
                    .color(p.danger);
                if ui
                    .add(egui::Button::new(text).frame(false))
                    .on_hover_text(t("native.matrixVerifyDevice"))
                    .clicked()
                {
                    self.matrix_verify_start(None);
                }
            });
        }
        ui.add_space(8.0);
        if self.matrix.rooms.is_empty() {
            theme::hint(ui, &t("native.matrixNoRooms"));
            return;
        }
        let rooms = self.matrix.rooms.clone();
        let mut open = None;
        let mut accept = None;
        let mut decline = None;
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for room in &rooms {
                    if room.invited {
                        egui::Frame::new()
                            .fill(p.raised)
                            .stroke(Stroke::new(1.0, p.border))
                            .corner_radius(CornerRadius::same(14))
                            .inner_margin(Margin::same(12))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&room.name).strong().color(p.text),
                                    )
                                    .truncate(),
                                );
                                theme::hint(ui, &t("native.matrixInvitation"));
                                ui.horizontal(|ui| {
                                    if theme::primary_button(ui, &t("native.matrixAccept"), true)
                                        .clicked()
                                    {
                                        accept = Some(room.id.clone());
                                    }
                                    if theme::secondary_button(ui, &t("native.matrixDecline"))
                                        .clicked()
                                    {
                                        decline = Some(room.id.clone());
                                    }
                                });
                            });
                        ui.add_space(4.0);
                        continue;
                    }
                    let selected = self.matrix.open.as_deref() == Some(room.id.as_str());
                    let (rect, response) = ui
                        .allocate_exact_size(Vec2::new(ui.available_width(), 60.0), Sense::click());
                    if !ui.is_rect_visible(rect) {
                        continue;
                    }
                    if selected || response.hovered() {
                        ui.painter()
                            .rect_filled(rect, CornerRadius::same(14), p.hover);
                    }
                    let mut child = ui.new_child(
                        egui::UiBuilder::new()
                            .max_rect(rect.shrink2(Vec2::new(10.0, 8.0)))
                            .layout(Layout::left_to_right(Align::Center)),
                    );
                    self.avatar(&mut child, "", &room.name, 42.0, !room.direct);
                    child.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if room.unread > 0 {
                            theme::badge(ui, room.unread.min(999) as i64);
                        }
                        if room.encrypted {
                            ui.label(theme::icon_text(icon::LOCK, 15.0).color(p.muted));
                        }
                        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                            ui.add(
                                egui::Label::new(RichText::new(&room.name).strong().color(p.text))
                                    .truncate()
                                    .selectable(false),
                            );
                        });
                    });
                    if response.clicked() {
                        open = Some(room.id.clone());
                    }
                }
            });
        if let Some(room) = open {
            self.matrix_open(room);
        }
        if let Some(room) = accept {
            self.matrix_send(MatrixCmd::AcceptInvite(room));
        }
        if let Some(room) = decline {
            self.matrix_send(MatrixCmd::Leave(room));
        }
    }

    // ----------------------------------------------------------------- room

    pub(super) fn matrix_area(&mut self, ui: &mut egui::Ui) {
        let p = pal();
        let room = self
            .matrix
            .open
            .as_ref()
            .and_then(|id| self.matrix.rooms.iter().find(|r| &r.id == id))
            .cloned();
        let Some(room) = room else {
            egui::CentralPanel::default()
                .frame(egui::Frame::new().fill(p.main))
                .show(ui, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.add_space(ui.available_height() * 0.35);
                        ui.label(theme::icon_text(icon::HUB, 64.0).color(p.muted));
                        ui.label(RichText::new("Matrix").size(26.0).strong().color(p.text));
                        let text = if self.matrix.phase == Phase::Ready {
                            "native.matrixPick"
                        } else {
                            "native.matrixText"
                        };
                        ui.label(RichText::new(t(text)).color(p.muted));
                    });
                });
            return;
        };
        let mut call = None;
        let in_thread = self.matrix.thread.is_some();
        let mut back = false;
        egui::Panel::top("matrix-header")
            .show_separator_line(false)
            .frame(
                egui::Frame::new()
                    .fill(p.main)
                    .inner_margin(Margin::symmetric(24, 12)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if in_thread {
                        back = theme::icon_button(ui, icon::ARROW_BACK, 22.0, &t("native.back"))
                            .clicked();
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new(t("native.matrixThread"))
                                    .size(17.0)
                                    .strong()
                                    .color(p.text),
                            );
                            ui.label(RichText::new(&room.name).size(12.5).color(p.muted));
                        });
                        return;
                    }
                    self.avatar(ui, "", &room.name, 40.0, !room.direct);
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&room.name).size(17.0).strong().color(p.text));
                        let sub = if room.encrypted {
                            t("native.matrixEncrypted")
                        } else {
                            t("native.matrixNotEncrypted")
                        };
                        ui.label(RichText::new(sub).size(12.5).color(p.muted));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let more =
                            theme::icon_button(ui, icon::MORE_VERT, 22.0, &t("native.matrixMenu"));
                        for (video, glyph, hint) in [
                            (true, icon::VIDEOCAM, "native.matrixVideoCall"),
                            (false, icon::CALL, "native.matrixVoiceCall"),
                        ] {
                            if theme::icon_button(ui, glyph, 22.0, &t(hint)).clicked() {
                                call = Some(video);
                            }
                        }
                        egui::Popup::menu(&more).show(|ui| {
                            ui.set_max_width(300.0);
                            if theme::menu_item(ui, icon::VIDEOCAM, &t("native.matrixRtc"), None)
                                .clicked()
                            {
                                crate::platform::open_url(&matrix_rtc_url(&room.id, &room.name));
                            }
                            if theme::menu_item(ui, icon::GROUP, &t("native.matrixJitsi"), None)
                                .clicked()
                            {
                                self.matrix.dialog =
                                    Some(MatrixDialog::Jitsi(jitsi_suggestion(&room.id)));
                            }
                            if theme::menu_item(
                                ui,
                                icon::PERSON_ADD,
                                &t("native.matrixInvite"),
                                None,
                            )
                            .clicked()
                            {
                                self.matrix.dialog = Some(MatrixDialog::Invite(String::new()));
                            }
                            if let Some(peer) = &room.peer {
                                if theme::menu_item(
                                    ui,
                                    icon::SHIELD,
                                    &t("native.matrixVerifyPerson"),
                                    None,
                                )
                                .clicked()
                                {
                                    self.matrix_verify_start(Some(peer.clone()));
                                }
                            }
                            if theme::menu_item(ui, icon::COPY, &t("native.matrixCopyId"), None)
                                .clicked()
                            {
                                ui.ctx().copy_text(room.id.clone());
                            }
                            if theme::menu_item(
                                ui,
                                icon::LOGOUT,
                                &t("native.matrixLeave"),
                                Some(p.danger),
                            )
                            .clicked()
                            {
                                let id = room.id.clone();
                                self.ask(
                                    tf("native.matrixLeaveAsk", &[("name", &room.name)]),
                                    t("native.matrixLeave"),
                                    true,
                                    move |app| app.matrix_send(MatrixCmd::Leave(id)),
                                );
                            }
                        });
                    });
                });
            });
        if back {
            self.matrix_close_thread();
        }
        if let Some(video) = call {
            let commands = match self.matrix.calls.as_mut() {
                Some(calls) => calls.start(&room.id, video),
                None => Vec::new(),
            };
            for command in commands {
                self.matrix_send(command);
            }
        }
        egui::Panel::bottom("matrix-composer")
            .show_separator_line(false)
            .frame(egui::Frame::new().fill(p.main).inner_margin(Margin {
                left: 24,
                right: 24,
                top: 6,
                bottom: 16,
            }))
            .show(ui, |ui| self.matrix_composer(ui, &room.id));
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(p.main)
                    .inner_margin(Margin::symmetric(24, 0)),
            )
            .show(ui, |ui| self.matrix_messages(ui, &room.id));
    }

    fn matrix_composer(&mut self, ui: &mut egui::Ui, room: &str) {
        let p = pal();
        let mut send = false;
        egui::Frame::new()
            .fill(p.control)
            .corner_radius(CornerRadius::same(22))
            .inner_margin(Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if theme::icon_button(ui, icon::ATTACH, 22.0, &t("file.attach")).clicked() {
                        if let Some(paths) = rfd::FileDialog::new().pick_files() {
                            for path in paths {
                                self.matrix_send(MatrixCmd::SendFile {
                                    room: room.to_string(),
                                    path,
                                    thread: self.matrix.thread.clone(),
                                });
                            }
                        }
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let in_thread = self.matrix.thread.is_some();
                        // A thread keeps its own unsent text.
                        let draft = if in_thread {
                            &mut self.matrix.thread_draft
                        } else {
                            &mut self.matrix.draft
                        };
                        let hint = if in_thread {
                            "native.matrixThreadMessage"
                        } else {
                            "native.matrixMessage"
                        };
                        let ready = !draft.trim().is_empty();
                        if theme::icon_button(ui, icon::SEND, 22.0, &t("chat.send")).clicked()
                            && ready
                        {
                            send = true;
                        }
                        let edit = ui.add(
                            egui::TextEdit::multiline(draft)
                                .id(egui::Id::unique("matrix-draft"))
                                .hint_text(t(hint))
                                .desired_rows(1)
                                .desired_width(f32::INFINITY)
                                .frame(egui::Frame::NONE)
                                .return_key(Some(egui::KeyboardShortcut::new(
                                    egui::Modifiers::SHIFT,
                                    Key::Enter,
                                ))),
                        );
                        if edit.has_focus()
                            && ui.input(|i| i.key_pressed(Key::Enter) && !i.modifiers.shift)
                            && ready
                        {
                            send = true;
                        }
                    });
                });
            });
        if send {
            let thread = self.matrix.thread.clone();
            let draft = if thread.is_some() {
                &mut self.matrix.thread_draft
            } else {
                &mut self.matrix.draft
            };
            let text = std::mem::take(draft).trim().to_string();
            self.matrix_send(MatrixCmd::Send {
                room: room.to_string(),
                text,
                thread,
            });
        }
    }

    fn matrix_messages(&mut self, ui: &mut egui::Ui, room: &str) {
        let p = pal();
        let in_thread = self.matrix.thread.is_some();
        // Answers of threads are shown in their thread, not between the rest.
        let shown: Vec<&MatrixMessage> = if in_thread {
            self.matrix.thread_messages.iter().collect()
        } else {
            self.matrix
                .messages
                .iter()
                .filter(|message| message.thread.is_none())
                .collect()
        };
        if shown.is_empty() {
            ui.vertical_centered(|ui| {
                ui.add_space(40.0);
                if self.matrix.loading {
                    ui.spinner();
                } else {
                    ui.label(RichText::new(t("native.matrixEmpty")).color(p.muted));
                }
            });
            return;
        }
        let mut save = None;
        let mut thread = None;
        ScrollArea::vertical()
            .id_salt(("matrix-messages", in_thread))
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show(ui, |ui| {
                let width = (ui.available_width() * 0.72).min(560.0);
                let mut last_day = String::new();
                let mut last_sender = String::new();
                for message in shown {
                    let date = day(message.time);
                    if date != last_day {
                        ui.vertical_centered(|ui| {
                            ui.add_space(6.0);
                            ui.label(RichText::new(&date).size(12.0).color(p.muted));
                            ui.add_space(2.0);
                        });
                        last_day = date;
                        last_sender.clear();
                    }
                    let (fill, color) = if message.mine {
                        (p.own_bubble, p.own_text)
                    } else {
                        (p.bubble, p.bubble_text)
                    };
                    // Own messages sit on the right. Their width is known from
                    // the frame before, so the space in front can be set.
                    let measure = ui.make_persistent_id(("matrix-bubble", &message.id, in_thread));
                    let known: Option<f32> = ui.data(|data| data.get_temp(measure));
                    ui.with_layout(Layout::left_to_right(Align::Min), |ui| {
                        if message.mine {
                            let button = if in_thread { 8.0 } else { 44.0 };
                            let taken = known.unwrap_or(0.0) + button;
                            ui.add_space((ui.available_width() - taken).max(0.0));
                            if known.is_none() {
                                ui.set_invisible();
                                ui.ctx().request_repaint();
                            }
                            if !in_thread
                                && theme::icon_button(
                                    ui,
                                    icon::REPLY,
                                    17.0,
                                    &t("native.matrixThreadReply"),
                                )
                                .clicked()
                            {
                                thread = Some(message.id.clone());
                            }
                        }
                        let bubble = egui::Frame::new()
                            .fill(fill)
                            .corner_radius(CornerRadius::same(14))
                            .inner_margin(Margin::symmetric(12, 8))
                            .show(ui, |ui| {
                                ui.set_max_width(width);
                                ui.with_layout(Layout::top_down(Align::Min), |ui| {
                                    if !message.mine && last_sender != message.sender {
                                        ui.label(
                                            RichText::new(&message.sender_name)
                                                .size(12.5)
                                                .strong()
                                                .color(theme::avatar_color(&message.sender)),
                                        )
                                        .on_hover_text(&message.sender);
                                    }
                                    if message.locked {
                                        ui.label(
                                            RichText::new(format!(
                                                "🔒 {}",
                                                t("native.matrixLocked")
                                            ))
                                            .italics()
                                            .color(color),
                                        );
                                    }
                                    if let Some(file) = &message.file {
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                theme::icon_text(icon::DESCRIPTION, 20.0)
                                                    .color(color),
                                            );
                                            ui.add(
                                                egui::Label::new(RichText::new(file).color(color))
                                                    .truncate(),
                                            );
                                            if theme::icon_button(
                                                ui,
                                                icon::DOWNLOAD,
                                                20.0,
                                                &t("native.saveFile"),
                                            )
                                            .clicked()
                                            {
                                                save = Some((message.id.clone(), file.clone()));
                                            }
                                        });
                                    }
                                    if !message.text.is_empty() {
                                        ui.label(RichText::new(&message.text).color(color));
                                    }
                                    if !in_thread && message.replies > 0 {
                                        let count = message.replies.to_string();
                                        let label = if message.replies == 1 {
                                            t("native.matrixThreadOne")
                                        } else {
                                            tf("native.matrixThreadMany", &[("count", &count)])
                                        };
                                        let text = RichText::new(label)
                                            .size(12.5)
                                            .underline()
                                            .color(color);
                                        if ui.add(egui::Button::new(text).frame(false)).clicked() {
                                            thread = Some(message.id.clone());
                                        }
                                    }
                                    ui.label(
                                        RichText::new(clock(message.time))
                                            .size(11.0)
                                            .color(color.gamma_multiply(0.7)),
                                    );
                                });
                            })
                            .response;
                        ui.data_mut(|data| data.insert_temp(measure, bubble.rect.width()));
                        if !in_thread
                            && !message.mine
                            && theme::icon_button(
                                ui,
                                icon::REPLY,
                                17.0,
                                &t("native.matrixThreadReply"),
                            )
                            .clicked()
                        {
                            thread = Some(message.id.clone());
                        }
                    });
                    ui.add_space(3.0);
                    last_sender = message.sender.clone();
                }
                ui.add_space(6.0);
            });
        if let Some(root) = thread {
            self.matrix_open_thread(room, root);
        }
        if let Some((event, name)) = save {
            if let Some(path) = rfd::FileDialog::new().set_file_name(&name).save_file() {
                self.matrix_send(MatrixCmd::SaveFile {
                    room: room.to_string(),
                    event,
                    path,
                });
            }
        }
    }

    // -------------------------------------------------------------- dialogs

    /// The comparison of emojis, from the request to the result.
    fn matrix_verify_dialog(&mut self, ctx: &egui::Context) {
        let Some(shown) = self.matrix.verify.clone() else {
            return;
        };
        let p = pal();
        let who = if shown.own {
            t("native.matrixVerifyOwn")
        } else {
            tf("native.matrixVerifyWith", &[("name", &shown.user)])
        };
        // (close the dialog, command to send)
        let mut close = false;
        let mut command = None;
        let name = |user: &str, flow: &str| (user.to_string(), flow.to_string());
        let (user, flow) = name(&shown.user, &shown.flow);
        modal(ctx, "matrix-verify", 480.0, |ui| {
            title(ui, icon::SHIELD, &t("native.matrixVerifyTitle"));
            theme::hint(ui, &who);
            ui.add_space(6.0);
            match &shown.step {
                VerifyStep::Incoming => {
                    ui.label(RichText::new(t("native.matrixVerifyIncoming")).color(p.text));
                    let (no, yes) = buttons(
                        ui,
                        &t("native.matrixDecline"),
                        Some(&t("native.matrixAccept")),
                        true,
                    );
                    if yes {
                        command = Some(MatrixCmd::VerifyAccept { user, flow });
                    } else if no {
                        command = Some(MatrixCmd::VerifyCancel { user, flow });
                        close = true;
                    }
                }
                VerifyStep::Waiting | VerifyStep::Confirmed => {
                    let text = if shown.step == VerifyStep::Confirmed {
                        "native.matrixVerifyConfirmed"
                    } else if shown.own {
                        "native.matrixVerifyWaitingOwn"
                    } else {
                        "native.matrixVerifyWaiting"
                    };
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(RichText::new(t(text)).color(p.text));
                    });
                    if buttons(ui, &t("common.cancel"), None, true).0 {
                        command = Some(MatrixCmd::VerifyCancel { user, flow });
                        close = true;
                    }
                }
                VerifyStep::Emojis(list) => {
                    ui.label(RichText::new(t("native.matrixVerifyCompare")).color(p.text));
                    ui.add_space(10.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(6.0, 10.0);
                        for (symbol, text) in list {
                            ui.allocate_ui_with_layout(
                                Vec2::new(98.0, 78.0),
                                Layout::top_down(Align::Center),
                                |ui| {
                                    ui.set_width(98.0);
                                    ui.label(RichText::new(symbol).size(34.0).color(p.text));
                                    ui.label(RichText::new(text).size(12.5).color(p.muted));
                                },
                            );
                        }
                    });
                    let (no, yes) = buttons(
                        ui,
                        &t("native.matrixVerifyDifferent"),
                        Some(&t("native.matrixVerifySame")),
                        true,
                    );
                    if yes || no {
                        command = Some(MatrixCmd::VerifyConfirm {
                            user,
                            flow,
                            same: yes,
                        });
                    }
                }
                VerifyStep::Done => {
                    ui.horizontal(|ui| {
                        ui.label(theme::icon_text(icon::CHECK_CIRCLE, 26.0).color(p.accent));
                        ui.label(RichText::new(t("native.matrixVerifyDone")).color(p.text));
                    });
                    close = buttons(ui, &t("common.close"), None, true).0;
                }
                VerifyStep::Cancelled(reason) => {
                    theme::warning(
                        ui,
                        &tf("native.matrixVerifyCancelled", &[("reason", reason)]),
                    );
                    close = buttons(ui, &t("common.close"), None, true).0;
                }
            }
        });
        if let Some(command) = command {
            self.matrix_send(command);
        }
        if close {
            self.matrix.verify = None;
        }
    }

    pub(super) fn matrix_dialogs(&mut self, ctx: &egui::Context) {
        self.matrix_verify_dialog(ctx);
        let Some(mut dialog) = self.matrix.dialog.take() else {
            return;
        };
        let mut command = None;
        let keep = match &mut dialog {
            MatrixDialog::Create { name, encrypted } => {
                let response = modal(ctx, "matrix-create", 420.0, |ui| {
                    title(ui, icon::ADD, &t("native.matrixNewRoom"));
                    theme::input(ui, name, &t("native.matrixRoomName"));
                    theme::toggle(ui, encrypted, &t("native.matrixEncrypted"));
                    buttons(
                        ui,
                        &t("common.cancel"),
                        Some(&t("native.matrixCreate")),
                        !name.trim().is_empty(),
                    )
                });
                let (cancel, confirm) = response.inner;
                if confirm {
                    command = Some(MatrixCmd::CreateRoom {
                        name: name.trim().to_string(),
                        encrypted: *encrypted,
                    });
                }
                !(cancel || confirm || response.should_close())
            }
            MatrixDialog::Join(target) => {
                let response = modal(ctx, "matrix-join", 420.0, |ui| {
                    title(ui, icon::LINK, &t("native.matrixJoin"));
                    theme::hint(ui, &t("native.matrixJoinHint"));
                    theme::input(ui, target, "#room:matrix.org");
                    buttons(
                        ui,
                        &t("common.cancel"),
                        Some(&t("native.matrixJoin")),
                        !target.trim().is_empty(),
                    )
                });
                let (cancel, confirm) = response.inner;
                if confirm {
                    command = Some(MatrixCmd::Join(target.clone()));
                }
                !(cancel || confirm || response.should_close())
            }
            MatrixDialog::Invite(user) => {
                let response = modal(ctx, "matrix-invite", 420.0, |ui| {
                    title(ui, icon::PERSON_ADD, &t("native.matrixInvite"));
                    theme::hint(ui, &t("native.matrixInviteHint"));
                    theme::input(ui, user, "@name:matrix.org");
                    buttons(
                        ui,
                        &t("common.cancel"),
                        Some(&t("native.matrixInvite")),
                        !user.trim().is_empty(),
                    )
                });
                let (cancel, confirm) = response.inner;
                if confirm {
                    if let Some(room) = self.matrix.open.clone() {
                        command = Some(MatrixCmd::Invite {
                            room,
                            user: user.clone(),
                        });
                    }
                }
                !(cancel || confirm || response.should_close())
            }
            MatrixDialog::Jitsi(url) => {
                let response = modal(ctx, "matrix-jitsi", 460.0, |ui| {
                    title(ui, icon::GROUP, &t("native.matrixJitsi"));
                    theme::hint(ui, &t("native.matrixJitsiHint"));
                    theme::input(ui, url, "https://meet.jit.si/…");
                    buttons(
                        ui,
                        &t("common.cancel"),
                        Some(&t("native.matrixJitsiAdd")),
                        !url.trim().is_empty(),
                    )
                });
                let (cancel, confirm) = response.inner;
                let mut done = false;
                if confirm {
                    match (clean_jitsi_url(url), self.matrix.open.clone()) {
                        (Some(url), Some(room)) => {
                            crate::platform::open_url(&url);
                            command = Some(MatrixCmd::Widget { room, url });
                            done = true;
                        }
                        _ => self.toast(t("native.matrixJitsiInvalid")),
                    }
                }
                !(cancel || done || response.should_close())
            }
            MatrixDialog::Recover(key) => {
                let response = modal(ctx, "matrix-recover", 440.0, |ui| {
                    title(ui, icon::KEY, &t("native.matrixRecovery"));
                    theme::hint(ui, &t("native.matrixRecoveryHint"));
                    theme::password_input(ui, key, &t("native.matrixRecoveryKey"));
                    buttons(
                        ui,
                        &t("common.cancel"),
                        Some(&t("native.matrixUnlock")),
                        !key.trim().is_empty(),
                    )
                });
                let (cancel, confirm) = response.inner;
                if confirm {
                    command = Some(MatrixCmd::Recover(std::mem::take(key)));
                }
                !(cancel || confirm || response.should_close())
            }
        };
        if let Some(command) = command {
            self.matrix_send(command);
        }
        if keep {
            self.matrix.dialog = Some(dialog);
        }
    }
}

/// Element Call for this room, as the website opens it.
fn matrix_rtc_url(room_id: &str, name: &str) -> String {
    let server = room_id
        .split_once(':')
        .map(|(_, server)| server)
        .unwrap_or_default();
    let encode = |value: &str| -> String {
        value
            .bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    (b as char).to_string()
                }
                other => format!("%{other:02X}"),
            })
            .collect()
    };
    let name = if name.is_empty() { "call" } else { name };
    format!(
        "https://call.element.io/room/#/{}?roomId={}&viaServers={}&intent=start_call&confineToRoom=true",
        encode(name),
        encode(room_id),
        encode(server),
    )
}

fn jitsi_suggestion(room_id: &str) -> String {
    let name: String = room_id
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(36)
        .collect();
    format!("https://meet.jit.si/{name}")
}

/// Only secure addresses without a name and password in them.
fn clean_jitsi_url(input: &str) -> Option<String> {
    let value = input.trim();
    let rest = value.strip_prefix("https://")?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    (!host.is_empty() && !host.contains('@') && !value.contains(char::is_whitespace))
        .then(|| value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_for_calls_outside_the_app() {
        assert_eq!(
            matrix_rtc_url("!abc:example.org", "My room"),
            "https://call.element.io/room/#/My%20room?roomId=%21abc%3Aexample.org&viaServers=example.org&intent=start_call&confineToRoom=true"
        );
        assert_eq!(
            jitsi_suggestion("!aB-c:example.org"),
            "https://meet.jit.si/aBcexampleorg"
        );
        assert!(clean_jitsi_url(" https://meet.jit.si/room ").is_some());
        assert!(clean_jitsi_url("http://meet.jit.si/room").is_none());
        assert!(clean_jitsi_url("https://user:pw@meet.jit.si/room").is_none());
    }
}
