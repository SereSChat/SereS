//! The website's dialogs: new chat/group, add friend, invite link with QR
//! code, chat info, profile, forward, poll, send later, location, pinned
//! messages, message info, report, confirmations and backup codes.

use eframe::egui::{
    self, Align, CornerRadius, Layout, Margin, RichText, ScrollArea, Sense, Stroke, Vec2,
};

use super::{
    format_date_time,
    theme::{self, icon, pal},
    Dialog, SeresApp,
};
use crate::{
    client::{content_preview, ShownKind},
    i18n::{t, tf},
    models::{Content, UserRef},
    worker::{Cmd, MsgRow},
};

/// The same day of the month `delta` months later (or the month's last day).
fn shift_month(date: chrono::NaiveDate, delta: i32) -> chrono::NaiveDate {
    use chrono::{Datelike, NaiveDate};
    let total = date.year() * 12 + date.month0() as i32 + delta;
    let (year, month) = (total.div_euclid(12), total.rem_euclid(12) as u32 + 1);
    (1..=date.day())
        .rev()
        .find_map(|d| NaiveDate::from_ymd_opt(year, month, d))
        .unwrap_or(date)
}

/// "Send later": a month calendar that picks the day in `day`
/// (DD.MM.YYYY). Days before today can't be picked.
fn schedule_calendar(ui: &mut egui::Ui, day: &mut String) {
    use chrono::{Datelike, NaiveDate};
    let p = pal();
    let today = chrono::Local::now().date_naive();
    let selected = NaiveDate::parse_from_str(day.trim(), "%d.%m.%Y").unwrap_or(today);
    let first = selected.with_day(1).unwrap_or(selected);
    let months = t("native.months");
    let month_name = months
        .split(',')
        .nth(selected.month0() as usize)
        .unwrap_or_default()
        .trim()
        .to_string();
    let mut pick = None;
    ui.horizontal(|ui| {
        let back = first > today.with_day(1).unwrap_or(today);
        if ui
            .add_enabled(
                back,
                egui::Button::new(RichText::new("‹").size(20.0)).frame(false),
            )
            .clicked()
        {
            pick = Some(shift_month(selected, -1).max(today));
        }
        ui.label(
            RichText::new(format!("{month_name} {}", selected.year()))
                .strong()
                .color(p.text),
        );
        if ui
            .add(egui::Button::new(RichText::new("›").size(20.0)).frame(false))
            .clicked()
        {
            pick = Some(shift_month(selected, 1));
        }
    });
    let weekdays = t("native.weekdays");
    let cell = Vec2::new(44.0, 30.0);
    egui::Grid::new("schedule-calendar")
        .num_columns(7)
        .spacing(Vec2::splat(4.0))
        .show(ui, |ui| {
            for name in weekdays.split(',') {
                ui.allocate_ui(cell, |ui| {
                    ui.centered_and_justified(|ui| {
                        ui.label(RichText::new(name.trim()).small().color(p.muted));
                    });
                });
            }
            ui.end_row();
            let blanks = first.weekday().num_days_from_monday();
            for _ in 0..blanks {
                ui.allocate_exact_size(cell, Sense::hover());
            }
            let mut column = blanks;
            let mut date = first;
            while date.month() == first.month() {
                let chosen = date == selected;
                let text = RichText::new(date.day().to_string()).color(if chosen {
                    p.own_text
                } else {
                    p.text
                });
                let button = egui::Button::new(text)
                    .min_size(cell)
                    .corner_radius(CornerRadius::same(8))
                    .stroke(Stroke::NONE)
                    .fill(if chosen { p.own_bubble } else { p.raised });
                if ui.add_enabled(date >= today, button).clicked() {
                    pick = Some(date);
                }
                column += 1;
                if column.is_multiple_of(7) {
                    ui.end_row();
                }
                match date.succ_opt() {
                    Some(next) => date = next,
                    None => break,
                }
            }
        });
    if let Some(date) = pick {
        *day = date.format("%d.%m.%Y").to_string();
    }
}

/// "Send later": hour and minute for `time` (HH:MM).
fn schedule_clock(ui: &mut egui::Ui, time: &mut String) {
    let (mut hour, mut minute) = time
        .trim()
        .split_once(':')
        .and_then(|(h, m)| Some((h.parse::<u32>().ok()?, m.parse::<u32>().ok()?)))
        .unwrap_or((8, 0));
    let two = |value: f64, _| format!("{:02}", value as i64);
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(icon::SCHEDULE_SEND)
                .font(theme::icon_font(20.0))
                .color(pal().muted),
        );
        ui.label(RichText::new(t("native.time")).color(pal().text));
        ui.add(
            egui::DragValue::new(&mut hour)
                .range(0..=23)
                .speed(0.1)
                .custom_formatter(two),
        );
        ui.label(":");
        ui.add(
            egui::DragValue::new(&mut minute)
                .range(0..=59)
                .speed(0.2)
                .custom_formatter(two),
        );
    });
    *time = format!("{:02}:{:02}", hour.min(23), minute.min(59));
}

const REPORT_REASONS: [&str; 5] = ["spam", "harassment", "illegal", "impersonation", "other"];

/// The frame of every dialog (`.modal-box`).
pub(super) fn modal<R>(
    ctx: &egui::Context,
    id: &str,
    width: f32,
    add: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::ModalResponse<R> {
    let p = pal();
    egui::Modal::new(egui::Id::unique(id))
        .backdrop_color(p.overlay)
        .frame(
            egui::Frame::new()
                .fill(p.main)
                .stroke(Stroke::new(1.0, p.border))
                .corner_radius(CornerRadius::same(20))
                .inner_margin(Margin::same(26))
                .shadow(ctx.global_style().visuals.popup_shadow),
        )
        .show(ctx, |ui| {
            ui.set_width(width);
            ui.spacing_mut().item_spacing.y = 8.0;
            add(ui)
        })
}

pub(super) fn title(ui: &mut egui::Ui, glyph: &str, text: &str) {
    ui.horizontal(|ui| {
        if !glyph.is_empty() {
            ui.label(theme::icon_text(glyph, 24.0).color(pal().text));
        }
        ui.label(
            RichText::new(text.trim())
                .size(21.0)
                .strong()
                .color(pal().text),
        );
    });
    ui.add_space(4.0);
}

/// Cancel/confirm buttons at the bottom right. Returns (cancel, confirm).
pub(super) fn buttons(
    ui: &mut egui::Ui,
    cancel: &str,
    confirm: Option<&str>,
    enabled: bool,
) -> (bool, bool) {
    let mut result = (false, false);
    ui.add_space(6.0);
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        if let Some(confirm) = confirm {
            result.1 = theme::primary_button(ui, confirm, enabled).clicked();
        }
        result.0 = theme::secondary_button(ui, cancel).clicked();
    });
    result
}

/// A row with a check box for pickers (friends, chats).
fn pick_row(
    app: &SeresApp,
    ui: &mut egui::Ui,
    username: &str,
    name: &str,
    sub: &str,
    group: bool,
    on: bool,
) -> bool {
    let p = pal();
    let (rect, response) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 54.0), Sense::click());
    if on || response.hovered() {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(12), p.hover);
    }
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect.shrink2(Vec2::new(10.0, 7.0)))
            .layout(Layout::left_to_right(Align::Center)),
    );
    app.avatar(&mut child, username, name, 38.0, group);
    child.vertical(|ui| {
        ui.label(RichText::new(name).strong().color(p.text));
        if !sub.is_empty() {
            ui.label(RichText::new(sub).size(12.5).color(p.muted));
        }
    });
    child.with_layout(Layout::right_to_left(Align::Center), |ui| {
        ui.label(
            theme::icon_text(
                if on {
                    icon::CHECK_BOX
                } else {
                    icon::CHECK_BOX_OFF
                },
                22.0,
            )
            .color(if on { p.accent_soft } else { p.muted }),
        );
    });
    response.clicked()
}

fn toggle_in(list: &mut Vec<String>, value: &str) {
    if let Some(pos) = list.iter().position(|v| v == value) {
        list.remove(pos);
    } else {
        list.push(value.to_string());
    }
}

impl SeresApp {
    pub(super) fn open_new_chat(&mut self) {
        self.send(Cmd::LoadSocial);
        self.dialog = Some(Dialog::NewChat {
            selected: Vec::new(),
            name: String::new(),
            filter: String::new(),
            error: String::new(),
        });
    }

    pub(super) fn open_add_friend(&mut self) {
        self.dialog = Some(Dialog::AddFriend {
            username: String::new(),
            message: String::new(),
            error: false,
        });
    }

    pub(super) fn open_chat_info(&mut self) {
        let rename = self
            .view
            .opened
            .as_ref()
            .map(|o| o.chat.name.clone())
            .unwrap_or_default();
        self.send(Cmd::LoadSocial);
        self.dialog = Some(Dialog::ChatInfo {
            rename,
            add: Vec::new(),
        });
    }

    pub(super) fn open_forward(&mut self, row: &MsgRow) {
        let Some(content) = row.shown.content.clone() else {
            return;
        };
        let content = Content {
            text: content.text,
            file: content.file,
            poll: content.poll,
            location: content.location,
            forwarded: Some(true),
            ..Default::default()
        };
        self.dialog = Some(Dialog::Forward {
            content: Box::new(content),
            preview: content_preview(&row.shown),
            selected: Vec::new(),
        });
    }

    pub(super) fn open_poll(&mut self) {
        self.dialog = Some(Dialog::Poll {
            question: String::new(),
            options: vec![String::new(), String::new()],
            multi: false,
            error: String::new(),
        });
    }

    pub(super) fn open_schedule(&mut self) {
        let soon = chrono::Local::now() + chrono::Duration::hours(1);
        self.dialog = Some(Dialog::Schedule {
            day: soon.format("%d.%m.%Y").to_string(),
            time: soon.format("%H:%M").to_string(),
            error: String::new(),
        });
    }

    pub(super) fn open_report_message(&mut self, chat_id: &str, row: &MsgRow) {
        let user = UserRef {
            id: row.sender_id.clone().unwrap_or_default(),
            username: row.sender_username.clone(),
            display_name: Some(row.sender_name.clone()),
            status_text: None,
        };
        self.dialog = Some(Dialog::Report {
            user,
            message: Some((chat_id.to_string(), row.id.clone(), row.shown.text.clone())),
            reason: 0,
            details: String::new(),
            include: true,
            block: false,
            error: String::new(),
        });
    }

    fn open_report_user(&mut self, user: UserRef) {
        self.dialog = Some(Dialog::Report {
            user,
            message: None,
            reason: 0,
            details: String::new(),
            include: false,
            block: false,
            error: String::new(),
        });
    }

    pub(super) fn dialogs(&mut self, ctx: &egui::Context) {
        let Some(mut dialog) = self.dialog.take() else {
            return;
        };
        let keep = match &mut dialog {
            Dialog::NewChat {
                selected,
                name,
                filter,
                error,
            } => self.new_chat_dialog(ctx, selected, name, filter, error),
            Dialog::AddFriend {
                username,
                message,
                error,
            } => self.add_friend_dialog(ctx, username, message, *error),
            Dialog::Invite { url, qr } => self.invite_dialog(ctx, url, qr.as_ref()),
            Dialog::ChatInfo { rename, add } => self.chat_info_dialog(ctx, rename, add),
            Dialog::Profile(user) => self.profile_dialog(ctx, user),
            Dialog::Forward {
                content,
                preview,
                selected,
            } => self.forward_dialog(ctx, content, preview, selected),
            Dialog::Poll {
                question,
                options,
                multi,
                error,
            } => self.poll_dialog(ctx, question, options, multi, error),
            Dialog::Schedule { day, time, error } => self.schedule_dialog(ctx, day, time, error),
            Dialog::ScheduledList => self.scheduled_dialog(ctx),
            Dialog::Location { busy, error } => self.location_dialog(ctx, busy, error),
            Dialog::Pins => self.pins_dialog(ctx),
            Dialog::CallAdd { selected } => self.call_add_dialog(ctx, selected),
            Dialog::MessageInfo(row) => self.message_info_dialog(ctx, row),
            Dialog::Report {
                user,
                message,
                reason,
                details,
                include,
                block,
                error,
            } => self.report_dialog(
                ctx,
                user,
                message.as_ref(),
                reason,
                details,
                include,
                block,
                error,
            ),
        };
        // A dialog may have opened another one (e.g. profile → report).
        if keep && self.dialog.is_none() {
            self.dialog = Some(dialog);
        }
    }

    fn new_chat_dialog(
        &mut self,
        ctx: &egui::Context,
        selected: &mut Vec<String>,
        name: &mut String,
        filter: &mut String,
        error: &mut String,
    ) -> bool {
        let friends = self.social.friends.clone();
        let mut keep = true;
        let response = modal(ctx, "new-chat", 440.0, |ui| {
            title(ui, icon::EDIT_SQUARE, &t("newChat.title"));
            theme::hint(ui, &t("newChat.text"));
            if friends.is_empty() {
                theme::hint(ui, &t("chat.noFriends"));
                if theme::icon_text_button(ui, icon::PERSON_ADD, &t("app.addFriend")).clicked() {
                    keep = false;
                    self.open_add_friend();
                }
            } else {
                theme::input(ui, filter, &t("app.search"));
                let query = filter.trim().to_lowercase();
                ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                    for friend in friends.iter().filter(|f| {
                        query.is_empty()
                            || f.name().to_lowercase().contains(&query)
                            || f.username.to_lowercase().contains(&query)
                    }) {
                        let on = selected.contains(&friend.username);
                        if pick_row(
                            self,
                            ui,
                            &friend.username,
                            friend.name(),
                            &format!("@{}", friend.username),
                            false,
                            on,
                        ) {
                            toggle_in(selected, &friend.username);
                        }
                    }
                });
            }
            if selected.len() > 1 {
                theme::input(ui, name, &t("newChat.groupName"));
            }
            theme::warning(ui, error);
            buttons(
                ui,
                &t("common.cancel"),
                Some(&t("newChat.start")),
                !selected.is_empty(),
            )
        });
        let (cancel, confirm) = response.inner;
        if confirm {
            if selected.is_empty() {
                *error = t("newChat.pickOne");
            } else {
                let mut group_name = name.trim().to_string();
                if selected.len() > 1 && group_name.is_empty() {
                    let me = self
                        .me
                        .as_ref()
                        .map(|m| m.name().to_string())
                        .unwrap_or_default();
                    let names: Vec<String> = selected
                        .iter()
                        .map(|u| {
                            friends
                                .iter()
                                .find(|f| &f.username == u)
                                .map(|f| f.name().to_string())
                                .unwrap_or_else(|| u.clone())
                        })
                        .collect();
                    group_name = std::iter::once(me)
                        .chain(names)
                        .collect::<Vec<_>>()
                        .join(", ")
                        .chars()
                        .take(64)
                        .collect();
                }
                self.send(Cmd::CreateGroup {
                    name: group_name,
                    usernames: selected.clone(),
                });
            }
        }
        keep && !(cancel || response.should_close())
    }

    fn add_friend_dialog(
        &mut self,
        ctx: &egui::Context,
        username: &mut String,
        message: &mut String,
        error: bool,
    ) -> bool {
        let mut keep = true;
        let response = modal(ctx, "add-friend", 420.0, |ui| {
            title(ui, icon::PERSON_ADD, &t("modal.addFriendTitle"));
            theme::hint(ui, &t("modal.addFriendText"));
            let field = theme::input(ui, username, &t("modal.username"));
            let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if ui.link(t("invite.fromAddFriend").trim()).clicked() {
                keep = false;
                self.send(Cmd::LoadInvite { renew: false });
            }
            if !message.is_empty() {
                let color = if error {
                    pal().danger
                } else {
                    pal().own_bubble
                };
                ui.label(RichText::new(message.as_str()).color(color));
            }
            let (cancel, confirm) = buttons(
                ui,
                &t("common.cancel"),
                Some(&t("common.add")),
                !username.trim().is_empty(),
            );
            (cancel, confirm || enter)
        });
        let (cancel, confirm) = response.inner;
        if confirm && !username.trim().is_empty() {
            message.clear();
            self.send(Cmd::Friend {
                action: "request".into(),
                username: username.trim().to_string(),
            });
        }
        keep && !(cancel || response.should_close())
    }

    fn invite_dialog(
        &mut self,
        ctx: &egui::Context,
        url: &mut str,
        qr: Option<&egui::TextureHandle>,
    ) -> bool {
        let mut copy = false;
        let mut renew = false;
        let response = modal(ctx, "invite", 460.0, |ui| {
            title(ui, icon::LINK, &t("invite.title"));
            theme::hint(ui, &t("invite.text"));
            ui.vertical_centered(|ui| {
                if let Some(qr) = qr {
                    egui::Frame::new()
                        .fill(egui::Color32::WHITE)
                        .corner_radius(CornerRadius::same(14))
                        .inner_margin(Margin::same(8))
                        .show(ui, |ui| {
                            ui.add(egui::Image::new(qr).fit_to_exact_size(Vec2::splat(230.0)));
                        });
                }
            });
            let mut shown = url.to_string();
            theme::input(ui, &mut shown, "");
            ui.horizontal(|ui| {
                copy = theme::primary_button(ui, &t("invite.copy"), true).clicked();
                renew = theme::secondary_button(ui, &t("invite.renew")).clicked();
            });
            buttons(ui, &t("common.close"), None, true).0
        });
        if copy {
            ctx.copy_text(url.to_string());
            self.toast(t("invite.copied"));
        }
        if renew {
            self.ask(t("invite.renewConfirm"), t("invite.renew"), false, |app| {
                app.send(Cmd::LoadInvite { renew: true })
            });
        }
        !(response.inner || response.should_close())
    }

    fn chat_info_dialog(
        &mut self,
        ctx: &egui::Context,
        rename: &mut String,
        add: &mut Vec<String>,
    ) -> bool {
        let p = pal();
        let Some(opened) = &self.view.opened else {
            return false;
        };
        let chat = opened.chat.clone();
        let safety = opened.safety.clone();
        let my_id = self.me.as_ref().map(|m| m.id.clone()).unwrap_or_default();
        let is_owner = chat.owner_id.as_deref() == Some(my_id.as_str());
        let mut cmds: Vec<Cmd> = Vec::new();
        let mut confirm: Option<(String, String, Cmd)> = None;
        let mut profile = None;
        let mut report = None;
        let response = modal(ctx, "chat-info", 560.0, |ui| {
            ui.horizontal(|ui| {
                self.avatar(
                    ui,
                    chat.other_user.as_deref().unwrap_or_default(),
                    &chat.name,
                    56.0,
                    chat.is_group(),
                );
                ui.vertical(|ui| {
                    ui.label(RichText::new(&chat.name).size(21.0).strong().color(p.text));
                    let sub = if chat.is_group() {
                        tf(
                            "list.members",
                            &[("count", &chat.members.len().to_string())],
                        )
                    } else {
                        format!("@{}", chat.other_user.clone().unwrap_or_default())
                    };
                    theme::hint(ui, &sub);
                });
            });
            ui.add_space(4.0);
            ScrollArea::vertical().max_height(ctx.content_rect().height() * 0.62).show(ui, |ui| {
                theme::hint(ui, t("chat.banner").trim());
                ui.add_space(6.0);
                // Settings of the chat.
                theme::card(ui, |ui| {
                    let pinned = chat.pinned == Some(true);
                    let archived = chat.archived == Some(true);
                    ui.horizontal_wrapped(|ui| {
                        if theme::icon_text_button(ui, icon::PUSH_PIN, &t(if pinned { "chatMenu.unpin" } else { "chatMenu.pin" })).clicked() {
                            cmds.push(Cmd::ChatPost { chat_id: chat.id.clone(), what: "prefs".into(), body: serde_json::json!({ "pinned": !pinned }), done: None });
                        }
                        let (glyph, label) = if archived { (icon::UNARCHIVE, "chatMenu.unarchive") } else { (icon::ARCHIVE, "chatMenu.archive") };
                        if theme::icon_text_button(ui, glyph, &t(label)).clicked() {
                            cmds.push(Cmd::ChatPost { chat_id: chat.id.clone(), what: "prefs".into(), body: serde_json::json!({ "archived": !archived }), done: None });
                        }
                        if !chat.is_group() {
                            if let Some(user) = &chat.other_user {
                                let muted = chat.muted == Some(true);
                                if theme::icon_text_button(ui, icon::NOTIFICATIONS_OFF, &t(if muted { "profile.unmute" } else { "profile.mute" })).clicked() {
                                    cmds.push(Cmd::MuteUser { username: user.clone(), muted: !muted });
                                }
                            }
                        }
                        if theme::icon_text_button(ui, icon::PUSH_PIN, t("pins.title").trim()).clicked() {
                            cmds.push(Cmd::LoadScheduled(chat.id.clone()));
                            profile = Some(None);
                        }
                    });
                    ui.add_space(6.0);
                    // Disappearing messages.
                    ui.horizontal(|ui| {
                        ui.label(theme::icon_text(icon::TIMER, 20.0).color(p.text));
                        ui.label(RichText::new(t("disappear.title")).strong().color(p.text));
                    });
                    let current = chat.disappear_seconds.unwrap_or(0);
                    let can_change = !chat.is_group() || is_owner;
                    ui.horizontal_wrapped(|ui| {
                        for (seconds, label) in [
                            (0, t("disappear.off")),
                            (3600, tf("disappear.hours", &[("count", "1")])),
                            (86400, tf("disappear.days", &[("count", "1")])),
                            (604800, tf("disappear.days", &[("count", "7")])),
                            (7776000, tf("disappear.days", &[("count", "90")])),
                        ] {
                            let chosen = current == seconds;
                            let button = ui.add_enabled(
                                can_change,
                                egui::Button::new(RichText::new(label).color(if chosen { egui::Color32::WHITE } else { p.text }))
                                    .fill(if chosen { p.accent } else { p.control })
                                    .stroke(Stroke::new(1.0, p.border))
                                    .corner_radius(CornerRadius::same(10)),
                            );
                            if button.clicked() && !chosen {
                                cmds.push(Cmd::ChatPost { chat_id: chat.id.clone(), what: "disappearing".into(), body: serde_json::json!({ "seconds": seconds }), done: None });
                            }
                        }
                    });
                    if !can_change {
                        theme::hint(ui, &t("disappear.ownerOnly"));
                    }
                });
                ui.add_space(8.0);
                if chat.is_group() {
                    theme::card(ui, |ui| {
                        theme::section_title(ui, icon::EDIT, &t("info.rename"));
                        ui.horizontal(|ui| {
                            ui.allocate_ui(Vec2::new(ui.available_width() - 130.0, 40.0), |ui| {
                                theme::input(ui, rename, &t("newChat.groupName"));
                            });
                            if theme::primary_button(ui, &t("info.rename"), !rename.trim().is_empty()).clicked() {
                                cmds.push(Cmd::ChatPost { chat_id: chat.id.clone(), what: "rename".into(), body: serde_json::json!({ "name": rename.trim() }), done: None });
                            }
                        });
                    });
                    ui.add_space(8.0);
                }
                // Members with their security codes.
                theme::card(ui, |ui| {
                    theme::section_title(ui, icon::GROUP, &t("native.members"));
                    if chat.is_group() {
                        theme::hint(ui, &tf("info.groupMembers", &[("count", &chat.members.len().to_string())]));
                    } else {
                        theme::hint(ui, &t("info.securityCode"));
                    }
                    for member in &chat.members {
                        ui.separator();
                        ui.horizontal(|ui| {
                            let clicked = self.avatar(ui, &member.username, member.name(), 36.0, false).clicked();
                            ui.vertical(|ui| {
                                let mut label = member.name().to_string();
                                if chat.owner_id.as_deref() == Some(member.id.as_str()) {
                                    label.push_str(&t("info.owner"));
                                }
                                if member.id == my_id {
                                    label = format!("{label} ({})", t("msg.you"));
                                }
                                ui.label(RichText::new(label).strong().color(p.text));
                                ui.label(RichText::new(format!("@{}", member.username)).size(12.5).color(p.muted));
                            });
                            if clicked && member.id != my_id {
                                profile = Some(Some(UserRef { id: member.id.clone(), username: member.username.clone(), display_name: member.display_name.clone(), status_text: None }));
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if chat.is_group() && is_owner && member.id != my_id && theme::icon_button(ui, icon::PERSON_REMOVE, 18.0, &t("info.remove")).clicked() {
                                    confirm = Some((
                                        tf("info.removeConfirm", &[("name", member.name())]),
                                        t("info.remove"),
                                        Cmd::ChatPost { chat_id: chat.id.clone(), what: "members/remove".into(), body: serde_json::json!({ "username": member.username }), done: None },
                                    ));
                                }
                                if let Some((_, fp, verified)) = safety.get(&member.id) {
                                    if member.id != my_id {
                                        let label = if *verified { t("info.verified").trim().to_string() } else { t("info.markVerified") };
                                        let button = ui.add(
                                            egui::Button::new(RichText::new(label).size(13.0).color(if *verified { egui::Color32::WHITE } else { p.text }))
                                                .fill(if *verified { p.own_bubble } else { p.control })
                                                .stroke(Stroke::new(1.0, p.border))
                                                .corner_radius(CornerRadius::same(10)),
                                        );
                                        if button.clicked() {
                                            cmds.push(Cmd::ToggleVerified { user_id: member.id.clone(), fp: fp.clone() });
                                        }
                                    }
                                }
                            });
                        });
                        if member.id != my_id {
                            if let Some((code, _, _)) = safety.get(&member.id) {
                                egui::Frame::new().fill(p.control).corner_radius(CornerRadius::same(8)).inner_margin(Margin::symmetric(10, 6)).show(ui, |ui| {
                                    ui.label(RichText::new(code).monospace().size(13.0).color(p.text));
                                });
                            } else {
                                theme::hint(ui, &t("info.noKey"));
                            }
                        }
                    }
                    if chat.is_group() && is_owner {
                        let members: Vec<&str> = chat.members.iter().map(|m| m.username.as_str()).collect();
                        let candidates: Vec<UserRef> = self.social.friends.iter().filter(|f| !members.contains(&f.username.as_str())).cloned().collect();
                        ui.separator();
                        theme::hint(ui, &t("info.addHint"));
                        if candidates.is_empty() {
                            theme::hint(ui, &t("chat.noFriendsToAdd"));
                        }
                        for friend in &candidates {
                            let on = add.contains(&friend.username);
                            if pick_row(self, ui, &friend.username, friend.name(), "", false, on) {
                                toggle_in(add, &friend.username);
                            }
                        }
                        if !add.is_empty() && theme::primary_button(ui, &t("info.addSelected"), true).clicked() {
                            for username in add.drain(..) {
                                cmds.push(Cmd::ChatPost { chat_id: chat.id.clone(), what: "members".into(), body: serde_json::json!({ "username": username }), done: None });
                            }
                        }
                    }
                });
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if chat.is_group() {
                        if theme::danger_button(ui, &t("info.leave")).clicked() {
                            confirm = Some((t("info.leaveConfirm"), t("info.leave"), Cmd::ChatPost { chat_id: chat.id.clone(), what: "leave".into(), body: serde_json::json!({}), done: None }));
                        }
                    } else {
                        if let Some(user) = &chat.other_user {
                            if chat.blocked != Some(true) && theme::secondary_button(ui, t("friends.block").trim()).clicked() {
                                confirm = Some((
                                    tf("friends.blockConfirmLong", &[("name", &chat.name)]),
                                    t("friends.blockShort"),
                                    Cmd::Friend { action: "block".into(), username: user.clone() },
                                ));
                            }
                            if theme::secondary_button(ui, t("report.menu").trim()).clicked() {
                                report = Some(UserRef { id: chat.other_user_id.clone().unwrap_or_default(), username: user.clone(), display_name: Some(chat.name.clone()), status_text: None });
                            }
                        }
                        if theme::danger_button(ui, &t("info.deleteChat")).clicked() {
                            confirm = Some((t("info.deleteChatConfirm"), t("info.deleteChat"), Cmd::ChatPost { chat_id: chat.id.clone(), what: "delete".into(), body: serde_json::json!({}), done: None }));
                        }
                    }
                });
            });
            buttons(ui, &t("common.close"), None, true).0
        });
        for cmd in cmds {
            self.send(cmd);
        }
        if let Some((text, button, cmd)) = confirm {
            self.ask(text, button, true, move |app| app.send(cmd));
        }
        match profile {
            Some(Some(user)) => {
                self.dialog = Some(Dialog::Profile(user));
                return true;
            }
            Some(None) => {
                self.dialog = Some(Dialog::Pins);
                return true;
            }
            None => {}
        }
        if let Some(user) = report {
            self.open_report_user(user);
            return true;
        }
        !(response.inner || response.should_close())
    }

    fn profile_dialog(&mut self, ctx: &egui::Context, user: &UserRef) -> bool {
        let p = pal();
        let is_friend = self
            .social
            .friends
            .iter()
            .any(|f| f.username == user.username);
        let blocked = self
            .social
            .blocked
            .iter()
            .any(|f| f.username == user.username);
        let outgoing = self
            .social
            .outgoing
            .iter()
            .any(|f| f.username == user.username);
        let incoming = self
            .social
            .incoming
            .iter()
            .any(|f| f.username == user.username);
        let status = self
            .social
            .friends
            .iter()
            .find(|f| f.username == user.username)
            .and_then(|f| f.status_text.clone())
            .or(user.status_text.clone());
        let mut cmds = Vec::new();
        let mut confirm = None;
        let mut report = false;
        let response = modal(ctx, "profile", 400.0, |ui| {
            ui.vertical_centered(|ui| {
                self.avatar(ui, &user.username, user.name(), 96.0, false);
                ui.label(RichText::new(user.name()).size(22.0).strong().color(p.text));
                theme::hint(ui, &format!("@{}", user.username));
                if let Some(status) = status.filter(|s| !s.trim().is_empty()) {
                    ui.label(RichText::new(status).italics().color(p.text));
                }
                let state = if blocked {
                    t("profile.blockedStatus")
                } else if is_friend {
                    t("profile.friend")
                } else if outgoing {
                    t("profile.requestOutgoing")
                } else if incoming {
                    t("profile.requestIncoming")
                } else {
                    t("profile.notFriend")
                };
                theme::hint(ui, &state);
            });
            ui.add_space(6.0);
            ui.vertical_centered_justified(|ui| {
                if is_friend
                    && theme::icon_text_button(ui, icon::CHAT, t("friends.messageMenu").trim())
                        .clicked()
                {
                    cmds.push(Cmd::OpenDm(user.username.clone()));
                }
                if !is_friend && !blocked && !outgoing {
                    let action = if incoming { "accept" } else { "request" };
                    let label = if incoming {
                        t("requests.accept")
                    } else {
                        t("profile.addFriend").trim().to_string()
                    };
                    if theme::icon_text_button(ui, icon::PERSON_ADD, &label).clicked() {
                        cmds.push(Cmd::Friend {
                            action: action.into(),
                            username: user.username.clone(),
                        });
                    }
                }
                if is_friend
                    && theme::icon_text_button(ui, icon::PERSON_REMOVE, &t("friends.remove"))
                        .clicked()
                {
                    confirm = Some((
                        tf("friends.removeConfirm", &[("name", user.name())]),
                        t("friends.remove"),
                        Cmd::Friend {
                            action: "remove".into(),
                            username: user.username.clone(),
                        },
                    ));
                }
                if blocked {
                    if theme::icon_text_button(ui, icon::BLOCK, &t("friends.unblock")).clicked() {
                        cmds.push(Cmd::Friend {
                            action: "unblock".into(),
                            username: user.username.clone(),
                        });
                    }
                } else if theme::icon_text_button(ui, icon::BLOCK, t("friends.block").trim())
                    .clicked()
                {
                    confirm = Some((
                        tf("friends.blockConfirmLong", &[("name", user.name())]),
                        t("friends.blockShort"),
                        Cmd::Friend {
                            action: "block".into(),
                            username: user.username.clone(),
                        },
                    ));
                }
                if theme::icon_text_button(ui, icon::FLAG, t("report.menu").trim()).clicked() {
                    report = true;
                }
            });
            buttons(ui, &t("common.close"), None, true).0
        });
        let close_for_dm = cmds.iter().any(|c| matches!(c, Cmd::OpenDm(_)));
        for cmd in cmds {
            self.send(cmd);
        }
        if let Some((text, button, cmd)) = confirm {
            self.ask(text, button, true, move |app| app.send(cmd));
        }
        if report {
            self.open_report_user(user.clone());
            return true;
        }
        !(response.inner || response.should_close() || close_for_dm)
    }

    /// Friends to add to the running call (not those who are in it already).
    fn call_add_dialog(&mut self, ctx: &egui::Context, selected: &mut Vec<String>) -> bool {
        let Some(view) = &self.call else {
            return false;
        };
        let inside: Vec<String> = view.call.joined().map(|p| p.username.clone()).collect();
        let friends: Vec<UserRef> = self
            .social
            .friends
            .iter()
            .filter(|f| !inside.contains(&f.username))
            .cloned()
            .collect();
        let response = modal(ctx, "call-add", 440.0, |ui| {
            title(ui, icon::GROUP_ADD, &t("call.addTitle"));
            theme::hint(ui, &t("call.addText"));
            ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                for friend in &friends {
                    let on = selected.contains(&friend.username);
                    if pick_row(self, ui, &friend.username, friend.name(), "", false, on) {
                        toggle_in(selected, &friend.username);
                    }
                }
            });
            buttons(
                ui,
                &t("common.cancel"),
                Some(&t("call.addConfirm")),
                !selected.is_empty(),
            )
        });
        let (cancel, confirm) = response.inner;
        if confirm && !selected.is_empty() {
            self.send(Cmd::CallAdd(selected.clone()));
            return false;
        }
        !(cancel || response.should_close())
    }

    fn forward_dialog(
        &mut self,
        ctx: &egui::Context,
        content: &Content,
        preview: &str,
        selected: &mut Vec<String>,
    ) -> bool {
        let chats: Vec<_> = self
            .chats
            .iter()
            .map(|r| r.chat.clone())
            .filter(|c| c.blocked != Some(true))
            .collect();
        let response = modal(ctx, "forward", 440.0, |ui| {
            title(ui, icon::FORWARD, &t("forward.title"));
            egui::Frame::new()
                .fill(pal().raised)
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.add(egui::Label::new(RichText::new(preview).color(pal().text)).truncate());
                });
            theme::hint(ui, &t("forward.text"));
            ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                for chat in &chats {
                    let on = selected.contains(&chat.id);
                    if pick_row(
                        self,
                        ui,
                        chat.other_user.as_deref().unwrap_or_default(),
                        &chat.name,
                        "",
                        chat.is_group(),
                        on,
                    ) {
                        toggle_in(selected, &chat.id);
                    }
                }
            });
            buttons(
                ui,
                &t("common.cancel"),
                Some(&t("forward.send")),
                !selected.is_empty(),
            )
        });
        let (cancel, confirm) = response.inner;
        if confirm && !selected.is_empty() {
            self.send(Cmd::Forward {
                content: content.clone(),
                chat_ids: selected.clone(),
            });
            return false;
        }
        !(cancel || response.should_close())
    }

    fn poll_dialog(
        &mut self,
        ctx: &egui::Context,
        question: &mut String,
        options: &mut Vec<String>,
        multi: &mut bool,
        error: &mut String,
    ) -> bool {
        let response = modal(ctx, "poll", 440.0, |ui| {
            title(ui, icon::BALLOT, &t("poll.title"));
            theme::input(ui, question, &t("poll.question"));
            let mut remove = None;
            for (index, option) in options.iter_mut().enumerate() {
                ui.horizontal(|ui| {
                    ui.allocate_ui(Vec2::new(ui.available_width() - 44.0, 40.0), |ui| {
                        theme::input(
                            ui,
                            option,
                            &tf("poll.option", &[("n", &(index + 1).to_string())]),
                        );
                    });
                    if index >= 2 && theme::icon_button(ui, icon::CLOSE, 16.0, "").clicked() {
                        remove = Some(index);
                    }
                });
            }
            if let Some(index) = remove {
                options.remove(index);
            }
            if options.len() < 12 && options.last().is_some_and(|o| !o.trim().is_empty()) {
                options.push(String::new());
            }
            theme::toggle(ui, multi, &t("poll.allowMulti"));
            theme::warning(ui, error);
            buttons(ui, &t("common.cancel"), Some(&t("poll.send")), true)
        });
        let (cancel, confirm) = response.inner;
        if confirm {
            let question = question.trim().to_string();
            let list: Vec<String> = options
                .iter()
                .map(|o| o.trim().to_string())
                .filter(|o| !o.is_empty())
                .collect();
            let mut unique = list.clone();
            unique.sort();
            unique.dedup();
            if question.is_empty() || list.len() < 2 {
                *error = t("poll.needMore");
            } else if unique.len() != list.len() {
                *error = t("poll.duplicate");
            } else if let Some(chat_id) = self.selected.clone() {
                self.send(Cmd::SendContent {
                    chat_id,
                    content: Content {
                        poll: Some(serde_json::json!({ "question": question, "options": list, "multi": *multi })),
                        ..Default::default()
                    },
                });
                return false;
            }
        }
        !(cancel || response.should_close())
    }

    fn schedule_dialog(
        &mut self,
        ctx: &egui::Context,
        day: &mut String,
        time: &mut String,
        error: &mut String,
    ) -> bool {
        let preview = self.view.composer.trim().to_string();
        let response = modal(ctx, "schedule", 420.0, |ui| {
            title(ui, icon::SCHEDULE_SEND, &t("schedule.title"));
            egui::Frame::new()
                .fill(pal().raised)
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.add(egui::Label::new(RichText::new(&preview).color(pal().text)).truncate());
                });
            ui.horizontal(|ui| {
                let now = chrono::Local::now();
                let soon = now + chrono::Duration::hours(1);
                let tomorrow = (now + chrono::Duration::days(1))
                    .date_naive()
                    .and_hms_opt(8, 0, 0);
                if theme::secondary_button(ui, &t("schedule.inHour")).clicked() {
                    *day = soon.format("%d.%m.%Y").to_string();
                    *time = soon.format("%H:%M").to_string();
                }
                if theme::secondary_button(ui, &t("schedule.tomorrow")).clicked() {
                    if let Some(tomorrow) = tomorrow {
                        *day = tomorrow.format("%d.%m.%Y").to_string();
                        *time = "08:00".into();
                    }
                }
            });
            ui.add_space(4.0);
            schedule_calendar(ui, day);
            ui.add_space(4.0);
            schedule_clock(ui, time);
            theme::warning(ui, error);
            buttons(
                ui,
                &t("common.cancel"),
                Some(&t("schedule.confirm")),
                !preview.is_empty(),
            )
        });
        let (cancel, confirm) = response.inner;
        if confirm {
            let parsed = chrono::NaiveDateTime::parse_from_str(
                &format!("{} {}", day.trim(), time.trim()),
                "%d.%m.%Y %H:%M",
            )
            .ok()
            .and_then(|n| n.and_local_timezone(chrono::Local).single());
            match parsed {
                Some(when) if when > chrono::Local::now() + chrono::Duration::seconds(60) => {
                    if let Some(chat_id) = self.selected.clone() {
                        let reply = self.reply_ref();
                        self.send(Cmd::Schedule {
                            chat_id,
                            content: Content {
                                text: Some(preview),
                                reply,
                                ..Default::default()
                            },
                            send_at: when
                                .with_timezone(&chrono::Utc)
                                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                        });
                    }
                }
                _ => *error = t("schedule.tooSoon"),
            }
        }
        !(cancel || response.should_close())
    }

    fn scheduled_dialog(&mut self, ctx: &egui::Context) -> bool {
        let list = self.view.scheduled.clone();
        let chat_id = self.selected.clone().unwrap_or_default();
        let mut cancel_id = None;
        let response = modal(ctx, "scheduled", 460.0, |ui| {
            title(ui, icon::SCHEDULE_SEND, &t("schedule.listTitle"));
            for item in &list {
                theme::card(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(theme::icon_text(icon::SCHEDULE, 18.0).color(pal().accent_soft));
                        ui.label(
                            RichText::new(format_date_time(&item.send_at))
                                .strong()
                                .color(pal().text),
                        );
                    });
                    ui.label(RichText::new(content_preview(&item.shown)).color(pal().text));
                    if theme::secondary_button(ui, &t("schedule.cancel")).clicked() {
                        cancel_id = Some(item.id.clone());
                    }
                });
                ui.add_space(4.0);
            }
            buttons(ui, &t("common.close"), None, true).0
        });
        if let Some(id) = cancel_id {
            self.send(Cmd::CancelScheduled { chat_id, id });
        }
        !(response.inner || response.should_close() || list.is_empty())
    }

    fn location_dialog(
        &mut self,
        ctx: &egui::Context,
        busy: &mut bool,
        error: &mut String,
    ) -> bool {
        let mut share = None;
        let response = modal(ctx, "location", 440.0, |ui| {
            title(ui, icon::PIN_DROP, &t("location.share"));
            theme::hint(ui, &t("native.locationHint"));
            if *busy {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(t("location.finding"));
                });
            }
            theme::warning(ui, error);
            ui.add_space(6.0);
            ui.add_enabled_ui(!*busy, |ui| {
                ui.label(RichText::new(t("location.shareLive")).strong());
                ui.horizontal(|ui| {
                    for (seconds, label) in [
                        (15 * 60, tf("location.minutes", &[("count", "15")])),
                        (60 * 60, tf("location.hours", &[("count", "1")])),
                        (8 * 60 * 60, tf("location.hours", &[("count", "8")])),
                    ] {
                        if theme::secondary_button(ui, &label).clicked() {
                            share = Some(Some(seconds));
                        }
                    }
                });
            });
            ui.add_space(6.0);
            buttons(
                ui,
                &t("common.cancel"),
                Some(&t("location.sendNow")),
                !*busy,
            )
        });
        let (cancel, confirm) = response.inner;
        if confirm {
            share = Some(None);
        }
        if let Some(live) = share {
            if let Some(chat_id) = self.selected.clone() {
                *busy = true;
                error.clear();
                self.send(Cmd::ShareLocation { chat_id, live });
            }
        }
        !(cancel || response.should_close())
    }

    fn pins_dialog(&mut self, ctx: &egui::Context) -> bool {
        let pins = self
            .view
            .opened
            .as_ref()
            .map(|o| o.chat.pins.clone())
            .unwrap_or_default();
        let chat_id = self.selected.clone().unwrap_or_default();
        let mut jump = None;
        let mut unpin = None;
        let response = modal(ctx, "pins", 500.0, |ui| {
            title(ui, icon::PUSH_PIN, &t("pins.title"));
            if pins.is_empty() {
                theme::hint(ui, &t("pins.none"));
            }
            ScrollArea::vertical().max_height(400.0).show(ui, |ui| {
                for pin in &pins {
                    let row = self.view.rows.iter().find(|r| r.id == pin.message_id);
                    theme::card(ui, |ui| {
                        if let Some(row) = row {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(&row.sender_name).strong().color(pal().text),
                                );
                                theme::hint(ui, &format_date_time(&row.created_at));
                            });
                            ui.label(RichText::new(content_preview(&row.shown)).color(pal().text));
                        } else {
                            theme::hint(ui, &t("msg.notFound"));
                        }
                        ui.horizontal(|ui| {
                            if row.is_some()
                                && theme::primary_button(ui, &t("pins.jump"), true).clicked()
                            {
                                jump = Some(pin.message_id.clone());
                            }
                            if theme::secondary_button(ui, &t("pins.unpin")).clicked() {
                                unpin = Some(pin.message_id.clone());
                            }
                        });
                    });
                    ui.add_space(4.0);
                }
            });
            buttons(ui, &t("common.close"), None, true).0
        });
        if let Some(id) = unpin {
            self.send(Cmd::ChatPost {
                chat_id,
                what: "pins".into(),
                body: serde_json::json!({ "message_id": id, "pinned": false }),
                done: Some("pins.unpinned".into()),
            });
        }
        if let Some(id) = jump {
            self.view.jump_to = Some(id);
            return false;
        }
        !(response.inner || response.should_close())
    }

    fn message_info_dialog(&mut self, ctx: &egui::Context, row: &MsgRow) -> bool {
        let read = self.view.read_seq >= row.seq;
        let response = modal(ctx, "message-info", 420.0, |ui| {
            title(ui, icon::INFO, &t("msgInfo.title"));
            egui::Frame::new()
                .fill(pal().raised)
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(content_preview(&row.shown)).color(pal().text));
                });
            for (label, value) in [
                (t("msgInfo.sent"), format_date_time(&row.created_at)),
                (
                    t("msgInfo.read"),
                    if read {
                        "✔✔".into()
                    } else {
                        t("msgInfo.notYet")
                    },
                ),
            ] {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(label).strong().color(pal().text));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        theme::hint(ui, &value)
                    });
                });
            }
            buttons(ui, &t("common.close"), None, true).0
        });
        !(response.inner || response.should_close())
    }

    #[allow(clippy::too_many_arguments)]
    fn report_dialog(
        &mut self,
        ctx: &egui::Context,
        user: &UserRef,
        message: Option<&(String, String, String)>,
        reason: &mut usize,
        details: &mut String,
        include: &mut bool,
        block: &mut bool,
        error: &mut String,
    ) -> bool {
        let p = pal();
        let response = modal(ctx, "report", 460.0, |ui| {
            let heading = if message.is_some() {
                tf("report.titleMessage", &[("name", user.name())])
            } else {
                tf("report.titleUser", &[("name", user.name())])
            };
            title(ui, icon::FLAG, &heading);
            ui.label(RichText::new(t("report.reasonLabel")).color(p.text));
            for (index, key) in REPORT_REASONS.iter().enumerate() {
                let on = *reason == index;
                let row = ui.horizontal(|ui| {
                    ui.label(
                        theme::icon_text(if on { icon::RADIO_ON } else { icon::RADIO_OFF }, 20.0)
                            .color(if on { p.accent_soft } else { p.muted }),
                    );
                    ui.label(RichText::new(t(&format!("report.reason.{key}"))).color(p.text));
                });
                if row.response.interact(Sense::click()).clicked() {
                    *reason = index;
                }
            }
            ui.add(
                egui::TextEdit::multiline(details)
                    .hint_text(t("report.details"))
                    .desired_rows(3)
                    .desired_width(f32::INFINITY)
                    .char_limit(1000),
            );
            if let Some((_, _, text)) = message {
                egui::Frame::new()
                    .fill(p.raised)
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        let text = if text.is_empty() {
                            t("report.noText")
                        } else {
                            text.clone()
                        };
                        ui.label(RichText::new(text).italics().color(p.text));
                    });
                theme::toggle(ui, include, &t("report.include"));
                theme::hint(ui, &t("report.includeHint"));
            }
            let blocked = self
                .social
                .blocked
                .iter()
                .any(|b| b.username == user.username);
            if !blocked {
                theme::toggle(ui, block, &t("report.alsoBlock"));
            }
            theme::warning(ui, error);
            let mut result = (false, false);
            ui.add_space(6.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                result.1 = theme::danger_button(ui, &t("report.send")).clicked();
                result.0 = theme::secondary_button(ui, &t("common.cancel")).clicked();
            });
            result
        });
        let (cancel, confirm) = response.inner;
        if confirm {
            error.clear();
            self.send(Cmd::Report {
                username: user.username.clone(),
                reason: REPORT_REASONS[*reason].to_string(),
                details: details.clone(),
                message: message.map(|(chat, id, text)| {
                    (
                        chat.clone(),
                        id.clone(),
                        if *include && !text.is_empty() {
                            Some(text.clone())
                        } else {
                            None
                        },
                    )
                }),
                block: *block,
            });
        }
        !(cancel || response.should_close())
    }

    pub(super) fn confirm_window(&mut self, ctx: &egui::Context) {
        let Some(confirm) = self.confirm.take() else {
            return;
        };
        let response = modal(ctx, "confirm", 380.0, |ui| {
            ui.label(RichText::new(&confirm.text).size(16.0).color(pal().text));
            let mut result = (false, false);
            ui.add_space(8.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                result.1 = if confirm.danger {
                    theme::danger_button(ui, &confirm.button).clicked()
                } else {
                    theme::primary_button(ui, &confirm.button, true).clicked()
                };
                result.0 = theme::secondary_button(ui, &t("common.cancel")).clicked();
            });
            result
        });
        let (cancel, ok) = response.inner;
        if ok {
            (confirm.action)(self);
        } else if !(cancel || response.should_close()) {
            self.confirm = Some(confirm);
        }
    }

    pub(super) fn backup_codes_window(&mut self, ctx: &egui::Context) {
        let Some(codes) = self.backup_codes.clone() else {
            return;
        };
        let mut close = false;
        let mut save = false;
        modal(ctx, "backup-codes", 440.0, |ui| {
            title(ui, icon::KEY, &t("codes.title"));
            theme::hint(ui, &t("codes.text"));
            ui.label(RichText::new(t("codes.warning")).color(pal().warn));
            egui::Grid::new("codes")
                .num_columns(2)
                .spacing([24.0, 6.0])
                .show(ui, |ui| {
                    for (i, code) in codes.iter().enumerate() {
                        ui.label(RichText::new(code).monospace().size(16.0).color(pal().text));
                        if i % 2 == 1 {
                            ui.end_row();
                        }
                    }
                });
            ui.horizontal(|ui| {
                if theme::icon_text_button(ui, icon::COPY, t("codes.copy").trim()).clicked() {
                    ui.ctx().copy_text(codes.join("\n"));
                }
                if theme::icon_text_button(ui, icon::DOWNLOAD, t("codes.download").trim()).clicked()
                {
                    save = true;
                }
            });
            ui.add_space(6.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                close = theme::primary_button(ui, &t("codes.done"), true).clicked();
            });
        });
        if save {
            let name = self
                .me
                .as_ref()
                .map(|m| m.username.clone())
                .unwrap_or_default();
            if let Some(path) = rfd::FileDialog::new()
                .set_file_name(format!("seres-backup-codes-{name}.txt"))
                .save_file()
            {
                let text = format!(
                    "{}\n{}\n\n{}\n\n{}\n{}\n",
                    tf("codes.fileTitle", &[("name", &name)]),
                    tf(
                        "codes.fileCreated",
                        &[(
                            "date",
                            &chrono::Local::now().format("%d.%m.%Y %H:%M").to_string()
                        )]
                    ),
                    codes.join("\n"),
                    t("codes.fileHint1"),
                    t("codes.fileHint2"),
                );
                match std::fs::write(&path, text) {
                    Ok(()) => self.toast(t("codes.downloaded")),
                    Err(e) => self.toast(e.to_string()),
                }
            }
        }
        if close {
            self.backup_codes = None;
        }
    }

    pub(super) fn link_confirm(&mut self, ctx: &egui::Context) {
        let Some(request) = self.link_found.clone() else {
            return;
        };
        let mut decided = None;
        modal(ctx, "link-confirm", 420.0, |ui| {
            title(ui, icon::DEVICES, &t("link.confirmTitle"));
            let device = request
                .user_agent
                .as_deref()
                .map(crate::client::device_name)
                .unwrap_or_else(|| "?".into());
            ui.label(
                RichText::new(tf("link.confirmText", &[("device", &device)])).color(pal().text),
            );
            let can_allow = match &request.verification {
                crate::client::LinkVerification::QrVerified => {
                    ui.label(
                        RichText::new(t("link.verifiedQr"))
                            .strong()
                            .color(pal().accent_soft),
                    );
                    true
                }
                crate::client::LinkVerification::SasPending { .. } => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(RichText::new(t("link.verifying")).weak());
                    });
                    false
                }
                crate::client::LinkVerification::SasReady { check, .. } => {
                    ui.label(
                        RichText::new(tf("link.checkCompare", &[("code", check)]))
                            .strong()
                            .color(pal().text),
                    );
                    ui.label(
                        RichText::new(check)
                            .monospace()
                            .size(22.0)
                            .strong()
                            .color(pal().accent_soft),
                    );
                    true
                }
            };
            ui.add_space(6.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if theme::primary_button(ui, &t("native.allowLink"), can_allow).clicked() {
                    decided = Some(true);
                }
                if theme::secondary_button(ui, &t("devices.deny")).clicked() {
                    decided = Some(false);
                }
            });
        });
        if let Some(allow) = decided {
            self.link_found = None;
            if let Some(ui) = &mut self.settings_ui {
                ui.link_code.clear();
            }
            self.send(if allow {
                Cmd::ApproveLink(request)
            } else {
                Cmd::DenyLink(request)
            });
        }
    }
}

#[allow(dead_code)]
fn is_text(row: &MsgRow) -> bool {
    row.shown.kind == ShownKind::Text
}
