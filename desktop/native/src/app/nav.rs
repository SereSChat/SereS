//! The rail on the left, the list next to it (chats, friends, requests,
//! Matrix) and the account menu at its bottom, as on the website.

use eframe::egui::{
    self, Align, Color32, CornerRadius, FontId, Layout, Margin, RichText, ScrollArea, Sense,
    Stroke, Vec2,
};

use super::{
    initials, list_time,
    theme::{self, icon, pal},
    Confirm, Dialog, SeresApp, View,
};
use crate::{
    i18n::{t, tf},
    models::UserRef,
    platform,
    worker::{ChatRow, Cmd},
};

const DISCORD: &str = "https://discord.gg/vx3vKcp2Kq";
const GITHUB: &str = "https://github.com/SereSChat/SereS";

impl SeresApp {
    /// A round picture: the profile picture when there is one, otherwise the
    /// first letter on a colour (`group` shows "#", like the website).
    pub(super) fn avatar(
        &self,
        ui: &mut egui::Ui,
        username: &str,
        name: &str,
        size: f32,
        group: bool,
    ) -> egui::Response {
        let (rect, response) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
        if !ui.is_rect_visible(rect) {
            return response;
        }
        if !group && !username.is_empty() {
            match self.avatars.get(username) {
                Some(Some(texture)) => {
                    egui::Image::new(texture)
                        .corner_radius(CornerRadius::same((size / 2.0) as u8))
                        .paint_at(ui, rect);
                    return response;
                }
                Some(None) => {}
                None => {
                    if self
                        .avatar_requested
                        .borrow_mut()
                        .insert(username.to_string())
                    {
                        self.send(Cmd::LoadAvatar(username.to_string()));
                    }
                }
            }
        }
        let color = theme::avatar_color(if group { "#group" } else { name });
        ui.painter().circle_filled(rect.center(), size / 2.0, color);
        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            if group {
                "#".to_string()
            } else {
                initials(name)
            },
            FontId::proportional(size * 0.42),
            Color32::WHITE,
        );
        response
    }

    fn pending_devices(&self) -> usize {
        if self.is_main {
            self.devices.iter().filter(|d| !d.approved).count()
        } else {
            0
        }
    }

    // ---------------------------------------------------------------- rail

    pub(super) fn rail(&mut self, ui: &mut egui::Ui) {
        let p = pal();
        let unread: i64 = self
            .chats
            .iter()
            .filter(|r| r.chat.muted != Some(true) && r.chat.archived != Some(true))
            .map(|r| r.chat.unread.min(1))
            .sum();
        let requests = self.social.incoming.len() as i64;
        egui::Panel::left("rail")
            .exact_size(72.0)
            .resizable(false)
            .show_separator_line(false)
            .frame(
                egui::Frame::new()
                    .fill(p.main)
                    .stroke(Stroke::new(1.0, p.border))
                    .inner_margin(Margin::symmetric(12, 18)),
            )
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.spacing_mut().item_spacing.y = 10.0;
                    for (view, glyph, label, badge) in [
                        (View::Chats, icon::CHAT, t("app.tabChats"), unread),
                        (View::Friends, icon::GROUP, t("app.tabFriends"), 0),
                        (
                            View::Requests,
                            icon::PERSON_ADD,
                            t("app.tabRequests"),
                            requests,
                        ),
                        (
                            View::Matrix,
                            icon::HUB,
                            "Matrix".to_string(),
                            self.matrix.badge(),
                        ),
                    ] {
                        let response =
                            theme::icon_button_ex(ui, glyph, 24.0, &label, self.nav == view, None);
                        if badge > 0 {
                            let pos = response.rect.right_top() + Vec2::new(-6.0, 6.0);
                            ui.painter().circle_filled(pos, 8.0, p.own_bubble);
                            ui.painter().text(
                                pos,
                                egui::Align2::CENTER_CENTER,
                                if badge > 9 {
                                    "9+".into()
                                } else {
                                    badge.to_string()
                                },
                                FontId::proportional(10.0),
                                Color32::WHITE,
                            );
                        }
                        if response.clicked() {
                            self.nav = view;
                            if view != View::Chats && view != View::Matrix {
                                self.send(Cmd::LoadSocial);
                            }
                        }
                    }
                });
                ui.with_layout(Layout::bottom_up(Align::Center), |ui| {
                    let waiting = self.pending_devices();
                    let response = theme::icon_button_ex(
                        ui,
                        icon::SETTINGS,
                        24.0,
                        &t("settings.title"),
                        self.settings_ui.is_some(),
                        None,
                    );
                    if waiting > 0 {
                        let pos = response.rect.right_top() + Vec2::new(-6.0, 6.0);
                        ui.painter().circle_filled(pos, 6.0, p.warn);
                    }
                    if response.clicked() {
                        self.open_settings();
                    }
                });
            });
    }

    // ------------------------------------------------------------- sidebar

    pub(super) fn sidebar(&mut self, ui: &mut egui::Ui) {
        let p = pal();
        egui::Panel::left("list")
            .default_size(380.0)
            .size_range(300.0..=560.0)
            .show_separator_line(false)
            .frame(
                egui::Frame::new()
                    .fill(p.sidebar)
                    .stroke(Stroke::new(1.0, p.border))
                    .inner_margin(Margin::ZERO),
            )
            .show(ui, |ui| {
                egui::Panel::bottom("account")
                    .show_separator_line(false)
                    .frame(
                        egui::Frame::new()
                            .fill(p.sidebar)
                            .stroke(Stroke::new(1.0, p.border))
                            .inner_margin(Margin::symmetric(10, 8)),
                    )
                    .show(ui, |ui| self.account_menu(ui));
                egui::CentralPanel::default()
                    .frame(egui::Frame::new().inner_margin(Margin::symmetric(14, 14)))
                    .show(ui, |ui| {
                        if self.pending_devices() > 0 {
                            let count = self.pending_devices().to_string();
                            let clicked = egui::Frame::new()
                                .fill(p.warn.gamma_multiply(0.18))
                                .stroke(Stroke::new(1.0, p.warn.gamma_multiply(0.6)))
                                .corner_radius(CornerRadius::same(12))
                                .inner_margin(Margin::symmetric(12, 8))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            theme::icon_text(icon::DEVICES, 20.0).color(p.warn),
                                        );
                                        ui.label(
                                            RichText::new(tf(
                                                "native.waitingDevice",
                                                &[("count", &count)],
                                            ))
                                            .color(p.text),
                                        );
                                    });
                                })
                                .response
                                .interact(Sense::click())
                                .clicked();
                            if clicked {
                                self.open_settings();
                            }
                            ui.add_space(8.0);
                        }
                        match self.nav {
                            View::Chats => self.chat_list(ui),
                            View::Friends => self.friends_list(ui),
                            View::Requests => self.requests_list(ui),
                            View::Matrix => self.matrix_list(ui),
                        }
                    });
            });
    }

    pub(super) fn list_header(
        &mut self,
        ui: &mut egui::Ui,
        title: &str,
        action: Option<(&str, String)>,
    ) -> bool {
        let mut clicked = false;
        ui.horizontal(|ui| {
            ui.add_space(6.0);
            ui.label(RichText::new(title).size(22.0).color(pal().text));
            if let Some((glyph, hint)) = action {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    clicked = theme::icon_button(ui, glyph, 22.0, &hint).clicked();
                });
            }
        });
        ui.add_space(8.0);
        clicked
    }

    fn search_box(&mut self, ui: &mut egui::Ui) {
        let hint = t("app.search");
        theme::input(ui, &mut self.search, &hint);
        ui.add_space(8.0);
    }

    fn chat_list(&mut self, ui: &mut egui::Ui) {
        let p = pal();
        let title = if self.show_archived {
            t("archive.title")
        } else {
            t("app.chatsHeader")
        };
        if self.list_header(
            ui,
            title.trim(),
            Some((icon::EDIT_SQUARE, t("newChat.button"))),
        ) {
            self.open_new_chat();
        }
        self.search_box(ui);
        let query = self.search.trim().to_lowercase();
        if query != self.search_sent {
            self.search_sent = query.clone();
            self.search_hits.clear();
            self.search_state = Default::default();
            self.send(Cmd::SearchAll(query.clone()));
        }
        let mut open_hit = None;
        let archived_count = self
            .chats
            .iter()
            .filter(|r| r.chat.archived == Some(true))
            .count();
        let mut open = None;
        let mut actions: Vec<Cmd> = Vec::new();
        let mut dialog = None;
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if self.show_archived {
                    if theme::menu_item(ui, icon::ARROW_BACK, &t("archive.back"), None).clicked() {
                        self.show_archived = false;
                    }
                } else if archived_count > 0 && query.is_empty() {
                    let text = tf("archive.count", &[("count", &archived_count.to_string())]);
                    if theme::menu_item(ui, icon::ARCHIVE, &text, Some(p.muted)).clicked() {
                        self.show_archived = true;
                    }
                }
                let mut rows: Vec<&ChatRow> = self
                    .chats
                    .iter()
                    .filter(|r| (r.chat.archived == Some(true)) == self.show_archived)
                    .filter(|r| query.is_empty() || r.chat.name.to_lowercase().contains(&query))
                    .collect();
                rows.sort_by_key(|r| std::cmp::Reverse(r.chat.pinned == Some(true)));
                if rows.is_empty() && query.chars().count() < 2 {
                    ui.add_space(20.0);
                    ui.vertical_centered(|ui| {
                        theme::hint(
                            ui,
                            &t(if query.is_empty() {
                                "list.noChats"
                            } else {
                                "list.noChatsFound"
                            }),
                        );
                    });
                }
                for row in rows {
                    let response = self.chat_row(ui, row);
                    if response.clicked() {
                        open = Some(row.chat.id.clone());
                    }
                    let chat = row.chat.clone();
                    response.context_menu(|ui| {
                        ui.set_min_width(220.0);
                        let pinned = chat.pinned == Some(true);
                        let label = t(if pinned {
                            "chatMenu.unpin"
                        } else {
                            "chatMenu.pin"
                        });
                        if theme::menu_item(ui, icon::PUSH_PIN, &label, None).clicked() {
                            actions.push(Cmd::ChatPost {
                                chat_id: chat.id.clone(),
                                what: "prefs".into(),
                                body: serde_json::json!({ "pinned": !pinned }),
                                done: None,
                            });
                            ui.close();
                        }
                        let archived = chat.archived == Some(true);
                        let (glyph, label) = if archived {
                            (icon::UNARCHIVE, t("chatMenu.unarchive"))
                        } else {
                            (icon::ARCHIVE, t("chatMenu.archive"))
                        };
                        if theme::menu_item(ui, glyph, &label, None).clicked() {
                            actions.push(Cmd::ChatPost {
                                chat_id: chat.id.clone(),
                                what: "prefs".into(),
                                body: serde_json::json!({ "archived": !archived }),
                                done: None,
                            });
                            ui.close();
                        }
                        if chat.unread > 0
                            && theme::menu_item(ui, icon::DONE_ALL, &t("chatMenu.markRead"), None)
                                .clicked()
                        {
                            let seq = chat.last_message.as_ref().map(|m| m.seq).unwrap_or(0);
                            actions.push(Cmd::ChatPost {
                                chat_id: chat.id.clone(),
                                what: "read".into(),
                                body: serde_json::json!({ "seq": seq }),
                                done: None,
                            });
                            ui.close();
                        }
                        if !chat.is_group() {
                            if let Some(user) = &chat.other_user {
                                let muted = chat.muted == Some(true);
                                let label = t(if muted {
                                    "profile.unmute"
                                } else {
                                    "profile.mute"
                                });
                                if theme::menu_item(ui, icon::NOTIFICATIONS_OFF, &label, None)
                                    .clicked()
                                {
                                    actions.push(Cmd::MuteUser {
                                        username: user.clone(),
                                        muted: !muted,
                                    });
                                    ui.close();
                                }
                            }
                        }
                        if theme::menu_item(ui, icon::INFO, &t("app.chatInfo"), None).clicked() {
                            dialog = Some(chat.id.clone());
                            ui.close();
                        }
                    });
                }
                // Messages found in all chats.
                if query.chars().count() >= 2 && self.search_state.0 == query {
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(t("search.messages"))
                                .strong()
                                .size(13.0)
                                .color(p.muted),
                        );
                        if self.search_state.3 {
                            let (done, total) = (
                                self.search_state.1.to_string(),
                                self.search_state.2.to_string(),
                            );
                            ui.label(
                                RichText::new(tf(
                                    "search.progress",
                                    &[("done", &done), ("total", &total)],
                                ))
                                .size(12.0)
                                .color(p.muted),
                            );
                        }
                    });
                    if self.search_hits.is_empty() && !self.search_state.3 {
                        theme::hint(ui, &t("search.noMessages"));
                    }
                    for hit in self.search_hits.iter().take(60) {
                        let response = egui::Frame::new()
                            .fill(p.raised)
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::symmetric(10, 8))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&hit.chat_name)
                                                .strong()
                                                .size(13.5)
                                                .color(p.text),
                                        )
                                        .truncate()
                                        .selectable(false),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.label(
                                            RichText::new(super::format_time(&hit.created_at))
                                                .size(11.0)
                                                .color(p.muted),
                                        );
                                    });
                                });
                                let line =
                                    format!("{}: {}", hit.sender, hit.text.replace('\n', " "));
                                ui.add(
                                    egui::Label::new(RichText::new(line).size(13.0).color(p.muted))
                                        .truncate()
                                        .selectable(false),
                                );
                            })
                            .response
                            .interact(Sense::click())
                            .on_hover_cursor(egui::CursorIcon::PointingHand);
                        if response.clicked() {
                            open_hit = Some((hit.chat_id.clone(), hit.message_id.clone()));
                        }
                        ui.add_space(4.0);
                    }
                }
            });
        for cmd in actions {
            self.send(cmd);
        }
        if let Some((chat_id, message_id)) = open_hit {
            self.open_chat(chat_id.clone());
            self.send(Cmd::OpenChatAt {
                chat_id,
                message_id,
            });
        }
        if let Some(id) = open {
            self.open_chat(id);
        }
        if let Some(id) = dialog {
            self.open_chat(id);
            self.open_chat_info();
        }
    }

    fn chat_row(&self, ui: &mut egui::Ui, row: &ChatRow) -> egui::Response {
        let p = pal();
        let selected = self.selected.as_deref() == Some(row.chat.id.as_str());
        let height = 76.0;
        let (rect, response) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), height), Sense::click());
        if !ui.is_rect_visible(rect) {
            return response;
        }
        if selected || response.hovered() {
            ui.painter()
                .rect_filled(rect, CornerRadius::same(14), p.hover);
        }
        if response.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        let mut child = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(rect.shrink2(Vec2::new(14.0, 10.0)))
                .layout(Layout::left_to_right(Align::Center)),
        );
        let chat = &row.chat;
        self.avatar(
            &mut child,
            chat.other_user.as_deref().unwrap_or_default(),
            &chat.name,
            52.0,
            chat.is_group(),
        );
        child.add_space(6.0);
        child.vertical(|ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let right = 70.0;
                ui.allocate_ui_with_layout(
                    Vec2::new((ui.available_width() - right).max(40.0), 20.0),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(&chat.name).strong().size(16.0).color(p.text),
                            )
                            .truncate(),
                        );
                        if chat.muted == Some(true) {
                            ui.label(
                                theme::icon_text(icon::NOTIFICATIONS_OFF, 15.0).color(p.muted),
                            );
                        }
                        if chat.pinned == Some(true) {
                            ui.label(theme::icon_text(icon::PUSH_PIN, 15.0).color(p.muted));
                        }
                    },
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if let Some(m) = &chat.last_message {
                        let color = if chat.unread > 0 {
                            p.own_bubble
                        } else {
                            p.muted
                        };
                        ui.label(
                            RichText::new(list_time(&m.created_at))
                                .size(12.0)
                                .color(color),
                        );
                    }
                });
            });
            ui.horizontal(|ui| {
                let preview = if !chat.typing.is_empty() {
                    format!(
                        "{} …",
                        chat.typing
                            .iter()
                            .map(|u| u.name().to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                } else {
                    row.preview.clone()
                };
                let color = if chat.typing.is_empty() {
                    p.muted
                } else {
                    p.own_bubble
                };
                ui.allocate_ui_with_layout(
                    Vec2::new((ui.available_width() - 34.0).max(40.0), 20.0),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        ui.add(
                            egui::Label::new(RichText::new(preview).size(14.5).color(color))
                                .truncate(),
                        );
                    },
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if chat.unread > 0 {
                        theme::badge(ui, chat.unread);
                    }
                });
            });
        });
        response
    }

    fn user_row(
        &self,
        ui: &mut egui::Ui,
        user: &UserRef,
        sub: &str,
        stack: bool,
        add_buttons: impl FnOnce(&mut egui::Ui),
    ) -> egui::Response {
        let p = pal();
        let mut add_buttons = Some(add_buttons);
        let response = egui::Frame::new()
            .fill(p.raised)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(14))
            .inner_margin(Margin::symmetric(12, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    self.avatar(ui, &user.username, user.name(), 40.0, false);
                    ui.vertical(|ui| {
                        ui.label(RichText::new(user.name()).strong().color(p.text));
                        let sub = if sub.is_empty() {
                            user.status_text
                                .clone()
                                .filter(|s| !s.trim().is_empty())
                                .unwrap_or_else(|| format!("@{}", user.username))
                        } else {
                            sub.to_string()
                        };
                        ui.add(
                            egui::Label::new(RichText::new(sub).size(13.0).color(p.muted))
                                .truncate(),
                        );
                    });
                    if !stack {
                        if let Some(add) = add_buttons.take() {
                            ui.with_layout(Layout::right_to_left(Align::Center), add);
                        }
                    }
                });
                // Rows with text buttons (requests) put them below the name.
                if let Some(add) = add_buttons.take() {
                    ui.add_space(4.0);
                    ui.with_layout(Layout::right_to_left(Align::Center), add);
                }
            })
            .response;
        ui.add_space(6.0);
        response
    }

    fn friends_list(&mut self, ui: &mut egui::Ui) {
        let title = tf(
            "friends.title",
            &[("count", &self.social.friends.len().to_string())],
        );
        if self.list_header(ui, &title, Some((icon::PERSON_ADD, t("app.addFriend")))) {
            self.open_add_friend();
        }
        self.search_box(ui);
        let query = self.search.trim().to_lowercase();
        let mut cmds = Vec::new();
        let mut confirm = None;
        let mut profile = None;
        let friends = self.social.friends.clone();
        let outgoing = self.social.outgoing.clone();
        let blocked = self.social.blocked.clone();
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let matches = |u: &&UserRef| {
                    query.is_empty()
                        || u.username.to_lowercase().contains(&query)
                        || u.name().to_lowercase().contains(&query)
                };
                if friends.is_empty() {
                    ui.add_space(12.0);
                    theme::hint(ui, &t("friends.none"));
                    ui.add_space(8.0);
                    if theme::icon_text_button(ui, icon::LINK, &t("invite.menu")).clicked() {
                        cmds.push(Cmd::LoadInvite { renew: false });
                    }
                }
                for user in friends.iter().filter(matches) {
                    let response = self.user_row(ui, user, "", false, |ui| {
                        if theme::icon_button(ui, icon::PERSON_REMOVE, 18.0, &t("friends.remove"))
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
                        if theme::icon_button(ui, icon::CHAT, 18.0, &t("friends.message")).clicked()
                        {
                            cmds.push(Cmd::OpenDm(user.username.clone()));
                        }
                    });
                    if response.interact(Sense::click()).clicked() {
                        profile = Some(user.clone());
                    }
                }
                if !outgoing.is_empty() {
                    ui.add_space(10.0);
                    theme::section_title(ui, "", &t("friends.sent"));
                    for user in outgoing.iter().filter(matches) {
                        self.user_row(ui, user, &t("friends.waiting"), false, |ui| {
                            if theme::secondary_button(ui, &t("common.cancel")).clicked() {
                                cmds.push(Cmd::Friend {
                                    action: "cancel".into(),
                                    username: user.username.clone(),
                                });
                            }
                        });
                    }
                }
                if !blocked.is_empty() {
                    ui.add_space(10.0);
                    theme::section_title(ui, icon::BLOCK, &t("friends.blocked"));
                    theme::hint(ui, &t("friends.blockedHint"));
                    ui.add_space(4.0);
                    for user in blocked.iter().filter(matches) {
                        self.user_row(ui, user, "", false, |ui| {
                            if theme::secondary_button(ui, &t("friends.unblock")).clicked() {
                                cmds.push(Cmd::Friend {
                                    action: "unblock".into(),
                                    username: user.username.clone(),
                                });
                            }
                        });
                    }
                }
            });
        for cmd in cmds {
            self.send(cmd);
        }
        if let Some((text, button, cmd)) = confirm {
            self.ask(text, button, true, move |app| app.send(cmd));
        }
        if let Some(user) = profile {
            self.dialog = Some(Dialog::Profile(user));
        }
    }

    fn requests_list(&mut self, ui: &mut egui::Ui) {
        self.list_header(ui, &t("app.tabRequests"), None);
        let mut cmds = Vec::new();
        let mut confirm = None;
        let incoming = self.social.incoming.clone();
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if incoming.is_empty() {
                    ui.add_space(30.0);
                    ui.vertical_centered(|ui| {
                        ui.label(theme::icon_text(icon::PERSON_ADD, 40.0).color(pal().muted));
                        ui.label(RichText::new(t("requests.none")).strong());
                        theme::hint(ui, &t("requests.noneHint"));
                    });
                }
                for user in &incoming {
                    self.user_row(ui, user, &t("requests.wants"), true, |ui| {
                        if theme::icon_button(ui, icon::BLOCK, 18.0, &t("friends.blockShort"))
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
                        if theme::secondary_button(ui, &t("requests.decline")).clicked() {
                            cmds.push(Cmd::Friend {
                                action: "decline".into(),
                                username: user.username.clone(),
                            });
                        }
                        if theme::primary_button(ui, &t("requests.accept"), true).clicked() {
                            cmds.push(Cmd::Friend {
                                action: "accept".into(),
                                username: user.username.clone(),
                            });
                        }
                    });
                }
            });
        for cmd in cmds {
            self.send(cmd);
        }
        if let Some((text, button, cmd)) = confirm {
            self.ask(text, button, true, move |app| app.send(cmd));
        }
    }

    // ------------------------------------------------------- account menu

    fn account_menu(&mut self, ui: &mut egui::Ui) {
        let p = pal();
        let Some(me) = self.me.clone() else { return };
        let response = egui::Frame::new()
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::symmetric(6, 4))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    self.avatar(ui, &me.username, me.name(), 34.0, false);
                    ui.vertical(|ui| {
                        ui.label(RichText::new(me.name()).strong().color(p.text));
                        let sub = me
                            .status
                            .clone()
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| format!("@{}", me.username));
                        ui.add(
                            egui::Label::new(RichText::new(sub).size(12.5).color(p.muted))
                                .truncate(),
                        );
                    });
                });
            })
            .response
            .interact(Sense::click());
        if response.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        let mut action: Option<&str> = None;
        egui::Popup::menu(&response)
            .align(egui::RectAlign::TOP_START)
            .width(280.0)
            .show(|ui| {
                for (glyph, key, id) in [
                    (icon::LINK, "invite.menu", "invite"),
                    (icon::SETTINGS, "settings.title", "settings"),
                ] {
                    if theme::menu_item(ui, glyph, &t(key), None).clicked() {
                        action = Some(id);
                    }
                }
                ui.separator();
                for (glyph, key, id) in [
                    (icon::DISCORD, "menu.discord", "discord"),
                    (icon::HISTORY, "menu.changelog", "changelog"),
                    (icon::SHIELD, "menu.privacy", "privacy"),
                    (icon::CODE, "menu.github", "github"),
                ] {
                    if theme::menu_item(ui, glyph, &t(key), None).clicked() {
                        action = Some(id);
                    }
                }
                ui.separator();
                if theme::menu_item(ui, icon::LOGOUT, &t("menu.logout"), Some(p.danger)).clicked() {
                    action = Some("logout");
                }
            });
        match action {
            Some("invite") => self.send(Cmd::LoadInvite { renew: false }),
            Some("settings") => self.open_settings(),
            Some("discord") => platform::open_url(DISCORD),
            Some("changelog") => {
                platform::open_url(&format!("{}/changelog.html", self.settings.server))
            }
            Some("privacy") => {
                platform::open_url(&format!("{}/privacy.html", self.settings.server))
            }
            Some("github") => platform::open_url(GITHUB),
            Some("logout") => self.start_logout(),
            _ => {}
        }
    }

    /// Shows a confirmation; `action` runs when it is confirmed.
    pub(super) fn ask(
        &mut self,
        text: String,
        button: String,
        danger: bool,
        action: impl FnOnce(&mut SeresApp) + 'static,
    ) {
        self.confirm = Some(Confirm {
            text,
            button,
            danger,
            action: Box::new(action),
        });
    }
}
