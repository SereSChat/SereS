//! The open chat: header with call/search/menu, warnings, pinned bar, the
//! messages (bubbles with avatar, name and time like the website, polls,
//! locations, files) and the input bar.

use std::{
    collections::HashMap,
    sync::OnceLock,
    time::{Duration, Instant},
};

use eframe::egui::{
    self, Align, Color32, CornerRadius, Key, Layout, Margin, RichText, ScrollArea, Sense, Stroke,
    TextEdit, TextureHandle, Vec2,
};

use super::{
    find_urls, format_day, format_time,
    theme::{self, icon, pal},
    Action, Dialog, SeresApp,
};
use crate::{
    client::{content_preview, ShownKind, MESSAGE_LIMIT},
    i18n::{t, tf},
    models::{Content, FileRef},
    platform,
    worker::{Cmd, MsgRow},
};

const QUICK_REACTIONS: [&str; 6] = ["👍", "❤️", "😂", "😮", "😢", "🙏"];

/// The website's emoji picker categories (`src/frontend/emoji.ts`).
fn emoji_categories() -> &'static Vec<Vec<String>> {
    static CATEGORIES: OnceLock<Vec<Vec<String>>> = OnceLock::new();
    CATEGORIES.get_or_init(|| {
        include_str!("../../../../src/frontend/emoji.ts")
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("[\"") && l.contains("\", \""))
            .filter_map(|l| {
                let list = l.split("\", \"").nth(1)?.split('"').next()?;
                Some(list.split_whitespace().map(str::to_string).collect())
            })
            .collect()
    })
}

fn poll_parts(poll: &serde_json::Value) -> Option<(String, Vec<String>, bool)> {
    let question = poll["question"].as_str()?.to_string();
    let options: Vec<String> = poll["options"]
        .as_array()?
        .iter()
        .take(12)
        .map(|o| {
            o.as_str()
                .map(str::to_string)
                .unwrap_or_else(|| o.to_string())
        })
        .collect();
    if options.len() < 2 {
        return None;
    }
    Some((question, options, poll["multi"].as_bool().unwrap_or(false)))
}

/// How long "Send" is held down before "send later" opens.
const SEND_HOLD_SECONDS: f64 = 0.5;

impl SeresApp {
    pub(super) fn chat_area(&mut self, ui: &mut egui::Ui) {
        let p = pal();
        let Some(chat_id) = self.selected.clone() else {
            egui::CentralPanel::default()
                .frame(egui::Frame::new().fill(p.main))
                .show(ui, |ui| {
                    ui.centered_and_justified(|ui| {
                        ui.vertical_centered(|ui| {
                            ui.add_space(ui.available_height() * 0.35);
                            ui.label(theme::icon_text(icon::CHAT, 64.0).color(p.muted));
                            ui.label(RichText::new("SereS").size(26.0).strong().color(p.text));
                            ui.label(RichText::new(t("app.emptyState")).color(p.muted));
                        });
                    });
                });
            return;
        };
        self.chat_header(ui, &chat_id);
        egui::Panel::bottom("composer")
            .show_separator_line(false)
            .frame(egui::Frame::new().fill(p.main).inner_margin(Margin {
                left: 24,
                right: 24,
                top: 6,
                bottom: 16,
            }))
            .show(ui, |ui| self.composer(ui, &chat_id));
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(p.main)
                    .inner_margin(Margin::symmetric(24, 0)),
            )
            .show(ui, |ui| {
                self.chat_bars(ui);
                self.messages(ui, &chat_id);
            });
    }

    fn chat_header(&mut self, ui: &mut egui::Ui, chat_id: &str) {
        let p = pal();
        let summary = self
            .chats
            .iter()
            .find(|r| r.chat.id == chat_id)
            .map(|r| r.chat.clone());
        let opened = self
            .view
            .opened
            .as_ref()
            .map(|o| o.chat.clone())
            .or(summary);
        let title = opened.as_ref().map(|c| c.name.clone()).unwrap_or_default();
        let group = opened.as_ref().is_some_and(|c| c.is_group());
        let other = opened
            .as_ref()
            .and_then(|c| c.other_user.clone())
            .unwrap_or_default();
        let mut open_info = false;
        egui::Panel::top("chat-header")
            .show_separator_line(false)
            .frame(
                egui::Frame::new()
                    .fill(p.main)
                    .inner_margin(Margin::symmetric(24, 12)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if self.avatar(ui, &other, &title, 42.0, group).clicked() {
                        open_info = true;
                    }
                    ui.add_space(4.0);
                    let title_response = ui
                        .vertical(|ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&title).size(19.0).strong().color(p.text),
                                )
                                .truncate(),
                            );
                            let (sub, color) = self.chat_subtitle();
                            ui.label(RichText::new(sub).size(12.5).color(color));
                        })
                        .response
                        .interact(Sense::click());
                    if title_response.clicked() {
                        open_info = true;
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme::icon_button(ui, icon::MORE_VERT, 22.0, &t("app.chatInfo"))
                            .clicked()
                        {
                            open_info = true;
                        }
                        let searching = self.view.search.is_some();
                        if theme::icon_button_ex(
                            ui,
                            icon::SEARCH,
                            22.0,
                            t("search.open").trim(),
                            searching,
                            None,
                        )
                        .clicked()
                        {
                            self.view.search = if searching { None } else { Some(String::new()) };
                            self.view.search_index = 0;
                        }
                        // Green while a call runs in this chat that can be joined.
                        let running = self.calls_joinable.iter().any(|c| c.chat_id == chat_id)
                            || self
                                .call
                                .as_ref()
                                .is_some_and(|c| c.call.chat_id == chat_id);
                        if theme::icon_button_ex(
                            ui,
                            icon::CALL,
                            22.0,
                            &t("call.start"),
                            running,
                            None,
                        )
                        .clicked()
                        {
                            self.send(Cmd::CallStart(chat_id.to_string()));
                        }
                    });
                });
            });
        if open_info {
            self.open_chat_info();
        }
    }

    fn chat_subtitle(&self) -> (String, Color32) {
        let p = pal();
        if !self.view.typing.is_empty() {
            let names = self
                .view
                .typing
                .iter()
                .map(|u| u.name().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            return (format!("{names} …"), p.own_bubble);
        }
        let Some(opened) = &self.view.opened else {
            return (String::new(), p.muted);
        };
        let chat = &opened.chat;
        if chat.blocked == Some(true) {
            return (t("chat.blocked"), p.danger);
        }
        if chat.is_group() {
            return (
                tf(
                    "chat.groupSub",
                    &[("count", &chat.members.len().to_string())],
                )
                .trim()
                .to_string(),
                p.muted,
            );
        }
        match &chat.presence {
            Some(presence) if presence.online => (t("presence.online"), p.muted),
            Some(presence) => match &presence.last_seen {
                Some(seen) => (
                    tf(
                        "presence.lastSeen",
                        &[("day", &format_day(seen)), ("time", &format_time(seen))],
                    ),
                    p.muted,
                ),
                None => (t("chat.dmSub").trim().to_string(), p.muted),
            },
            None => (t("chat.dmSub").trim().to_string(), p.muted),
        }
    }

    /// Key warnings, search bar and pinned messages under the header.
    fn chat_bars(&mut self, ui: &mut egui::Ui) {
        let p = pal();
        if let Some(opened) = &self.view.opened {
            if !opened.changed.is_empty() {
                let names = opened
                    .changed
                    .iter()
                    .map(|m| m.name().to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                let changed = opened.changed.clone();
                let mut accept = false;
                egui::Frame::new()
                    .fill(p.danger.gamma_multiply(0.15))
                    .stroke(Stroke::new(1.0, p.danger.gamma_multiply(0.6)))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            ui.label(theme::icon_text(icon::WARNING, 20.0).color(p.danger));
                            ui.label(
                                RichText::new(tf("chat.keyChanged", &[("names", &names)]).trim())
                                    .color(p.text),
                            );
                        });
                        if theme::secondary_button(ui, &t("chat.acceptKey")).clicked() {
                            accept = true;
                        }
                    });
                if accept {
                    self.send(Cmd::AcceptKeys(changed));
                }
                ui.add_space(6.0);
            }
            if !opened.missing.is_empty() {
                let names = opened
                    .missing
                    .iter()
                    .map(|m| m.name().to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                ui.label(RichText::new(tf("chat.keyMissing", &[("names", &names)])).color(p.warn));
                ui.add_space(6.0);
            }
        }
        if self.view.search.is_some() {
            self.search_bar(ui);
        }
        let pins = self
            .view
            .opened
            .as_ref()
            .map(|o| o.chat.pins.clone())
            .unwrap_or_default();
        if let Some(first) = pins.first() {
            let preview = self
                .view
                .rows
                .iter()
                .find(|r| r.id == first.message_id)
                .map(|r| content_preview(&r.shown))
                .unwrap_or_default();
            let label = if pins.len() > 1 {
                tf("pins.count", &[("count", &pins.len().to_string())])
            } else {
                t("pins.one")
            };
            let response = egui::Frame::new()
                .fill(p.raised)
                .stroke(Stroke::new(1.0, p.border))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(theme::icon_text(icon::PUSH_PIN, 18.0).color(p.accent_soft));
                        ui.vertical(|ui| {
                            ui.label(RichText::new(label).strong().size(13.0).color(p.text));
                            ui.add(
                                egui::Label::new(RichText::new(preview).size(13.0).color(p.muted))
                                    .truncate(),
                            );
                        });
                    });
                })
                .response
                .interact(Sense::click());
            if response.clicked() {
                self.dialog = Some(Dialog::Pins);
            }
            ui.add_space(6.0);
        }
    }

    fn search_hits(&self) -> Vec<String> {
        let query = self
            .view
            .search
            .as_deref()
            .unwrap_or_default()
            .trim()
            .to_lowercase();
        if query.is_empty() {
            return Vec::new();
        }
        self.view
            .rows
            .iter()
            .filter(|r| {
                let mut text = r.shown.text.to_lowercase();
                if let Some(content) = &r.shown.content {
                    if let Some((q, options, _)) = content.poll.as_ref().and_then(poll_parts) {
                        text.push(' ');
                        text.push_str(&q.to_lowercase());
                        for o in options {
                            text.push(' ');
                            text.push_str(&o.to_lowercase());
                        }
                    }
                    if let Some(file) = &content.file {
                        text.push(' ');
                        text.push_str(&file.name.to_lowercase());
                    }
                }
                text.contains(&query)
            })
            .map(|r| r.id.clone())
            .collect()
    }

    fn search_bar(&mut self, ui: &mut egui::Ui) {
        let p = pal();
        let hits = self.search_hits();
        let mut close = false;
        let mut step: i32 = 0;
        egui::Frame::new()
            .fill(p.raised)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(theme::icon_text(icon::SEARCH, 20.0).color(p.muted));
                    let query = self.view.search.get_or_insert_with(String::new);
                    let response = ui.add(
                        TextEdit::singleline(query)
                            .frame(egui::Frame::NONE)
                            .hint_text(t("search.placeholder"))
                            .desired_width(ui.available_width() - 190.0),
                    );
                    if response.changed() {
                        self.view.search_index = 0;
                        step = 0;
                        if let Some(first) = self.search_hits().last() {
                            self.view.jump_to = Some(first.clone());
                        }
                    }
                    if response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                        step = 1;
                        response.request_focus();
                    }
                    if !self
                        .view
                        .search
                        .as_deref()
                        .unwrap_or_default()
                        .trim()
                        .is_empty()
                    {
                        let text = if hits.is_empty() {
                            t("search.none")
                        } else {
                            tf(
                                "search.count",
                                &[
                                    (
                                        "index",
                                        &(self.view.search_index + 1).min(hits.len()).to_string(),
                                    ),
                                    ("total", &hits.len().to_string()),
                                ],
                            )
                        };
                        ui.label(RichText::new(text).size(12.5).color(p.muted));
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme::icon_button(ui, icon::CLOSE, 18.0, &t("common.close")).clicked() {
                            close = true;
                        }
                        if theme::icon_button(ui, icon::ARROW_DOWN, 18.0, &t("search.newer"))
                            .clicked()
                        {
                            step = -1;
                        }
                        if ui
                            .add(egui::Button::new(theme::icon_text("\u{e316}", 18.0)).frame(false))
                            .on_hover_text(t("search.older"))
                            .clicked()
                        {
                            step = 1;
                        }
                    });
                });
            });
        if step != 0 && !hits.is_empty() {
            let len = hits.len();
            self.view.search_index = if step > 0 {
                (self.view.search_index + 1) % len
            } else {
                (self.view.search_index + len - 1) % len
            };
            // Index 0 = newest hit.
            self.view.jump_to = Some(hits[len - 1 - self.view.search_index].clone());
        }
        if close || ui.input(|i| i.key_pressed(Key::Escape)) {
            self.view.search = None;
        }
        ui.add_space(6.0);
    }

    // ------------------------------------------------------------ messages

    fn messages(&mut self, ui: &mut egui::Ui, chat_id: &str) {
        let p = pal();
        let mut load_older = false;
        let mut actions: Vec<Action> = Vec::new();
        let is_group = self.view.opened.as_ref().is_some_and(|o| o.chat.is_group());
        let stick = std::mem::take(&mut self.view.scroll_to_bottom);
        let jump = self.view.jump_to.take();
        let hits = self.search_hits();
        let current_hit = if hits.is_empty() {
            None
        } else {
            hits.get(hits.len() - 1 - self.view.search_index.min(hits.len() - 1))
                .cloned()
        };
        let my_id = self.me.as_ref().map(|m| m.id.clone()).unwrap_or_default();
        let my_name = self
            .me
            .as_ref()
            .map(|m| (m.username.clone(), m.name().to_string()));
        let pinned: Vec<String> = self
            .view
            .opened
            .as_ref()
            .map(|o| o.chat.pins.iter().map(|p| p.message_id.clone()).collect())
            .unwrap_or_default();
        let mut need_images = Vec::new();
        let rows = std::mem::take(&mut self.view.rows);
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show(ui, |ui| {
                ui.add_space(10.0);
                ui.vertical_centered(|ui| {
                    egui::Frame::new()
                        .fill(p.banner)
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(14, 8))
                        .show(ui, |ui| {
                            ui.set_max_width(520.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(t("chat.banner").trim())
                                        .size(12.5)
                                        .color(p.banner_text),
                                )
                                .wrap(),
                            );
                        });
                });
                ui.add_space(8.0);
                if self.view.more
                    && ui
                        .vertical_centered(|ui| theme::secondary_button(ui, &t("chat.loadOlder")))
                        .inner
                        .clicked()
                {
                    load_older = true;
                }
                let mut last_day = String::new();
                let max_width = (ui.available_width() * 0.68).max(260.0);
                for row in &rows {
                    let day = format_day(&row.created_at);
                    if day != last_day {
                        ui.add_space(8.0);
                        ui.vertical_centered(|ui| {
                            egui::Frame::new()
                                .fill(p.raised)
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::symmetric(10, 4))
                                .show(ui, |ui| {
                                    ui.label(RichText::new(&day).size(12.0).color(p.muted));
                                });
                        });
                        ui.add_space(8.0);
                        last_day = day;
                    }
                    if row.shown.kind == ShownKind::System {
                        ui.vertical_centered(|ui| {
                            ui.label(
                                RichText::new(&row.shown.text)
                                    .size(12.5)
                                    .italics()
                                    .color(p.muted),
                            );
                        });
                        ui.add_space(4.0);
                        continue;
                    }
                    let highlight = current_hit.as_deref() == Some(row.id.as_str());
                    let response = self.message_row(
                        ui,
                        row,
                        chat_id,
                        max_width,
                        is_group,
                        &my_id,
                        my_name.as_ref(),
                        highlight,
                        pinned.contains(&row.id),
                        &mut need_images,
                        &mut actions,
                    );
                    if jump.as_deref() == Some(row.id.as_str()) {
                        response.scroll_to_me(Some(Align::Center));
                    }
                    self.message_menu(
                        &response,
                        row,
                        chat_id,
                        pinned.contains(&row.id),
                        &mut actions,
                    );
                    ui.add_space(10.0);
                }
                ui.add_space(8.0);
                if stick {
                    ui.scroll_to_cursor(Some(Align::BOTTOM));
                }
            });
        self.view.rows = rows;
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

    #[allow(clippy::too_many_arguments)]
    fn message_row(
        &self,
        ui: &mut egui::Ui,
        row: &MsgRow,
        chat_id: &str,
        max_width: f32,
        is_group: bool,
        my_id: &str,
        me: Option<&(String, String)>,
        highlight: bool,
        pinned: bool,
        need_images: &mut Vec<FileRef>,
        actions: &mut Vec<Action>,
    ) -> egui::Response {
        let p = pal();
        let _ = is_group;
        let layout = if row.mine {
            Layout::right_to_left(Align::Min)
        } else {
            Layout::left_to_right(Align::Min)
        };
        let (username, name) = if row.mine {
            me.cloned().unwrap_or_default()
        } else {
            (row.sender_username.clone(), row.sender_name.clone())
        };
        ui.with_layout(layout, |ui| {
            self.avatar(ui, &username, &name, 38.0, false);
            ui.add_space(4.0);
            let inner_layout = if row.mine {
                Layout::top_down(Align::Max)
            } else {
                Layout::top_down(Align::Min)
            };
            ui.allocate_ui_with_layout(Vec2::new(max_width, 0.0), inner_layout, |ui| {
                // Name and time above the bubble, like the website.
                ui.horizontal(|ui| {
                    if row.mine {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(
                                RichText::new(format_time(&row.created_at))
                                    .size(11.5)
                                    .color(p.muted),
                            );
                            ui.label(
                                RichText::new(&row.sender_name)
                                    .strong()
                                    .size(14.5)
                                    .color(p.text),
                            );
                            if pinned {
                                ui.label(theme::icon_text(icon::PUSH_PIN, 13.0).color(p.muted));
                            }
                        });
                    } else {
                        ui.label(
                            RichText::new(&row.sender_name)
                                .strong()
                                .size(14.5)
                                .color(p.text),
                        );
                        ui.label(
                            RichText::new(format_time(&row.created_at))
                                .size(11.5)
                                .color(p.muted),
                        );
                        if pinned {
                            ui.label(theme::icon_text(icon::PUSH_PIN, 13.0).color(p.muted));
                        }
                    }
                });
                let (fill, text_color) = if row.mine {
                    (p.own_bubble, p.own_text)
                } else {
                    (p.bubble, p.bubble_text)
                };
                // The click area for the message menu lies below the bubble's
                // own widgets (poll options, links), so it does not take their clicks.
                let menu_id = egui::Id::unique(("bubble", &row.id));
                let before: Option<egui::Rect> = ui.ctx().data(|d| d.get_temp(menu_id));
                let below = before.map(|rect| ui.interact(rect, menu_id, Sense::click()));
                // Own bubbles sit on the right and must hug their content: the width
                // is known from the frame before.
                let known = before.map(|rect| rect.width());
                let width = if row.mine {
                    known.unwrap_or(max_width)
                } else {
                    max_width
                };
                let response = ui
                    .allocate_ui_with_layout(
                        Vec2::new(width, 0.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            if row.mine && known.is_none() {
                                ui.set_invisible();
                                ui.ctx().request_repaint();
                            }
                            egui::Frame::new()
                                .fill(fill)
                                .stroke(if highlight {
                                    Stroke::new(2.0, p.warn)
                                } else {
                                    Stroke::NONE
                                })
                                .corner_radius(CornerRadius::same(10))
                                .inner_margin(Margin::symmetric(12, 8))
                                .show(ui, |ui| {
                                    ui.set_max_width(max_width - 24.0);
                                    ui.with_layout(Layout::top_down(Align::Min), |ui| {
                                        ui.visuals_mut().override_text_color = Some(text_color);
                                        // Selectable text would take the right click meant for the menu.
                                        ui.style_mut().interaction.selectable_labels = false;
                                        self.bubble_content(
                                            ui,
                                            row,
                                            chat_id,
                                            my_id,
                                            text_color,
                                            need_images,
                                            actions,
                                        );
                                    });
                                })
                                .response
                        },
                    )
                    .inner;
                if !row.reactions.is_empty() {
                    ui.horizontal_wrapped(|ui| {
                        for (emoji, count, mine) in &row.reactions {
                            let text = if *count > 1 {
                                format!("{emoji} {count}")
                            } else {
                                emoji.clone()
                            };
                            let chip = ui.add(
                                egui::Button::new(RichText::new(text).size(13.0))
                                    .fill(if *mine {
                                        p.accent.gamma_multiply(0.45)
                                    } else {
                                        p.raised
                                    })
                                    .stroke(Stroke::new(1.0, p.border))
                                    .corner_radius(CornerRadius::same(12)),
                            );
                            if chip.clicked() {
                                let (chat, target, emoji) = (
                                    chat_id.to_string(),
                                    row.id.clone(),
                                    if *mine { String::new() } else { emoji.clone() },
                                );
                                actions.push(Box::new(move |app: &mut SeresApp| {
                                    app.send(Cmd::React {
                                        chat_id: chat,
                                        target,
                                        emoji,
                                    })
                                }));
                            }
                        }
                    });
                }
                ui.ctx().data_mut(|d| d.insert_temp(menu_id, response.rect));
                below.unwrap_or(response)
            })
            .inner
        })
        .inner
    }

    #[allow(clippy::too_many_arguments)]
    fn bubble_content(
        &self,
        ui: &mut egui::Ui,
        row: &MsgRow,
        chat_id: &str,
        my_id: &str,
        text_color: Color32,
        need_images: &mut Vec<FileRef>,
        actions: &mut Vec<Action>,
    ) {
        let soft = text_color.gamma_multiply(0.75);
        if let Some(content) = &row.shown.content {
            if content.forwarded == Some(true) {
                ui.horizontal(|ui| {
                    ui.label(theme::icon_text(icon::FORWARD, 14.0).color(soft));
                    ui.label(
                        RichText::new(t("msg.forwarded").trim())
                            .italics()
                            .size(12.5)
                            .color(soft),
                    );
                });
            }
            if let Some(reply) = &content.reply {
                egui::Frame::new()
                    .fill(Color32::from_black_alpha(40))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::symmetric(8, 5))
                    .show(ui, |ui| {
                        let name = self
                            .view
                            .rows
                            .iter()
                            .find(|r| r.id == reply.id)
                            .map(|r| r.sender_name.clone())
                            .unwrap_or_default();
                        if !name.is_empty() {
                            ui.label(RichText::new(name).strong().size(12.5));
                        }
                        ui.add(
                            egui::Label::new(RichText::new(&reply.preview).size(12.5).color(soft))
                                .truncate(),
                        );
                    });
            }
            if let Some(file) = &content.file {
                self.file_view(ui, file, chat_id, need_images, actions);
            }
            if let Some(poll) = &content.poll {
                self.poll_view(ui, row, poll, chat_id, my_id, actions);
            }
            if let Some(location) = &content.location {
                self.location_view(
                    ui,
                    row,
                    chat_id,
                    location,
                    content.live.as_ref(),
                    soft,
                    actions,
                );
            }
            if let Some(preview) = &content.preview {
                if self.settings.link_previews {
                    Self::preview_card(ui, &row.id, preview, &row.shown.text, soft);
                }
            }
        }
        match row.shown.kind {
            ShownKind::Deleted => {
                ui.label(RichText::new(&row.shown.text).italics().color(soft));
            }
            ShownKind::Error => {
                ui.label(RichText::new(format!("⚠ {}", row.shown.text.trim())).color(pal().warn));
            }
            ShownKind::Legacy => {
                ui.label(
                    RichText::new(format!("⚠ {}", t("msg.notEncrypted")))
                        .size(12.0)
                        .color(soft),
                );
                ui.add(egui::Label::new(&row.shown.text).selectable(false));
            }
            _ => {
                let poll_or_location = row
                    .shown
                    .content
                    .as_ref()
                    .is_some_and(|c| c.poll.is_some() || c.location.is_some());
                if !row.shown.text.is_empty() && !poll_or_location {
                    ui.add(
                        egui::Label::new(RichText::new(&row.shown.text).size(15.0))
                            .selectable(false)
                            .wrap(),
                    );
                    for url in find_urls(&row.shown.text) {
                        ui.hyperlink_to(RichText::new(&url).size(13.0).underline(), &url);
                    }
                }
            }
        }
        let mut meta = Vec::new();
        if row.edited {
            meta.push(t("msg.edited"));
        }
        if let Some(expires) = &row.expires_at {
            meta.push(tf(
                "disappear.expires",
                &[("time", &super::format_date_time(expires))],
            ));
        }
        if !meta.is_empty() || row.mine {
            // Only as wide as the bubble's content, so the bubble does not stretch.
            let width = ui.min_rect().width().max(40.0);
            ui.allocate_ui_with_layout(
                Vec2::new(width, 16.0),
                Layout::right_to_left(Align::Center),
                |ui| {
                    if row.mine {
                        let read = self.view.read_seq >= row.seq;
                        ui.label(
                            theme::icon_text(if read { icon::DONE_ALL } else { icon::CHECK }, 14.0)
                                .color(if read {
                                    Color32::from_rgb(0x53, 0xbd, 0xeb)
                                } else {
                                    soft
                                }),
                        );
                    }
                    if !meta.is_empty() {
                        ui.label(RichText::new(meta.join(" · ")).size(11.0).color(soft));
                    }
                },
            );
        }
    }

    /// A picture shown large over the whole window; a click beside it or Esc closes it.
    pub(super) fn lightbox_window(&mut self, ctx: &egui::Context) {
        let Some((file, chat_id)) = self.lightbox.clone() else {
            return;
        };
        let Some(texture) = self.images.get(&file.id).cloned() else {
            self.lightbox = None;
            return;
        };
        let screen = ctx.content_rect();
        let mut close = ctx.input(|i| i.key_pressed(Key::Escape));
        let mut save = false;
        egui::Area::new(egui::Id::unique("lightbox"))
            .order(egui::Order::Foreground)
            .fixed_pos(screen.min)
            .show(ctx, |ui| {
                let background = ui.allocate_rect(screen, Sense::click());
                ui.painter().rect_filled(
                    screen,
                    CornerRadius::ZERO,
                    Color32::from_black_alpha(225),
                );
                let room = screen.shrink2(Vec2::new(40.0, 64.0));
                let size = texture.resolution_vec2();
                let scale = (room.width() / size.x).min(room.height() / size.y).min(1.0);
                let rect = egui::Rect::from_center_size(room.center(), size * scale);
                egui::Image::new(&texture)
                    .corner_radius(6)
                    .paint_at(ui, rect);
                let on_picture =
                    ui.interact(rect, egui::Id::unique("lightbox-picture"), Sense::click());
                let bar = egui::Rect::from_min_size(
                    screen.min + Vec2::new(16.0, 12.0),
                    Vec2::new(screen.width() - 32.0, 40.0),
                );
                ui.scope_builder(egui::UiBuilder::new().max_rect(bar), |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&file.name).color(Color32::WHITE).size(15.0));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if theme::icon_button(ui, icon::CLOSE, 22.0, &t("common.close"))
                                .clicked()
                            {
                                close = true;
                            }
                            if theme::icon_button(ui, icon::DOWNLOAD, 22.0, &t("file.download"))
                                .clicked()
                            {
                                save = true;
                            }
                        });
                    });
                });
                if background.clicked() && !on_picture.hovered() && !save {
                    close = true;
                }
            });
        if save {
            if let Some(path) = rfd::FileDialog::new().set_file_name(&file.name).save_file() {
                self.send(Cmd::SaveFile {
                    chat_id,
                    file,
                    path,
                });
            }
        } else if close {
            self.lightbox = None;
        }
    }

    /// The card under a message with a link: site, title, description, picture.
    /// It only shows for a link that is really in the text and opens that link.
    fn preview_card(
        ui: &mut egui::Ui,
        message_id: &str,
        preview: &serde_json::Value,
        text: &str,
        soft: Color32,
    ) {
        let (Some(url), Some(title)) = (preview["url"].as_str(), preview["title"].as_str()) else {
            return;
        };
        let typed = crate::client::first_url(text);
        let Some(host) = crate::client::url_host(url) else {
            return;
        };
        if typed.as_deref() != Some(url) || title.trim().is_empty() {
            return;
        }
        let id = egui::Id::unique(("link-preview", message_id));
        let texture: Option<TextureHandle> = ui.ctx().data(|d| d.get_temp(id)).or_else(|| {
            let data = preview["image"].as_str()?.split_once(";base64,")?.1;
            use base64::Engine as _;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(data)
                .ok()?;
            let image = image::load_from_memory(&bytes)
                .ok()?
                .thumbnail(480, 480)
                .to_rgba8();
            let color = egui::ColorImage::from_rgba_unmultiplied(
                [image.width() as usize, image.height() as usize],
                image.as_raw(),
            );
            let texture = ui.ctx().load_texture(
                format!("preview-{message_id}"),
                color,
                egui::TextureOptions::LINEAR,
            );
            ui.ctx().data_mut(|d| d.insert_temp(id, texture.clone()));
            Some(texture)
        });
        let response = egui::Frame::new()
            .fill(Color32::from_black_alpha(40))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(10, 8))
            .show(ui, |ui| {
                ui.set_max_width(320.0);
                if let Some(texture) = &texture {
                    ui.add(
                        egui::Image::new(texture)
                            .max_size(Vec2::new(320.0, 180.0))
                            .corner_radius(6),
                    );
                }
                ui.label(RichText::new(host).size(11.5).color(soft));
                ui.label(RichText::new(title).strong().size(14.0));
                if let Some(description) = preview["description"]
                    .as_str()
                    .filter(|d| !d.trim().is_empty())
                {
                    ui.label(RichText::new(description).size(12.5).color(soft));
                }
            })
            .response
            .interact(Sense::click())
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        if response.clicked() {
            platform::open_url(url);
        }
    }

    fn file_view(
        &self,
        ui: &mut egui::Ui,
        file: &FileRef,
        chat_id: &str,
        need: &mut Vec<FileRef>,
        actions: &mut Vec<Action>,
    ) {
        let p = pal();
        if file.kind == "image" {
            match self.images.get(&file.id) {
                Some(texture) => {
                    let response = ui.add(
                        egui::Image::new(texture)
                            .max_size(Vec2::new(340.0, 340.0))
                            .corner_radius(8)
                            .sense(Sense::click()),
                    );
                    if response.clicked() {
                        let (file, chat) = (file.clone(), chat_id.to_string());
                        actions.push(Box::new(move |app: &mut SeresApp| {
                            app.lightbox = Some((file, chat))
                        }));
                    }
                }
                None => {
                    need.push(file.clone());
                    ui.spinner();
                }
            }
        }
        if file.kind == "voice" || file.kind == "audio" || file.mime.starts_with("audio/") {
            self.voice_view(ui, file, chat_id, actions);
            if file.kind == "voice" {
                return;
            }
        }
        egui::Frame::new()
            .fill(Color32::from_black_alpha(36))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(10, 8))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let glyph = match file.kind.as_str() {
                        "image" => icon::PHOTO,
                        "voice" | "audio" => icon::MIC,
                        _ => icon::DESCRIPTION,
                    };
                    ui.label(theme::icon_text(glyph, 26.0));
                    ui.vertical(|ui| {
                        let title = if file.kind == "voice" {
                            content_preview(&crate::client::Shown {
                                kind: ShownKind::Text,
                                text: String::new(),
                                content: Some(Content {
                                    file: Some(file.clone()),
                                    ..Default::default()
                                }),
                            })
                        } else {
                            file.name.clone()
                        };
                        ui.add(
                            egui::Label::new(RichText::new(title).strong().size(14.0)).truncate(),
                        );
                        let size = if file.size > 1024 * 1024 {
                            format!("{:.1} MB", file.size as f64 / 1048576.0)
                        } else {
                            format!("{} KB", (file.size / 1024).max(1))
                        };
                        ui.label(RichText::new(size).size(12.0));
                    });
                    let button = ui
                        .add(
                            egui::Button::new(theme::icon_text(icon::DOWNLOAD, 20.0))
                                .fill(p.control.gamma_multiply(0.6))
                                .corner_radius(8),
                        )
                        .on_hover_text(t("file.download"));
                    if button.clicked() {
                        let file = file.clone();
                        let chat = chat_id.to_string();
                        actions.push(Box::new(move |app: &mut SeresApp| {
                            if let Some(path) =
                                rfd::FileDialog::new().set_file_name(&file.name).save_file()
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
            });
    }

    /// A voice message or sound file: play/pause, a bar to jump, the time.
    fn voice_view(
        &self,
        ui: &mut egui::Ui,
        file: &FileRef,
        chat_id: &str,
        actions: &mut Vec<Action>,
    ) {
        let active = self
            .player
            .as_ref()
            .filter(|(id, _)| *id == file.id)
            .map(|(_, p)| p);
        let playing = active.is_some_and(|p| p.playing());
        let (position, length) = match active {
            Some(player) => player.progress(),
            None => (
                0.0,
                self.voices
                    .get(&file.id)
                    .map(|p| p.seconds())
                    .or(file.duration)
                    .unwrap_or(0.0),
            ),
        };
        let loading = self.voice_loading.contains(&file.id);
        ui.horizontal(|ui| {
            let color = ui.visuals().override_text_color.unwrap_or(Color32::WHITE);
            let (rect, button) = ui.allocate_exact_size(Vec2::splat(36.0), Sense::click());
            ui.painter().circle_filled(
                rect.center(),
                18.0,
                Color32::from_black_alpha(if button.hovered() { 80 } else { 50 }),
            );
            if loading {
                egui::Spinner::new()
                    .size(18.0)
                    .paint_at(ui, rect.shrink(9.0));
            } else {
                let glyph = if playing { icon::PAUSE } else { icon::PLAY };
                ui.painter().text(
                    rect.center(),
                    egui::Align2::CENTER_CENTER,
                    glyph,
                    theme::icon_font(24.0),
                    color,
                );
            }
            if file.kind == "voice" {
                ui.label(theme::icon_text(icon::MIC, 16.0));
            }
            // The bar: a click jumps to that place.
            let (bar, seek) =
                ui.allocate_exact_size(Vec2::new(170.0, 22.0), Sense::click_and_drag());
            let line = egui::Rect::from_center_size(bar.center(), Vec2::new(bar.width(), 4.0));
            ui.painter()
                .rect_filled(line, CornerRadius::same(2), Color32::from_black_alpha(70));
            let part = if length > 0.0 {
                (position / length).clamp(0.0, 1.0) as f32
            } else {
                0.0
            };
            let mut done = line;
            done.set_width(line.width() * part);
            ui.painter().rect_filled(done, CornerRadius::same(2), color);
            ui.painter()
                .circle_filled(egui::pos2(done.right(), line.center().y), 6.0, color);
            let shown = if active.is_some() { position } else { length };
            ui.label(RichText::new(crate::client::call_length(shown.round() as i64)).size(12.5));

            let file_c = file.clone();
            let chat = chat_id.to_string();
            let ctx = ui.ctx().clone();
            let jump = seek
                .interact_pointer_pos()
                .filter(|_| seek.clicked() || seek.dragged())
                .map(|pos| f64::from(((pos.x - bar.left()) / bar.width()).clamp(0.0, 1.0)));
            if button
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .clicked()
                && !loading
            {
                actions.push(Box::new(move |app: &mut SeresApp| match &app.player {
                    Some((id, player)) if *id == file_c.id && !player.finished() => player.toggle(),
                    _ if app.voices.contains_key(&file_c.id) => app.play_voice(&ctx, &file_c.id),
                    _ => {
                        app.voice_loading.insert(file_c.id.clone());
                        app.send(Cmd::LoadVoice {
                            chat_id: chat,
                            file: file_c,
                        });
                    }
                }));
            } else if let Some(part) = jump {
                let id = file.id.clone();
                actions.push(Box::new(move |app: &mut SeresApp| {
                    if let Some((_, player)) =
                        app.player.as_ref().filter(|(playing, _)| *playing == id)
                    {
                        player.seek(part);
                    }
                }));
            }
        });
    }

    fn poll_view(
        &self,
        ui: &mut egui::Ui,
        row: &MsgRow,
        poll: &serde_json::Value,
        chat_id: &str,
        my_id: &str,
        actions: &mut Vec<Action>,
    ) {
        let Some((question, options, multi)) = poll_parts(poll) else {
            return;
        };
        let mut counts = vec![0usize; options.len()];
        let mut voters = 0;
        let mut mine: Vec<i64> = Vec::new();
        for (sender, choices) in &row.votes {
            let mut valid: Vec<i64> = choices
                .iter()
                .copied()
                .filter(|n| *n >= 0 && (*n as usize) < options.len())
                .collect();
            valid.sort_unstable();
            valid.dedup();
            if !multi {
                valid.truncate(1);
            }
            if valid.is_empty() {
                continue;
            }
            voters += 1;
            for n in &valid {
                counts[*n as usize] += 1;
            }
            if sender == my_id {
                mine = valid;
            }
        }
        ui.label(RichText::new(question).strong().size(15.5));
        ui.label(
            RichText::new(t(if multi { "poll.multi" } else { "poll.single" }))
                .size(12.0)
                .color(
                    ui.visuals()
                        .override_text_color
                        .unwrap_or_default()
                        .gamma_multiply(0.75),
                ),
        );
        ui.add_space(2.0);
        for (index, option) in options.iter().enumerate() {
            let chosen = mine.contains(&(index as i64));
            let share = if voters > 0 {
                counts[index] as f32 / voters as f32
            } else {
                0.0
            };
            let width = ui.available_width().clamp(220.0, 360.0);
            let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 34.0), Sense::click());
            let painter = ui.painter();
            painter.rect_filled(rect, CornerRadius::same(8), Color32::from_black_alpha(40));
            let mut bar = rect;
            bar.set_width(rect.width() * share);
            painter.rect_filled(bar, CornerRadius::same(8), Color32::from_white_alpha(38));
            if response.hovered() {
                painter.rect_stroke(
                    rect,
                    CornerRadius::same(8),
                    Stroke::new(1.0, Color32::from_white_alpha(90)),
                    egui::StrokeKind::Inside,
                );
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            let color = ui.visuals().override_text_color.unwrap_or(Color32::WHITE);
            let glyph = match (multi, chosen) {
                (true, true) => icon::CHECK_BOX,
                (true, false) => icon::CHECK_BOX_OFF,
                (false, true) => icon::RADIO_ON,
                (false, false) => icon::RADIO_OFF,
            };
            painter.text(
                rect.left_center() + Vec2::new(10.0, 0.0),
                egui::Align2::LEFT_CENTER,
                glyph,
                theme::icon_font(18.0),
                color,
            );
            painter.text(
                rect.left_center() + Vec2::new(36.0, 0.0),
                egui::Align2::LEFT_CENTER,
                option,
                egui::FontId::proportional(14.0),
                color,
            );
            painter.text(
                rect.right_center() - Vec2::new(10.0, 0.0),
                egui::Align2::RIGHT_CENTER,
                counts[index].to_string(),
                egui::FontId::proportional(13.0),
                color,
            );
            if response.clicked() {
                let mut choices = mine.clone();
                let n = index as i64;
                if multi {
                    if let Some(pos) = choices.iter().position(|c| *c == n) {
                        choices.remove(pos);
                    } else {
                        choices.push(n);
                    }
                } else if chosen {
                    choices.clear();
                } else {
                    choices = vec![n];
                }
                let (chat, target) = (chat_id.to_string(), row.id.clone());
                actions.push(Box::new(move |app: &mut SeresApp| {
                    app.send(Cmd::SendContent {
                        chat_id: chat,
                        content: Content {
                            kind: Some("vote".into()),
                            target: Some(target),
                            choices: Some(choices),
                            ..Default::default()
                        },
                    })
                }));
            }
            ui.add_space(2.0);
        }
        let total = if voters == 1 {
            t("poll.votesOne")
        } else {
            tf("poll.votes", &[("count", &voters.to_string())])
        };
        ui.label(RichText::new(total).size(12.0));
    }

    /// A location: a small map of OpenStreetMap tiles with a pin, and for a
    /// live location until when it runs and its latest position.
    #[allow(clippy::too_many_arguments)]
    fn location_view(
        &self,
        ui: &mut egui::Ui,
        row: &MsgRow,
        chat_id: &str,
        location: &serde_json::Value,
        live: Option<&serde_json::Value>,
        soft: Color32,
        actions: &mut Vec<Action>,
    ) {
        let (Some(mut lat), Some(mut lng)) = (location["lat"].as_f64(), location["lng"].as_f64())
        else {
            return;
        };
        if lat.abs() > 85.05 || lng.abs() > 180.0 {
            return;
        }
        let mut acc = location["acc"].as_f64();
        let mut updated = None;
        let mut stopped = false;
        if let Some((new_lat, new_lng, new_acc, stop, at)) = &row.live_update {
            (lat, lng, acc, stopped) = (*new_lat, *new_lng, *new_acc, *stop);
            updated = Some(at.clone());
        }
        let until = live.and_then(|l| l["until"].as_str());
        let running = until
            .and_then(crate::client::parse_time)
            .is_some_and(|u| u > chrono::Utc::now())
            && !stopped;
        let osm =
            format!("https://www.openstreetmap.org/?mlat={lat}&mlon={lng}#map=17/{lat}/{lng}");

        // The map.
        const ZOOM: u8 = 16;
        let size = Vec2::new(260.0, 150.0);
        let (rect, map) = ui.allocate_exact_size(size, Sense::click());
        let scale = 256.0 * f64::from(1u32 << ZOOM);
        let px = (lng + 180.0) / 360.0 * scale;
        let sin = lat.to_radians().sin();
        let py = (0.5 - ((1.0 + sin) / (1.0 - sin)).ln() / (4.0 * std::f64::consts::PI)) * scale;
        let (left, top) = (px - f64::from(size.x) / 2.0, py - f64::from(size.y) / 2.0);
        let painter = ui.painter().with_clip_rect(rect.intersect(ui.clip_rect()));
        painter.rect_filled(rect, CornerRadius::same(8), Color32::from_black_alpha(50));
        let max = 1i64 << ZOOM;
        for tx in
            (left / 256.0).floor() as i64..=((left + f64::from(size.x)) / 256.0).floor() as i64
        {
            for ty in
                (top / 256.0).floor() as i64..=((top + f64::from(size.y)) / 256.0).floor() as i64
            {
                if ty < 0 || ty >= max {
                    continue;
                }
                let x = tx.rem_euclid(max) as u32;
                let key = format!("tile-{ZOOM}-{x}-{ty}");
                match self.images.get(&key) {
                    Some(texture) => {
                        let min = rect.min
                            + Vec2::new(
                                (tx as f64 * 256.0 - left) as f32,
                                (ty as f64 * 256.0 - top) as f32,
                            );
                        painter.image(
                            texture.id(),
                            egui::Rect::from_min_size(min, Vec2::splat(256.0)),
                            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                            Color32::WHITE,
                        );
                    }
                    None => {
                        let y = ty as u32;
                        actions.push(Box::new(move |app: &mut SeresApp| {
                            if app.requested_images.insert(key) {
                                app.send(Cmd::LoadTile(ZOOM, x, y));
                            }
                        }));
                    }
                }
            }
        }
        painter.text(
            rect.center(),
            egui::Align2::CENTER_BOTTOM,
            icon::LOCATION_ON,
            theme::icon_font(34.0),
            Color32::from_rgb(0xe5, 0x39, 0x35),
        );
        painter.text(
            rect.right_bottom() - Vec2::new(4.0, 2.0),
            egui::Align2::RIGHT_BOTTOM,
            "© OpenStreetMap",
            egui::FontId::proportional(10.0),
            Color32::from_black_alpha(200),
        );
        if map
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .clicked()
        {
            platform::open_url(&osm);
        }

        let title = match (until, running) {
            (Some(until), true) => tf("location.liveUntil", &[("time", &format_time(until))]),
            (Some(_), false) => t("location.liveEnded"),
            (None, _) => t("location.title"),
        };
        ui.horizontal(|ui| {
            ui.label(theme::icon_text(
                if until.is_some() {
                    icon::SHARE_LOCATION
                } else {
                    icon::LOCATION_ON
                },
                18.0,
            ));
            ui.label(RichText::new(title).strong());
        });
        let mut details = Vec::new();
        if let Some(acc) = acc {
            details.push(tf("location.accuracy", &[("meters", &format!("{acc:.0}"))]));
        }
        if let Some(at) = updated.filter(|_| until.is_some()) {
            details.push(tf("location.updated", &[("time", &format_time(&at))]));
        }
        if !details.is_empty() {
            ui.label(RichText::new(details.join(" · ")).size(12.0).color(soft));
        }
        ui.horizontal(|ui| {
            for (label, url) in [
                ("OpenStreetMap", osm.clone()),
                (
                    "Google Maps",
                    format!("https://www.google.com/maps/search/?api=1&query={lat},{lng}"),
                ),
            ] {
                if ui
                    .add(
                        egui::Button::new(RichText::new(label).size(13.0))
                            .fill(Color32::from_black_alpha(40))
                            .corner_radius(8),
                    )
                    .clicked()
                {
                    platform::open_url(&url);
                }
            }
        });
        if running && row.mine {
            if self.live_shares.contains(&row.id) {
                if ui
                    .add(
                        egui::Button::new(RichText::new(t("location.stop")).size(13.0))
                            .fill(Color32::from_black_alpha(40))
                            .corner_radius(8),
                    )
                    .clicked()
                {
                    let (chat_id, message_id) = (chat_id.to_string(), row.id.clone());
                    actions.push(Box::new(move |app: &mut SeresApp| {
                        app.send(Cmd::StopLive {
                            chat_id,
                            message_id,
                        })
                    }));
                }
            } else {
                ui.label(
                    RichText::new(t("native.liveOtherDevice"))
                        .size(12.0)
                        .color(soft),
                );
            }
        }
    }

    fn message_menu(
        &self,
        response: &egui::Response,
        row: &MsgRow,
        chat_id: &str,
        pinned: bool,
        actions: &mut Vec<Action>,
    ) {
        let p = pal();
        let row_c = row.clone();
        let chat = chat_id.to_string();
        response.context_menu(|ui| {
            ui.set_min_width(230.0);
            ui.set_max_width(260.0);
            let deleted = matches!(row_c.shown.kind, ShownKind::Deleted | ShownKind::Error);
            if !deleted {
                ui.horizontal(|ui| {
                    for emoji in QUICK_REACTIONS {
                        if ui
                            .add(egui::Button::new(RichText::new(emoji).size(20.0)).frame(false))
                            .clicked()
                        {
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
                ui.separator();
                if theme::menu_item(ui, icon::REPLY, &t("msg.menuReply"), None).clicked() {
                    let r = row_c.clone();
                    actions.push(Box::new(move |app: &mut SeresApp| {
                        app.view.reply_to = Some(r)
                    }));
                    ui.close();
                }
                if row_c.shown.content.is_some()
                    && theme::menu_item(ui, icon::FORWARD, &t("msg.menuForward"), None).clicked()
                {
                    let r = row_c.clone();
                    actions.push(Box::new(move |app: &mut SeresApp| app.open_forward(&r)));
                    ui.close();
                }
                if !row_c.shown.text.is_empty()
                    && theme::menu_item(ui, icon::COPY, &t("msg.menuCopy"), None).clicked()
                {
                    ui.ctx().copy_text(row_c.shown.text.clone());
                    let text = t("msg.copied");
                    actions.push(Box::new(move |app: &mut SeresApp| app.toast(text)));
                    ui.close();
                }
                let label = t(if pinned {
                    "msg.menuUnpin"
                } else {
                    "msg.menuPin"
                });
                if theme::menu_item(ui, icon::PUSH_PIN, &label, None).clicked() {
                    let (chat, id) = (chat.clone(), row_c.id.clone());
                    actions.push(Box::new(move |app: &mut SeresApp| {
                        app.send(Cmd::ChatPost {
                            chat_id: chat,
                            what: "pins".into(),
                            body: serde_json::json!({ "message_id": id, "pinned": !pinned }),
                            done: Some(if pinned {
                                "pins.unpinned".into()
                            } else {
                                "pins.pinned".into()
                            }),
                        })
                    }));
                    ui.close();
                }
                if row_c.mine
                    && row_c.shown.kind == ShownKind::Text
                    && row_c.shown.content.as_ref().is_some_and(|c| {
                        c.file.is_none() && c.poll.is_none() && c.location.is_none()
                    })
                    && theme::menu_item(ui, icon::EDIT, &t("msg.menuEdit"), None).clicked()
                {
                    let (id, text) = (row_c.id.clone(), row_c.shown.text.clone());
                    actions.push(Box::new(move |app: &mut SeresApp| {
                        app.view.editing = Some(id);
                        app.view.composer = text;
                    }));
                    ui.close();
                }
                if row_c.mine
                    && theme::menu_item(ui, icon::INFO, &t("msg.menuInfo").replace('ℹ', ""), None)
                        .clicked()
                {
                    let r = row_c.clone();
                    actions.push(Box::new(move |app: &mut SeresApp| {
                        app.dialog = Some(Dialog::MessageInfo(Box::new(r)))
                    }));
                    ui.close();
                }
                if !row_c.mine
                    && theme::menu_item(ui, icon::FLAG, &t("report.menu"), None).clicked()
                {
                    let r = row_c.clone();
                    let chat = chat.clone();
                    actions.push(Box::new(move |app: &mut SeresApp| {
                        app.open_report_message(&chat, &r)
                    }));
                    ui.close();
                }
            }
            if row_c.mine
                && row_c.shown.kind != ShownKind::Deleted
                && theme::menu_item(ui, icon::DELETE, &t("msg.menuDelete"), Some(p.danger))
                    .clicked()
            {
                let (chat, id) = (chat.clone(), row_c.id.clone());
                actions.push(Box::new(move |app: &mut SeresApp| {
                    app.ask(
                        t("msg.deleteConfirm"),
                        t("msg.deleteTitle"),
                        true,
                        move |app| {
                            app.send(Cmd::Delete {
                                chat_id: chat,
                                message_id: id,
                            })
                        },
                    )
                }));
                ui.close();
            }
        });
    }

    // ------------------------------------------------------------- composer

    fn composer(&mut self, ui: &mut egui::Ui, chat_id: &str) {
        let p = pal();
        let blocked = self
            .view
            .opened
            .as_ref()
            .is_some_and(|o| o.chat.blocked == Some(true));
        if blocked {
            ui.vertical_centered(|ui| {
                ui.label(RichText::new(t("chat.blocked")).color(p.muted));
            });
            return;
        }
        // Bars above the input: reply, edit, scheduled messages, error.
        if let Some(reply) = &self.view.reply_to {
            let mut cancel = false;
            Self::input_bar(
                ui,
                icon::REPLY,
                &reply.sender_name,
                &content_preview(&reply.shown),
                &mut cancel,
            );
            if cancel {
                self.view.reply_to = None;
            }
        }
        if self.view.editing.is_some() {
            let mut cancel = false;
            Self::input_bar(ui, icon::EDIT, t("msg.editing").trim(), "", &mut cancel);
            if cancel {
                self.view.editing = None;
                self.view.composer.clear();
            }
        }
        if !self.view.scheduled.is_empty() {
            let count = self.view.scheduled.len();
            let text = if count == 1 {
                t("schedule.barOne")
            } else {
                tf("schedule.bar", &[("count", &count.to_string())])
            };
            if theme::icon_text_button(ui, icon::SCHEDULE_SEND, &text).clicked() {
                self.dialog = Some(Dialog::ScheduledList);
            }
            ui.add_space(4.0);
        }
        if !self.view.error.is_empty() {
            theme::warning(ui, &self.view.error.clone());
        }
        if self.view.emoji_open {
            self.emoji_picker(ui);
        }
        // In groups, "@na" suggests members; a click or Tab inserts the username.
        let mentions: Vec<(String, String)> =
            match (&self.view.opened, mention_query(&self.view.composer)) {
                (Some(opened), Some(query)) if opened.chat.is_group() => {
                    let me = self.me.as_ref().map(|m| m.id.clone()).unwrap_or_default();
                    opened
                        .chat
                        .members
                        .iter()
                        .filter(|m| m.id != me)
                        .filter(|m| {
                            m.username.to_lowercase().starts_with(&query)
                                || m.display_name
                                    .as_deref()
                                    .unwrap_or_default()
                                    .to_lowercase()
                                    .starts_with(&query)
                        })
                        .take(6)
                        .map(|m| {
                            (
                                m.username.clone(),
                                m.display_name.clone().unwrap_or_else(|| m.username.clone()),
                            )
                        })
                        .collect()
                }
                _ => Vec::new(),
            };
        let mut mention = None;
        if !mentions.is_empty() {
            theme::card(ui, |ui| {
                for (username, name) in &mentions {
                    ui.horizontal(|ui| {
                        self.avatar(ui, username, name, 26.0, false);
                        let label = format!("{name}  @{username}");
                        if ui
                            .add(egui::Button::new(RichText::new(label).size(14.0)).frame(false))
                            .clicked()
                        {
                            mention = Some(username.clone());
                        }
                    });
                }
            });
            if ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, Key::Tab)) {
                mention = Some(mentions[0].0.clone());
            }
        }
        if let Some(username) = mention {
            insert_mention(&mut self.view.composer, &username);
        }
        if self.recorder.is_some() {
            self.recording_bar(ui, chat_id);
            return;
        }
        let mut send_now = false;
        let mut attach = false;
        egui::Frame::new()
            .fill(p.control)
            .corner_radius(CornerRadius::same(18))
            .inner_margin(Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if theme::icon_button_ex(
                        ui,
                        icon::MOOD,
                        22.0,
                        &t("emoji.title"),
                        self.view.emoji_open,
                        None,
                    )
                    .clicked()
                    {
                        self.view.emoji_open = !self.view.emoji_open;
                    }
                    let attach_button =
                        theme::icon_button(ui, icon::ATTACH, 22.0, &t("file.attach"));
                    egui::Popup::menu(&attach_button)
                        .align(egui::RectAlign::TOP_START)
                        .width(240.0)
                        .show(|ui| {
                            if theme::menu_item(ui, icon::ATTACH, &t("attach.file"), None).clicked()
                            {
                                attach = true;
                            }
                            if theme::menu_item(ui, icon::PIN_DROP, &t("location.title"), None)
                                .clicked()
                            {
                                self.dialog = Some(Dialog::Location {
                                    busy: false,
                                    error: String::new(),
                                });
                            }
                            if theme::menu_item(ui, icon::BALLOT, &t("poll.button"), None).clicked()
                            {
                                self.open_poll();
                            }
                        });
                    if theme::icon_button(ui, icon::BALLOT, 22.0, &t("poll.button")).clicked() {
                        self.open_poll();
                    }
                    let has_text = !self.view.composer.trim().is_empty();
                    let right = if has_text { 100.0 } else { 52.0 };
                    let width = (ui.available_width() - right).max(80.0);
                    let response = ui.add(
                        TextEdit::multiline(&mut self.view.composer)
                            .frame(egui::Frame::NONE)
                            .hint_text(RichText::new(t("chat.placeholder")).color(p.muted))
                            .desired_rows(1)
                            .desired_width(width)
                            .lock_focus(true)
                            .return_key(None)
                            .margin(Margin::symmetric(6, 8)),
                    );
                    if response.has_focus() {
                        let enter = ui.input(|i| i.key_pressed(Key::Enter) && !i.modifiers.shift);
                        if enter {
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
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let (glyph, hint) = if has_text {
                            (icon::SEND, t("chat.send"))
                        } else {
                            (icon::MIC, t("voice.record"))
                        };
                        let (rect, button) =
                            ui.allocate_exact_size(Vec2::splat(40.0), Sense::click());
                        ui.painter().circle_filled(
                            rect.center(),
                            20.0,
                            if button.hovered() {
                                p.own_bubble.gamma_multiply(0.85)
                            } else {
                                p.own_bubble
                            },
                        );
                        ui.painter().text(
                            rect.center(),
                            egui::Align2::CENTER_CENTER,
                            glyph,
                            theme::icon_font(22.0),
                            Color32::WHITE,
                        );
                        let button = button.on_hover_text(hint);
                        // Holding "Send" (or right-clicking it) opens "send
                        // later" with the date and time picker.
                        let can_schedule = has_text && self.view.editing.is_none();
                        if ui.input(|i| i.pointer.any_pressed()) {
                            self.send_held = false;
                        }
                        let held = can_schedule
                            && button.is_pointer_button_down_on()
                            && ui.input(|i| {
                                i.pointer
                                    .press_start_time()
                                    .is_some_and(|start| i.time - start >= SEND_HOLD_SECONDS)
                            });
                        if button.is_pointer_button_down_on() && !self.send_held {
                            ui.ctx().request_repaint_after(Duration::from_millis(50));
                        }
                        if held && !self.send_held {
                            self.send_held = true;
                            self.open_schedule();
                        }
                        if can_schedule && (button.secondary_clicked() || button.long_touched()) {
                            self.send_held = true;
                            self.open_schedule();
                        }
                        let released = ui.input(|i| !i.pointer.any_down());
                        let swallow = self.send_held;
                        if released {
                            self.send_held = false;
                        }
                        if button.clicked() && !swallow {
                            if has_text {
                                send_now = true;
                            } else {
                                match crate::audio::Recorder::start() {
                                    Ok(recorder) => self.recorder = Some(recorder),
                                    Err(e) => self.toast(e),
                                }
                            }
                        }
                        if has_text
                            && self.view.editing.is_none()
                            && theme::icon_button(
                                ui,
                                icon::SCHEDULE_SEND,
                                22.0,
                                &t("schedule.button"),
                            )
                            .clicked()
                        {
                            self.open_schedule();
                        }
                    });
                });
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
            self.send_composer(chat_id);
        }
    }

    /// Shown instead of the text field while a voice message is recorded:
    /// throw away on the left, time and level, send on the right.
    fn recording_bar(&mut self, ui: &mut egui::Ui, chat_id: &str) {
        let p = pal();
        let Some(recorder) = &self.recorder else {
            return;
        };
        let seconds = recorder.seconds();
        let level = recorder.level();
        let mut cancel = ui.input(|i| i.key_pressed(Key::Escape));
        let mut send = seconds >= crate::audio::MAX_RECORDING_SECONDS;
        egui::Frame::new()
            .fill(p.control)
            .corner_radius(CornerRadius::same(18))
            .inner_margin(Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if theme::icon_button(ui, icon::DELETE, 22.0, &t("common.cancel")).clicked() {
                        cancel = true;
                    }
                    let blink = (ui.input(|i| i.time) * 2.0).sin() > 0.0;
                    let (dot, _) = ui.allocate_exact_size(Vec2::splat(14.0), Sense::hover());
                    ui.painter().circle_filled(
                        dot.center(),
                        6.0,
                        if blink {
                            p.danger
                        } else {
                            p.danger.gamma_multiply(0.4)
                        },
                    );
                    ui.label(RichText::new(t("voice.recording").trim()).color(p.text));
                    ui.label(
                        RichText::new(crate::client::call_length(seconds as i64))
                            .strong()
                            .color(p.text),
                    );
                    let (meter, _) = ui.allocate_exact_size(Vec2::new(120.0, 8.0), Sense::hover());
                    ui.painter()
                        .rect_filled(meter, CornerRadius::same(4), p.raised);
                    let mut loud = meter;
                    loud.set_width(meter.width() * level.sqrt());
                    ui.painter()
                        .rect_filled(loud, CornerRadius::same(4), p.own_bubble);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let (rect, button) =
                            ui.allocate_exact_size(Vec2::splat(40.0), Sense::click());
                        ui.painter().circle_filled(
                            rect.center(),
                            20.0,
                            if button.hovered() {
                                p.own_bubble.gamma_multiply(0.85)
                            } else {
                                p.own_bubble
                            },
                        );
                        ui.painter().text(
                            rect.center(),
                            egui::Align2::CENTER_CENTER,
                            icon::SEND,
                            theme::icon_font(22.0),
                            Color32::WHITE,
                        );
                        if button.on_hover_text(t("chat.send")).clicked() {
                            send = true;
                        }
                    });
                });
            });
        ui.ctx().request_repaint_after(Duration::from_millis(100));
        if cancel {
            self.recorder = None;
        } else if send {
            if let Some(recorder) = self.recorder.take() {
                let (wav, seconds) = recorder.finish();
                if seconds >= crate::audio::MIN_RECORDING_SECONDS {
                    self.view.sending = true;
                    self.send(Cmd::SendVoice {
                        chat_id: chat_id.to_string(),
                        wav,
                        seconds,
                    });
                }
            }
        }
    }

    fn input_bar(ui: &mut egui::Ui, glyph: &str, title: &str, text: &str, cancel: &mut bool) {
        let p = pal();
        egui::Frame::new()
            .fill(p.raised)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::symmetric(12, 6))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(theme::icon_text(glyph, 18.0).color(p.accent_soft));
                    ui.vertical(|ui| {
                        ui.label(RichText::new(title).strong().size(13.0).color(p.text));
                        if !text.is_empty() {
                            ui.add(
                                egui::Label::new(RichText::new(text).size(13.0).color(p.muted))
                                    .truncate(),
                            );
                        }
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme::icon_button(ui, icon::CLOSE, 16.0, &t("common.cancel")).clicked()
                        {
                            *cancel = true;
                        }
                    });
                });
            });
        ui.add_space(4.0);
    }

    fn emoji_picker(&mut self, ui: &mut egui::Ui) {
        let p = pal();
        egui::Frame::new()
            .fill(p.raised)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(14))
            .inner_margin(Margin::same(10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
                    for category in emoji_categories() {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = Vec2::new(2.0, 2.0);
                            for emoji in category {
                                if ui
                                    .add(
                                        egui::Button::new(RichText::new(emoji).size(20.0))
                                            .frame(false),
                                    )
                                    .clicked()
                                {
                                    self.view.composer.push_str(emoji);
                                }
                            }
                        });
                        ui.add_space(6.0);
                    }
                });
            });
        ui.add_space(4.0);
    }

    pub(super) fn reply_ref(&mut self) -> Option<crate::models::ReplyRef> {
        self.view.reply_to.take().map(|r| crate::models::ReplyRef {
            preview: content_preview(&r.shown).chars().take(120).collect(),
            id: r.id,
            sender_id: r.sender_id,
        })
    }

    fn send_composer(&mut self, chat_id: &str) {
        let text = self.view.composer.trim().to_string();
        if text.is_empty() || self.view.sending {
            return;
        }
        if text.chars().count() > MESSAGE_LIMIT {
            self.view.error = tf("msg.tooLong", &[("limit", &MESSAGE_LIMIT.to_string())]);
            return;
        }
        let reply = self.reply_ref().map(|r| (r.id, r.sender_id, r.preview));
        self.view.sending = true;
        self.view.error.clear();
        self.view.emoji_open = false;
        let edit = self.view.editing.take();
        self.send(Cmd::Send {
            chat_id: chat_id.to_string(),
            text,
            reply,
            edit,
            preview: self.settings.link_previews,
        });
        self.view.composer.clear();
        self.drafts.remove(chat_id);
    }
}

/// The name being typed after an "@" at the end of the text ("hi @an" → "an").
fn mention_query(text: &str) -> Option<String> {
    let at = text.rfind('@')?;
    if text[..at]
        .chars()
        .next_back()
        .is_some_and(|c| !c.is_whitespace())
    {
        return None;
    }
    let name = &text[at + 1..];
    (name.chars().count() <= 32
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
    .then(|| name.to_lowercase())
}

fn insert_mention(text: &mut String, username: &str) {
    if let Some(at) = text.rfind('@') {
        text.truncate(at);
        text.push('@');
        text.push_str(username);
        text.push(' ');
    }
}

/// Counts of the reactions per emoji (used by tests of the layout).
#[allow(dead_code)]
fn reaction_counts(rows: &[MsgRow]) -> HashMap<String, usize> {
    let mut map = HashMap::new();
    for row in rows {
        for (emoji, count, _) in &row.reactions {
            *map.entry(emoji.clone()).or_default() += count;
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mentions_are_found_at_the_end() {
        assert_eq!(mention_query("hi @an").as_deref(), Some("an"));
        assert_eq!(mention_query("@").as_deref(), Some(""));
        assert_eq!(mention_query("mail@example"), None);
        assert_eq!(mention_query("hi @an na"), None);
        let mut text = "hi @an".to_string();
        insert_mention(&mut text, "anna");
        assert_eq!(text, "hi @anna ");
    }
}
