//! Calls in the window: the incoming call card, the call window with
//! everyone's picture or avatar, and the ring tones.

use std::{sync::Arc, time::Duration};

use eframe::egui::{
    self, Align, Color32, CornerRadius, Layout, Margin, RichText, Sense, Stroke, Vec2,
};

use super::{
    theme::{self, icon, pal},
    Dialog, SeresApp,
};
use crate::{
    audio::{Pcm, Player},
    calls::{PeerState, VideoKind},
    client::parse_time,
    i18n::{t, tf},
    models::CallInfo,
    worker::Cmd,
};

/// A ring tone: bursts of two notes with a pause, for about 45 seconds.
fn ring_tone(notes: (f32, f32), on: f32, pause: f32) -> Arc<Pcm> {
    let rate = 24_000u32;
    let mut samples = Vec::new();
    let burst = (rate as f32 * on) as usize;
    let silence = (rate as f32 * pause) as usize;
    while samples.len() < rate as usize * 45 {
        for i in 0..burst {
            let time = i as f32 / rate as f32;
            // Soft start and end, so there is no click.
            let edge = (i.min(burst - i) as f32 / (rate as f32 * 0.02)).min(1.0);
            let wave = (time * notes.0 * std::f32::consts::TAU).sin()
                + (time * notes.1 * std::f32::consts::TAU).sin();
            samples.push(wave * 0.12 * edge);
        }
        samples.extend(std::iter::repeat_n(0.0, silence));
    }
    Arc::new(Pcm {
        rate,
        channels: 1,
        samples,
    })
}

impl SeresApp {
    fn my_id(&self) -> String {
        self.me.as_ref().map(|m| m.id.clone()).unwrap_or_default()
    }

    /// Rings while someone calls me, and while I call and nobody answered yet.
    pub(super) fn call_tones(&mut self, ctx: &egui::Context) {
        let my_id = self.my_id();
        let incoming = !self.calls_incoming.is_empty() && self.call.is_none();
        let outgoing = self.call.as_ref().is_some_and(|view| {
            view.call.joined().all(|p| p.id == my_id)
                && view.call.participants.iter().any(|p| p.state == "ringing")
        });
        let wanted = if incoming {
            Some("in")
        } else if outgoing {
            Some("out")
        } else {
            self.matrix_ring()
        };
        if self.ring.as_ref().map(|(kind, _)| *kind) == wanted {
            return;
        }
        self.ring = None;
        let Some(kind) = wanted else { return };
        let tone = if kind == "in" {
            ring_tone((440.0, 554.0), 0.9, 1.8)
        } else {
            ring_tone((425.0, 425.0), 1.0, 4.0)
        };
        let repaint = ctx.clone();
        if let Ok(player) = Player::new(tone, move || {
            repaint.request_repaint_after(Duration::from_secs(1))
        }) {
            self.ring = Some((kind, player));
        }
    }

    /// "… is calling you" with Answer and Decline, above everything.
    pub(super) fn incoming_calls(&mut self, ctx: &egui::Context) {
        if self.calls_incoming.is_empty() {
            return;
        }
        let p = pal();
        let calls = self.calls_incoming.clone();
        let mut cmd = None;
        egui::Area::new(egui::Id::unique("incoming-calls"))
            .order(egui::Order::Foreground)
            .anchor(egui::Align2::CENTER_TOP, Vec2::new(0.0, 16.0))
            .show(ctx, |ui| {
                for call in &calls {
                    egui::Frame::new()
                        .fill(p.raised)
                        .stroke(Stroke::new(1.0, p.border))
                        .corner_radius(CornerRadius::same(16))
                        .inner_margin(Margin::symmetric(16, 12))
                        .shadow(egui::epaint::Shadow {
                            offset: [0, 6],
                            blur: 24,
                            spread: 0,
                            color: Color32::from_black_alpha(120),
                        })
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let caller =
                                    call.participants.iter().find(|m| m.id == call.started_by);
                                let name = caller.map(|c| c.name().to_string()).unwrap_or_default();
                                let username =
                                    caller.map(|c| c.username.clone()).unwrap_or_default();
                                self.avatar(ui, &username, &name, 44.0, false);
                                ui.vertical(|ui| {
                                    let text = if call.chat_type == "group" {
                                        tf(
                                            "call.incomingGroup",
                                            &[("name", &name), ("group", &call.chat_name)],
                                        )
                                    } else {
                                        tf("call.incoming", &[("name", &name)])
                                    };
                                    ui.label(RichText::new(text).strong().color(p.text));
                                    ui.horizontal(|ui| {
                                        let accept = ui.add(
                                            egui::Button::new(
                                                RichText::new(format!(
                                                    "{}  {}",
                                                    icon::CALL,
                                                    t("call.accept")
                                                ))
                                                .family(theme::icon_family())
                                                .color(Color32::WHITE),
                                            )
                                            .fill(p.own_bubble)
                                            .corner_radius(10),
                                        );
                                        if accept.clicked() {
                                            cmd = Some(Cmd::CallAnswer(call.id.clone()));
                                        }
                                        let decline = ui.add(
                                            egui::Button::new(
                                                RichText::new(format!(
                                                    "{}  {}",
                                                    icon::CALL_END,
                                                    t("call.decline")
                                                ))
                                                .family(theme::icon_family())
                                                .color(Color32::WHITE),
                                            )
                                            .fill(p.danger)
                                            .corner_radius(10),
                                        );
                                        if decline.clicked() {
                                            cmd = Some(Cmd::CallDecline(call.id.clone()));
                                        }
                                    });
                                });
                            });
                        });
                    ui.add_space(8.0);
                }
            });
        if let Some(cmd) = cmd {
            if let Cmd::CallDecline(id) = &cmd {
                self.calls_incoming.retain(|c| c.id != *id);
            }
            self.send(cmd);
        }
    }

    /// The newest picture of a member as a texture ("" is my own preview).
    fn call_texture(&mut self, ctx: &egui::Context, key: &str) -> Option<egui::TextureHandle> {
        let frame = self
            .call
            .as_ref()?
            .shared
            .frames
            .lock()
            .ok()?
            .get(key)
            .cloned()?;
        if let Some((serial, texture)) = self.call_textures.get(key) {
            if *serial == frame.serial {
                return Some(texture.clone());
            }
        }
        let image =
            egui::ColorImage::from_rgba_unmultiplied([frame.width, frame.height], &frame.rgba);
        let texture = match self.call_textures.remove(key) {
            Some((_, mut texture)) => {
                texture.set(image, egui::TextureOptions::LINEAR);
                texture
            }
            None => ctx.load_texture(format!("call-{key}"), image, egui::TextureOptions::LINEAR),
        };
        self.call_textures
            .insert(key.to_string(), (frame.serial, texture.clone()));
        Some(texture)
    }

    /// The window of the running call.
    pub(super) fn call_window(&mut self, ctx: &egui::Context) {
        let Some(view) = self.call.clone() else {
            self.call_textures.clear();
            self.call_large = None;
            return;
        };
        let p = pal();
        let my_id = self.my_id();
        let call: &CallInfo = &view.call;
        let mut cmds: Vec<Cmd> = Vec::new();
        let mut add_people = false;
        let mut open_chat = false;
        let screen = ctx.content_rect();

        // Who is shown: me first, then everyone who is there or still ringing.
        let mut tiles: Vec<(String, String, String, String)> = Vec::new();
        for member in &call.participants {
            let me = member.id == my_id;
            let state = match member.state.as_str() {
                "joined" if me => String::new(),
                "joined" => match view.states.get(&member.id) {
                    Some(PeerState::Connected) => String::new(),
                    Some(PeerState::Lost) => t("call.reconnecting"),
                    _ => t("call.connectingShort"),
                },
                "ringing" => t("call.ringingShort"),
                _ => continue,
            };
            let key = if me { String::new() } else { member.id.clone() };
            let name = if me {
                t("call.you")
            } else {
                member.name().to_string()
            };
            let tile = (key, name, member.username.clone(), state);
            if me {
                tiles.insert(0, tile);
            } else {
                tiles.push(tile);
            }
        }
        let levels = view
            .shared
            .levels
            .lock()
            .map(|l| l.clone())
            .unwrap_or_default();
        let large = self
            .call_large
            .clone()
            .filter(|key| tiles.iter().any(|tile| tile.0 == *key));
        self.call_large = large.clone();

        let title = if call.chat_type == "group" {
            call.chat_name.clone()
        } else {
            call.participants
                .iter()
                .find(|m| m.id != my_id)
                .map(|m| m.name().to_string())
                .unwrap_or_else(|| call.chat_name.clone())
        };
        let length = call
            .answered_at
            .as_deref()
            .and_then(parse_time)
            .map(|at| (chrono::Utc::now() - at).num_seconds().max(0));
        let default_size = Vec2::new(560.0, 440.0);
        let mut window = egui::Window::new(
            RichText::new(format!("{}  {title}", icon::CALL)).family(theme::icon_family()),
        )
        .id(egui::Id::unique("call-window"))
        .collapsible(true)
        .resizable(true)
        .default_size(default_size)
        .min_size(Vec2::new(360.0, 300.0))
        .default_pos(screen.right_bottom() - default_size - Vec2::new(24.0, 24.0))
        .frame(
            egui::Frame::window(&ctx.global_style())
                .fill(p.sidebar)
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(12)),
        );
        if large.is_some() {
            window = window.fixed_rect(screen.shrink(8.0));
        }
        window.show(ctx, |ui| {
            let status = match length {
                Some(seconds) => crate::client::call_length(seconds),
                None => t("call.ringing"),
            };
            ui.label(RichText::new(status).size(13.0).color(p.muted));
            ui.add_space(4.0);
            let controls_height = 64.0;
            let area = Vec2::new(
                ui.available_width(),
                (ui.available_height() - controls_height).max(120.0),
            );
            let shown: Vec<&(String, String, String, String)> = match &large {
                Some(key) => tiles.iter().filter(|tile| tile.0 == *key).collect(),
                None => tiles.iter().collect(),
            };
            let count = shown.len().max(1);
            let columns = (count as f32).sqrt().ceil() as usize;
            let rows = count.div_ceil(columns);
            let gap = 8.0;
            let tile_size = Vec2::new(
                (area.x - gap * (columns as f32 - 1.0)) / columns as f32,
                (area.y - gap * (rows as f32 - 1.0)) / rows as f32,
            );
            let (grid, _) = ui.allocate_exact_size(area, Sense::hover());
            for (index, (key, name, username, state)) in shown.into_iter().enumerate() {
                let (column, row) = (index % columns, index / columns);
                let min = grid.min
                    + Vec2::new(
                        column as f32 * (tile_size.x + gap),
                        row as f32 * (tile_size.y + gap),
                    );
                let rect = egui::Rect::from_min_size(min, tile_size);
                let response =
                    ui.interact(rect, egui::Id::unique(("call-tile", key)), Sense::click());
                let painter = ui.painter_at(rect);
                painter.rect_filled(rect, CornerRadius::same(12), p.main);
                let has_video = if key.is_empty() {
                    view.video.is_some()
                } else {
                    view.remote_video.contains_key(key)
                };
                let texture = if has_video {
                    self.call_texture(ctx, key)
                } else {
                    None
                };
                let level = levels.get(key).copied().unwrap_or(0.0);
                match texture {
                    Some(texture) => {
                        let size = texture.resolution_vec2();
                        let scale = (rect.width() / size.x).min(rect.height() / size.y);
                        let picture = egui::Rect::from_center_size(rect.center(), size * scale);
                        // My camera is mirrored like in a mirror; a screen is not.
                        let mirrored = key.is_empty() && view.video == Some(VideoKind::Camera);
                        let uv = if mirrored {
                            egui::Rect::from_min_max(egui::pos2(1.0, 0.0), egui::pos2(0.0, 1.0))
                        } else {
                            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0))
                        };
                        painter.image(texture.id(), picture, uv, Color32::WHITE);
                        if response.clicked() {
                            self.call_large = if large.is_some() {
                                None
                            } else {
                                Some(key.clone())
                            };
                        }
                    }
                    None => {
                        let size = (rect.height().min(rect.width()) * 0.42).clamp(40.0, 110.0);
                        let center = rect.center() - Vec2::new(0.0, 10.0);
                        // A ring that grows with the voice.
                        if level > 0.02 {
                            painter.circle_stroke(
                                center,
                                size / 2.0 + 3.0 + level.sqrt() * 10.0,
                                Stroke::new(3.0, p.own_bubble),
                            );
                        }
                        painter.circle_filled(center, size / 2.0, theme::avatar_color(username));
                        let letter = if key.is_empty() { username } else { name }
                            .chars()
                            .next()
                            .map(|c| c.to_uppercase().to_string())
                            .unwrap_or_default();
                        painter.text(
                            center,
                            egui::Align2::CENTER_CENTER,
                            letter,
                            egui::FontId::proportional(size * 0.45),
                            Color32::WHITE,
                        );
                    }
                }
                let label = if state.is_empty() {
                    name.clone()
                } else {
                    format!("{name} · {state}")
                };
                let muted_me = key.is_empty() && view.muted;
                let text_pos = rect.left_bottom() + Vec2::new(10.0, -8.0);
                let galley =
                    painter.layout_no_wrap(label, egui::FontId::proportional(13.0), Color32::WHITE);
                let back = egui::Rect::from_min_size(
                    text_pos - Vec2::new(6.0, galley.size().y + 3.0),
                    galley.size() + Vec2::new(12.0 + if muted_me { 18.0 } else { 0.0 }, 6.0),
                );
                painter.rect_filled(back, CornerRadius::same(8), Color32::from_black_alpha(140));
                painter.galley(
                    text_pos - Vec2::new(0.0, galley.size().y),
                    galley.clone(),
                    Color32::WHITE,
                );
                if muted_me {
                    painter.text(
                        text_pos + Vec2::new(galley.size().x + 4.0, -galley.size().y / 2.0),
                        egui::Align2::LEFT_CENTER,
                        icon::MIC_OFF,
                        theme::icon_font(14.0),
                        p.danger,
                    );
                }
            }
            ui.add_space(8.0);
            ui.with_layout(Layout::top_down(Align::Center), |ui| {
                ui.horizontal(|ui| {
                    let buttons = 6.0;
                    let width = buttons * 44.0 + (buttons - 1.0) * 10.0;
                    ui.add_space(((ui.available_width() - width) / 2.0).max(0.0));
                    ui.spacing_mut().item_spacing.x = 10.0;
                    let round = |ui: &mut egui::Ui, glyph: &str, hint: String, fill: Color32| {
                        let (rect, response) =
                            ui.allocate_exact_size(Vec2::splat(44.0), Sense::click());
                        let fill = if response.hovered() {
                            fill.gamma_multiply(0.85)
                        } else {
                            fill
                        };
                        ui.painter().circle_filled(rect.center(), 22.0, fill);
                        ui.painter().text(
                            rect.center(),
                            egui::Align2::CENTER_CENTER,
                            glyph,
                            theme::icon_font(22.0),
                            Color32::WHITE,
                        );
                        response.on_hover_text(hint).clicked()
                    };
                    let (glyph, hint, fill) = if view.muted {
                        (icon::MIC_OFF, t("call.unmute"), p.danger)
                    } else {
                        (icon::MIC, t("call.mute"), p.control)
                    };
                    if round(ui, glyph, hint, fill) {
                        cmds.push(Cmd::CallMute(!view.muted));
                    }
                    let camera = view.video == Some(VideoKind::Camera);
                    if round(
                        ui,
                        if camera {
                            icon::VIDEOCAM
                        } else {
                            icon::VIDEOCAM_OFF
                        },
                        t(if camera {
                            "call.cameraOff"
                        } else {
                            "call.camera"
                        }),
                        if camera { p.own_bubble } else { p.control },
                    ) {
                        cmds.push(Cmd::CallVideo(if camera {
                            None
                        } else {
                            Some(VideoKind::Camera)
                        }));
                    }
                    let sharing = view.video == Some(VideoKind::Screen);
                    if round(
                        ui,
                        if sharing {
                            icon::STOP_SCREEN_SHARE
                        } else {
                            icon::SCREEN_SHARE
                        },
                        t(if sharing {
                            "call.screenOff"
                        } else {
                            "call.screen"
                        }),
                        if sharing { p.own_bubble } else { p.control },
                    ) {
                        cmds.push(Cmd::CallVideo(if sharing {
                            None
                        } else {
                            Some(VideoKind::Screen)
                        }));
                    }
                    if round(ui, icon::GROUP_ADD, t("call.addPeople"), p.control) {
                        add_people = true;
                    }
                    if round(ui, icon::CHAT, t("call.openChat"), p.control) {
                        open_chat = true;
                    }
                    if round(ui, icon::CALL_END, t("call.hangUp"), p.danger) {
                        cmds.push(Cmd::CallHangUp);
                    }
                });
            });
        });
        // The timer and the voice rings move.
        ctx.request_repaint_after(Duration::from_millis(200));
        if open_chat {
            self.call_large = None;
            self.nav = super::View::Chats;
            self.open_chat(call.chat_id.clone());
        }
        if add_people {
            self.call_large = None;
            self.dialog = Some(Dialog::CallAdd {
                selected: Vec::new(),
            });
        }
        for cmd in cmds {
            if matches!(cmd, Cmd::CallHangUp) {
                self.call = None;
            }
            self.send(cmd);
        }
    }
}
