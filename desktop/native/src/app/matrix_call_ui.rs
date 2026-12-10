//! The window of a Matrix call: who calls, the picture of the other side,
//! my own preview and the buttons.

use std::time::{Duration, Instant};

use eframe::egui::{self, Align, Color32, CornerRadius, Layout, RichText, Sense, Vec2};

use super::{
    theme::{self, icon, pal},
    SeresApp,
};
use crate::{
    calls::VideoKind,
    i18n::{t, tf},
    matrix_call::{Phase, PEER},
};

impl SeresApp {
    /// "in" while a Matrix call rings here, "out" while I wait for an answer.
    pub(super) fn matrix_ring(&self) -> Option<&'static str> {
        match self.matrix.calls.as_ref()?.call.as_ref()?.phase {
            Phase::Ringing => Some("in"),
            Phase::Calling => Some("out"),
            _ => None,
        }
    }

    fn matrix_call_texture(
        &mut self,
        ctx: &egui::Context,
        key: &str,
    ) -> Option<egui::TextureHandle> {
        let shared = self.matrix.calls.as_ref()?.call.as_ref()?.shared()?;
        let frame = shared.frames.lock().ok()?.get(key).cloned()?;
        let textures = &mut self.matrix.call_textures;
        if let Some((serial, texture, _)) = textures.get(key) {
            if *serial == frame.serial {
                return Some(texture.clone());
            }
        }
        let image =
            egui::ColorImage::from_rgba_unmultiplied([frame.width, frame.height], &frame.rgba);
        let texture = match textures.remove(key) {
            Some((_, mut texture, _)) => {
                texture.set(image, egui::TextureOptions::LINEAR);
                texture
            }
            None => ctx.load_texture(
                format!("matrix-call-{key}"),
                image,
                egui::TextureOptions::LINEAR,
            ),
        };
        textures.insert(
            key.to_string(),
            (frame.serial, texture.clone(), Instant::now()),
        );
        Some(texture)
    }

    pub(super) fn matrix_call_window(&mut self, ctx: &egui::Context) {
        let Some(call) = self.matrix.calls.as_ref().and_then(|c| c.call.as_ref()) else {
            self.matrix.call_textures.clear();
            return;
        };
        let p = pal();
        let (phase, room, muted, video, with_video) = (
            call.phase,
            call.room.clone(),
            call.muted,
            call.video,
            call.with_video,
        );
        let remote_off = call.remote_video_off;
        let length = call.connected_at.map(|at| at.elapsed().as_secs());
        let name = self
            .matrix_room_name(&room)
            .unwrap_or_else(|| "Matrix".to_string());
        ctx.request_repaint_after(Duration::from_millis(if phase == Phase::Connected {
            60
        } else {
            300
        }));

        enum Do {
            Accept,
            HangUp,
            Mute(bool),
            Video(Option<VideoKind>),
        }
        let mut action = None;
        let screen = ctx.content_rect();
        let size = if phase == Phase::Ringing {
            Vec2::new(340.0, 130.0)
        } else {
            Vec2::new(520.0, 420.0)
        };
        egui::Window::new(
            RichText::new(format!("{}  {name}", icon::CALL)).family(theme::icon_family()),
        )
        .id(egui::Id::unique(("matrix-call", phase == Phase::Ringing)))
        .collapsible(phase != Phase::Ringing)
        .resizable(phase != Phase::Ringing)
        .default_size(size)
        .min_size(Vec2::new(320.0, 120.0))
        .default_pos(screen.right_bottom() - size - Vec2::new(24.0, 24.0))
        .frame(
            egui::Frame::window(&ctx.global_style())
                .fill(p.sidebar)
                .corner_radius(CornerRadius::same(14)),
        )
        .show(ctx, |ui| {
            let round = |ui: &mut egui::Ui, glyph: &str, hint: String, fill: Color32| {
                let (rect, response) = ui.allocate_exact_size(Vec2::splat(44.0), Sense::click());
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
            if phase == Phase::Ringing {
                let key = if with_video {
                    "native.matrixCallIncomingVideo"
                } else {
                    "native.matrixCallIncoming"
                };
                ui.label(
                    RichText::new(tf(key, &[("name", &name)]))
                        .strong()
                        .color(p.text),
                );
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 14.0;
                    if round(ui, icon::CALL, t("call.accept"), p.own_bubble) {
                        action = Some(Do::Accept);
                    }
                    if round(ui, icon::CALL_END, t("call.decline"), p.danger) {
                        action = Some(Do::HangUp);
                    }
                });
                return;
            }
            let status = match phase {
                Phase::Preparing | Phase::Connecting => t("call.connecting"),
                Phase::Calling => t("call.ringing"),
                _ => length
                    .map(|s| format!("{:02}:{:02}", s / 60, s % 60))
                    .unwrap_or_default(),
            };
            let stage_height = (ui.available_height() - 64.0).max(120.0);
            let (stage, _) = ui.allocate_exact_size(
                Vec2::new(ui.available_width(), stage_height),
                Sense::hover(),
            );
            let painter = ui.painter_at(stage);
            painter.rect_filled(stage, CornerRadius::same(12), p.main);
            // The other side's picture, while it is fresh and not turned off.
            let remote = self.matrix_call_texture(ctx, PEER).filter(|_| {
                remote_off != Some(true)
                    && self
                        .matrix
                        .call_textures
                        .get(PEER)
                        .is_some_and(|(_, _, at)| at.elapsed() < Duration::from_secs(3))
            });
            match remote {
                Some(texture) => {
                    let size = texture.resolution_vec2();
                    let scale = (stage.width() / size.x).min(stage.height() / size.y);
                    let picture = egui::Rect::from_center_size(stage.center(), size * scale);
                    let uv = egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0));
                    painter.image(texture.id(), picture, uv, Color32::WHITE);
                }
                None => {
                    let size = (stage.height().min(stage.width()) * 0.4).clamp(40.0, 110.0);
                    let center = stage.center() - Vec2::new(0.0, 10.0);
                    painter.circle_filled(center, size / 2.0, theme::avatar_color(&name));
                    painter.text(
                        center,
                        egui::Align2::CENTER_CENTER,
                        super::initials(&name),
                        egui::FontId::proportional(size * 0.42),
                        Color32::WHITE,
                    );
                }
            }
            painter.text(
                stage.left_bottom() + Vec2::new(12.0, -10.0),
                egui::Align2::LEFT_BOTTOM,
                format!("{name} · {status}"),
                egui::FontId::proportional(13.0),
                p.text,
            );
            // My own picture, small in the corner.
            if video.is_some() {
                if let Some(texture) = self.matrix_call_texture(ctx, "") {
                    let size = texture.resolution_vec2();
                    let width = (stage.width() * 0.26).clamp(90.0, 180.0);
                    let small = Vec2::new(width, width * size.y / size.x.max(1.0));
                    let rect = egui::Rect::from_min_size(
                        stage.right_bottom() - small - Vec2::splat(10.0),
                        small,
                    );
                    let uv = if video == Some(VideoKind::Camera) {
                        egui::Rect::from_min_max(egui::pos2(1.0, 0.0), egui::pos2(0.0, 1.0))
                    } else {
                        egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0))
                    };
                    painter.image(texture.id(), rect, uv, Color32::WHITE);
                }
            }
            ui.add_space(8.0);
            ui.with_layout(Layout::top_down(Align::Center), |ui| {
                ui.horizontal(|ui| {
                    let width = 4.0 * 44.0 + 3.0 * 10.0;
                    ui.add_space(((ui.available_width() - width) / 2.0).max(0.0));
                    ui.spacing_mut().item_spacing.x = 10.0;
                    let (glyph, hint, fill) = if muted {
                        (icon::MIC_OFF, t("call.unmute"), p.danger)
                    } else {
                        (icon::MIC, t("call.mute"), p.control)
                    };
                    if round(ui, glyph, hint, fill) {
                        action = Some(Do::Mute(!muted));
                    }
                    let camera = video == Some(VideoKind::Camera);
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
                        action = Some(Do::Video((!camera).then_some(VideoKind::Camera)));
                    }
                    let sharing = video == Some(VideoKind::Screen);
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
                        action = Some(Do::Video((!sharing).then_some(VideoKind::Screen)));
                    }
                    if round(ui, icon::CALL_END, t("call.hangUp"), p.danger) {
                        action = Some(Do::HangUp);
                    }
                });
            });
        });
        let Some(calls) = self.matrix.calls.as_mut() else {
            return;
        };
        let commands = match action {
            Some(Do::Accept) => calls.accept(),
            Some(Do::HangUp) => calls.hang_up(),
            Some(Do::Mute(muted)) => calls.set_muted(muted),
            Some(Do::Video(video)) => calls.set_video(video),
            None => Vec::new(),
        };
        for command in commands {
            self.matrix_send(command);
        }
    }
}
