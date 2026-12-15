//! Facts about SereS, as on the website (facts.js): one on the loading
//! screen, and a few while there is no connection to the server. The texts
//! are the `facts.*` keys of the website's dictionaries.

use std::time::{Duration, Instant};

use eframe::egui::{self, CornerRadius, Margin, RichText, Stroke};

use super::{dialogs, theme, SeresApp};
use crate::{
    i18n::{self, t, Lang},
    worker::Cmd,
};
use theme::pal;

/// A new fact every few seconds.
const ROTATE: Duration = Duration::from_secs(7);
/// How often the offline screen tries to reach the server again.
const RETRY: Duration = Duration::from_secs(15);

pub(super) struct Facts {
    /// The facts in the language they were read for (read once, not every frame).
    texts: Vec<String>,
    lang: Option<Lang>,
    /// Which fact is shown (index into a shuffled order).
    pos: usize,
    order: Vec<usize>,
    since: Instant,
    /// The server stopped answering while signed in.
    pub(super) connection_lost: bool,
    /// The facts window was hidden for this loss of connection.
    pub(super) hidden: bool,
    pub(super) last_retry: Instant,
    /// A retry from the offline screen is still running.
    pub(super) restoring: bool,
}

impl Default for Facts {
    fn default() -> Self {
        Self {
            texts: Vec::new(),
            lang: None,
            pos: 0,
            order: Vec::new(),
            since: Instant::now(),
            connection_lost: false,
            hidden: false,
            last_retry: Instant::now(),
            restoring: false,
        }
    }
}

impl Facts {
    /// Signed in again, or signed out: no connection trouble to show.
    pub(super) fn reset_connection(&mut self) {
        self.connection_lost = false;
        self.hidden = false;
        self.restoring = false;
    }

    /// The fact to show now; moves on every few seconds.
    fn current(&mut self, ctx: &egui::Context) -> Option<&str> {
        let lang = i18n::lang();
        if self.lang != Some(lang) {
            self.lang = Some(lang);
            self.texts = i18n::facts();
        }
        if self.texts.is_empty() {
            return None;
        }
        if self.order.len() != self.texts.len() {
            self.order = shuffled(self.texts.len());
            self.pos = 0;
            self.since = Instant::now();
        }
        if self.since.elapsed() >= ROTATE {
            self.next();
        }
        ctx.request_repaint_after(ROTATE.saturating_sub(self.since.elapsed()));
        let index = self.order[self.pos % self.order.len()];
        self.texts.get(index).map(String::as_str)
    }

    fn next(&mut self) {
        self.pos += 1;
        self.since = Instant::now();
        if !self.order.is_empty() && self.pos.is_multiple_of(self.order.len()) {
            let last = self.order[self.order.len() - 1];
            self.order = shuffled(self.order.len());
            // Don't show the same fact twice in a row.
            if self.order.len() > 1 && self.order[0] == last {
                self.order.swap(0, 1);
            }
        }
    }
}

/// 0..n in a random order.
fn shuffled(n: usize) -> Vec<usize> {
    use rand_core::{OsRng, RngCore};
    let mut order: Vec<usize> = (0..n).collect();
    for i in (1..n).rev() {
        let j = (OsRng.next_u32() as usize) % (i + 1);
        order.swap(i, j);
    }
    order
}

impl SeresApp {
    /// "Did you know?" and the current fact (loading screen).
    pub(super) fn fact_line(&mut self, ui: &mut egui::Ui) {
        let Some(fact) = self.facts.current(ui.ctx()).map(str::to_owned) else {
            return;
        };
        ui.add_space(14.0);
        ui.label(
            RichText::new(t("facts.didYouKnow").to_uppercase())
                .small()
                .strong()
                .color(pal().accent),
        );
        ui.add(
            egui::Label::new(RichText::new(fact).color(pal().muted))
                .wrap()
                .halign(egui::Align::Center),
        );
    }

    /// Title, hint and the fact box.
    fn facts_box(&mut self, ui: &mut egui::Ui) {
        let p = pal();
        ui.vertical_centered(|ui| {
            ui.label(
                RichText::new(t("facts.offlineTitle"))
                    .size(22.0)
                    .strong()
                    .color(p.text),
            );
            ui.add(
                egui::Label::new(RichText::new(t("facts.offlineText")).color(p.muted))
                    .wrap()
                    .halign(egui::Align::Center),
            );
        });
        ui.add_space(8.0);
        let fact = self
            .facts
            .current(ui.ctx())
            .map(str::to_owned)
            .unwrap_or_default();
        egui::Frame::new()
            .fill(p.raised)
            .stroke(Stroke::new(1.0, p.accent_soft))
            .corner_radius(CornerRadius::same(16))
            .inner_margin(Margin::same(18))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.label(
                        RichText::new(t("facts.didYouKnow").to_uppercase())
                            .small()
                            .strong()
                            .color(p.accent),
                    );
                    ui.add_space(4.0);
                    ui.add(
                        egui::Label::new(RichText::new(fact).size(16.0).color(p.text))
                            .wrap()
                            .halign(egui::Align::Center),
                    );
                });
            });
        ui.add_space(8.0);
    }

    /// The offline screen (no connection when SereS starts). Tries again by
    /// itself; only one try runs at a time.
    pub(super) fn offline_screen(&mut self, ui: &mut egui::Ui, message: &str) {
        let restoring = self.facts.restoring;
        let mut retry = !restoring && self.facts.last_retry.elapsed() >= RETRY;
        let mut next = false;
        Self::centered(ui, 460.0, |ui| {
            ui.vertical_centered(|ui| Self::logo(ui, 64.0));
            ui.add_space(6.0);
            self.facts_box(ui);
            ui.horizontal(|ui| {
                if theme::primary_button(ui, &t("facts.next"), true).clicked() {
                    next = true;
                }
                if restoring {
                    ui.spinner();
                    ui.label(RichText::new(t("native.connecting")).color(pal().muted));
                } else if theme::secondary_button(ui, &t("facts.retry")).clicked() {
                    retry = true;
                }
            });
            if !message.is_empty() && !restoring {
                ui.add_space(6.0);
                ui.label(RichText::new(message).small().weak());
            }
        });
        if next {
            self.facts.next();
        }
        ui.ctx()
            .request_repaint_after(RETRY.saturating_sub(self.facts.last_retry.elapsed()));
        if retry {
            self.facts.restoring = true;
            self.facts.last_retry = Instant::now();
            self.send(Cmd::Restore);
        }
    }

    /// While signed in and the server doesn't answer: a window with facts,
    /// which closes by itself once the connection is back.
    pub(super) fn offline_window(&mut self, ctx: &egui::Context) {
        if !self.facts.connection_lost || self.facts.hidden {
            return;
        }
        let mut next = false;
        let mut hide = false;
        let response = dialogs::modal(ctx, "offline-facts", 440.0, |ui| {
            ui.vertical_centered(|ui| Self::logo(ui, 56.0));
            self.facts_box(ui);
            ui.horizontal(|ui| {
                if theme::primary_button(ui, &t("facts.next"), true).clicked() {
                    next = true;
                }
                if theme::secondary_button(ui, &t("facts.hide")).clicked() {
                    hide = true;
                }
            });
        });
        if next {
            self.facts.next();
        }
        if hide || response.should_close() {
            self.facts.hidden = true;
        }
    }
}
