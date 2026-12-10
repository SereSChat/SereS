//! "Forgot your password?": set a new one with a backup code (all chats stay
//! readable) or ask for the link by e-mail, like on the website.

use eframe::egui::{self, RichText};

use super::{
    theme::{self, pal},
    Screen, SeresApp,
};
use crate::{i18n::t, worker::Cmd};

impl SeresApp {
    pub(super) fn recover_screen(&mut self, ui: &mut egui::Ui) {
        let mut action = None;
        let mut back = false;
        let form = &mut self.form;
        Self::centered(ui, 420.0, |ui| {
            Self::brand(ui);
            ui.label(
                RichText::new(t("recover.title"))
                    .size(20.0)
                    .strong()
                    .color(pal().text),
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                for (mail, key) in [(false, "recover.tabCode"), (true, "recover.tabMail")] {
                    if ui
                        .selectable_label(form.recover_mail == mail, t(key))
                        .clicked()
                        && !form.busy
                    {
                        form.recover_mail = mail;
                        form.error.clear();
                    }
                }
            });
            ui.add_space(6.0);
            ui.add_enabled_ui(!form.busy, |ui| {
                ui.spacing_mut().item_spacing.y = 8.0;
                if form.recover_mail {
                    theme::hint(ui, &t("recover.mailHint"));
                    theme::input(ui, &mut form.name, &t("login.usernameOrEmail"));
                    if theme::primary_button(ui, &t("recover.mailSubmit"), true).clicked() {
                        if form.name.trim().is_empty() {
                            form.error = t("login.missingFields");
                        } else {
                            form.busy = true;
                            form.error.clear();
                            action = Some(Cmd::ResetMail(form.name.trim().to_string()));
                        }
                    }
                } else {
                    theme::hint(ui, &t("recover.codeHint"));
                    theme::input(ui, &mut form.name, &t("login.usernameOrEmail"));
                    theme::input(ui, &mut form.recover_code, &t("recover.code"));
                    theme::password_input(ui, &mut form.recover_new, &t("settings.newPassword"));
                    theme::password_input(ui, &mut form.recover_repeat, &t("recover.repeat"));
                    if theme::primary_button(ui, &t("recover.submit"), true).clicked() {
                        if form.name.trim().is_empty() {
                            form.error = t("login.missingFields");
                        } else if crate::crypto::normalize_code(&form.recover_code).is_none() {
                            form.error = t("recover.invalidCode");
                        } else if form.recover_new.chars().count() < 8 {
                            form.error = t("login.passwordTooShort");
                        } else if form.recover_new != form.recover_repeat {
                            form.error = t("recover.mismatch");
                        } else {
                            form.busy = true;
                            form.error = t("recover.working");
                            action = Some(Cmd::Recover {
                                name: form.name.trim().to_string(),
                                code: form.recover_code.clone(),
                                password: form.recover_new.clone(),
                            });
                        }
                    }
                }
            });
            if !form.error.is_empty() {
                ui.add_space(4.0);
                ui.colored_label(pal().warn, &form.error);
            }
            ui.add_space(8.0);
            if ui.link(t("recover.back")).clicked() && !form.busy {
                back = true;
            }
        });
        if let Some(cmd) = action {
            self.send(cmd);
        }
        if back {
            let form = &mut self.form;
            form.error.clear();
            form.recover_code.clear();
            form.recover_new.clear();
            form.recover_repeat.clear();
            self.screen = Screen::Login;
        }
    }
}
