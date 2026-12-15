//! The settings, as on the website: name, status, profile picture, design,
//! privacy and notifications, language, devices, two-factor login, backup
//! codes, password and deleting the account. What only this app has
//! (autostart, running in the background) is at the end.

use eframe::egui::{self, Align, Layout, RichText, ScrollArea, TextureHandle, Vec2};

use super::{
    format_date_time,
    theme::{self, icon, pal},
    SeresApp,
};
use crate::{
    client::{device_name, TwofaStatus},
    i18n::{self, t, tf, Lang},
    platform,
    update::VERSION,
    worker::{Cmd, Form},
};

/// What the password that is being asked for is needed for.
#[derive(Clone)]
enum Purpose {
    TotpSetup,
    PasskeyAdd,
    TotpRemove,
    PasskeyRemove(String),
    Codes,
}

/// The small dialogs opened from the settings.
enum Sub {
    Name(String),
    Status(String),
    Password {
        old: String,
        new: String,
        repeat: String,
    },
    Delete {
        name: String,
        password: String,
        code: String,
    },
    AskPassword {
        purpose: Purpose,
        password: String,
        /// Removing a second factor away from the main device needs a code.
        code: String,
    },
    LinkCode,
    /// Before logging out of the main device: which device takes over.
    Handover(Option<String>),
}

#[derive(Default)]
pub struct SettingsUi {
    pub twofa: Option<TwofaStatus>,
    pub codes: Option<(i64, i64)>,
    /// QR code and secret of an authenticator app that is being set up.
    pub totp: Option<(Option<TextureHandle>, String)>,
    pub busy: bool,
    pub twofa_message: (String, bool),
    pub link_code: String,
    totp_code: String,
    sub: Option<Sub>,
    /// Message inside the open small dialog (text, is an error).
    sub_message: (String, bool),
    codes_message: (String, bool),
    devices_message: String,
}

impl SettingsUi {
    /// A server answer for one of the forms.
    pub fn result(&mut self, form: Form, result: Result<String, String>) {
        self.busy = false;
        let failed = result.is_err();
        let text = result.unwrap_or_else(|e| e);
        match form {
            Form::Profile | Form::Avatar | Form::Password | Form::DeleteAccount => {
                if failed {
                    self.sub_message = (text, true);
                } else {
                    self.sub = None;
                    self.sub_message = (String::new(), false);
                    self.devices_message = text;
                }
            }
            Form::Twofa => {
                if failed {
                    if matches!(self.sub, Some(Sub::AskPassword { .. })) {
                        self.sub_message = (text, true);
                    } else {
                        self.twofa_message = (text, true);
                    }
                } else {
                    self.sub = None;
                    self.totp = None;
                    self.totp_code.clear();
                    self.twofa_message = (text, false);
                }
            }
            Form::Codes => {
                if failed {
                    if matches!(self.sub, Some(Sub::AskPassword { .. })) {
                        self.sub_message = (text, true);
                    } else {
                        self.codes_message = (text, true);
                    }
                } else {
                    self.sub = None;
                    self.codes_message = (String::new(), false);
                }
            }
            _ => {
                if failed {
                    self.devices_message = text;
                }
            }
        }
    }

    /// The authenticator app's setup data arrived: the password was right.
    pub fn totp_started(&mut self) {
        self.sub = None;
        self.sub_message = (String::new(), false);
    }
}

fn message(ui: &mut egui::Ui, message: &(String, bool)) {
    if message.0.is_empty() {
        return;
    }
    let color = if message.1 {
        pal().danger
    } else {
        pal().accent_soft
    };
    ui.label(RichText::new(&message.0).color(color));
}

fn spaced(text: &str) -> String {
    text.as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).to_string())
        .collect::<Vec<_>>()
        .join(" ")
}

impl SeresApp {
    pub(super) fn open_settings(&mut self) {
        self.settings_ui = Some(SettingsUi::default());
        self.send(Cmd::LoadSecurity);
    }

    /// Logs out; the main device first hands its role to another device.
    pub(super) fn start_logout(&mut self) {
        let others = self
            .devices
            .iter()
            .filter(|d| d.approved && !d.current)
            .count();
        if self.is_main && others > 0 {
            let ui = self.settings_ui.get_or_insert_with(SettingsUi::default);
            ui.sub = Some(Sub::Handover(None));
            ui.sub_message = (String::new(), false);
        } else {
            self.send(Cmd::Logout);
        }
    }

    pub(super) fn settings_window(&mut self, ctx: &egui::Context) {
        if self.settings_ui.is_none() {
            return;
        }
        let p = pal();
        let mut close = false;
        let mut cmds: Vec<Cmd> = Vec::new();
        let mut open_sub: Option<Sub> = None;
        let mut settings_changed = false;
        let mut lang_changed = None;
        let mut logout = false;
        let me = self.me.clone().unwrap_or_default();
        let fingerprint = crate::crypto::fingerprint(&me.pub_ecdh, &me.pub_sign);
        let devices = self.devices.clone();
        let is_main = self.is_main;
        let screen = ctx.content_rect();
        let width = (screen.width() - 80.0).clamp(420.0, 860.0);
        let height = (screen.height() - 80.0).max(320.0);
        egui::Modal::new(egui::Id::unique("settings"))
            .backdrop_color(p.overlay)
            .frame(
                egui::Frame::new()
                    .fill(p.main)
                    .stroke(egui::Stroke::new(1.0, p.border))
                    .corner_radius(egui::CornerRadius::same(20))
                    .inner_margin(egui::Margin::same(22)),
            )
            .show(ctx, |ui| {
                ui.set_width(width);
                ui.set_max_height(height);
                ui.horizontal(|ui| {
                    ui.label(theme::icon_text(icon::SETTINGS, 24.0).color(p.text));
                    ui.label(
                        RichText::new(t("settings.title"))
                            .size(21.0)
                            .strong()
                            .color(p.text),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme::icon_button(ui, icon::CLOSE, 20.0, &t("common.close")).clicked() {
                            close = true;
                        }
                    });
                });
                ui.add_space(6.0);
                let state = self.settings_ui.as_mut().expect("settings");
                ScrollArea::vertical()
                    .max_height(height - 70.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 10.0;
                        // The main dialog's own notice (saved, picture updated, …).
                        if !state.devices_message.is_empty() {
                            ui.label(RichText::new(&state.devices_message).color(p.accent_soft));
                        }

                        // Display name
                        theme::card(ui, |ui| {
                            theme::section_title(ui, icon::BADGE, &t("settings.displayNameText"));
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(me.name()).strong().color(p.text));
                                ui.label(RichText::new(format!("@{}", me.username)).color(p.muted));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if theme::icon_text_button(ui, icon::EDIT, &t("settings.edit"))
                                        .clicked()
                                    {
                                        open_sub = Some(Sub::Name(
                                            me.display_name.clone().unwrap_or_default(),
                                        ));
                                    }
                                });
                            });
                        });

                        // Status
                        theme::card(ui, |ui| {
                            theme::section_title(ui, icon::INFO, &t("status.text"));
                            ui.horizontal(|ui| {
                                let status = crate::models::nonempty(&me.status)
                                    .map(str::to_string)
                                    .unwrap_or_else(|| t("status.none"));
                                ui.add(
                                    egui::Label::new(RichText::new(status).color(p.muted)).wrap(),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if theme::icon_text_button(ui, icon::EDIT, &t("settings.edit"))
                                        .clicked()
                                    {
                                        open_sub = Some(Sub::Status(
                                            me.status.clone().unwrap_or_default(),
                                        ));
                                    }
                                });
                            });
                        });

                        // Profile picture
                        theme::card(ui, |ui| {
                            theme::section_title(ui, icon::ACCOUNT, &t("settings.avatarText"));
                            if theme::icon_text_button(ui, icon::PHOTO, &t("settings.avatarChange"))
                                .clicked()
                            {
                                if let Some(path) = rfd::FileDialog::new()
                                    .add_filter(
                                        "PNG, JPG, GIF, WebP",
                                        &["png", "jpg", "jpeg", "gif", "webp"],
                                    )
                                    .pick_file()
                                {
                                    state.devices_message.clear();
                                    cmds.push(Cmd::UploadAvatar(path));
                                }
                            }
                            if state.sub.is_none() {
                                message(ui, &state.sub_message);
                            }
                        });

                        // Design
                        theme::card(ui, |ui| {
                            theme::section_title(ui, icon::PALETTE, &t("settings.designText"));
                            if theme::toggle(ui, &mut self.settings.dark, &t("native.dark"))
                                .changed()
                            {
                                settings_changed = true;
                            }
                        });

                        // Privacy & notifications
                        theme::card(ui, |ui| {
                            theme::section_title(ui, icon::VISIBILITY, &t("privacy.text"));
                            let mut show = me.show_last_seen != Some(false);
                            if theme::toggle(ui, &mut show, &t("native.showLastSeen")).changed() {
                                cmds.push(Cmd::Profile {
                                    what: "privacy".into(),
                                    body: serde_json::json!({ "show_last_seen": show }),
                                    done: if show {
                                        "privacy.savedOn".into()
                                    } else {
                                        "privacy.savedOff".into()
                                    },
                                });
                            }
                            theme::hint(ui, &t("privacy.hint"));
                            ui.add_space(6.0);
                            ui.label(RichText::new(t("friendReq.label")).color(pal().text));
                            let current = me
                                .friend_requests_from
                                .clone()
                                .unwrap_or_else(|| "everyone".into());
                            let mut chosen = current.clone();
                            for (value, key) in [
                                ("everyone", "friendReq.everyone"),
                                ("friends_of_friends", "friendReq.friendsOfFriends"),
                                ("nobody", "friendReq.nobody"),
                            ] {
                                ui.radio_value(&mut chosen, value.to_string(), t(key));
                            }
                            if chosen != current {
                                cmds.push(Cmd::Profile {
                                    what: "privacy".into(),
                                    body: serde_json::json!({ "friend_requests_from": chosen }),
                                    done: "friendReq.saved".into(),
                                });
                            }
                            ui.add_space(6.0);
                            settings_changed |= theme::toggle(
                                ui,
                                &mut self.settings.notifications,
                                &t("native.notifications"),
                            )
                            .changed();
                            if self.settings.notifications {
                                settings_changed |= theme::toggle(
                                    ui,
                                    &mut self.settings.notification_text,
                                    &t("native.notificationText"),
                                )
                                .changed();
                            }
                            settings_changed |= theme::toggle(
                                ui,
                                &mut self.settings.link_previews,
                                &t("native.linkPreviews"),
                            )
                            .changed();
                            theme::hint(ui, &t("links.hint"));
                        });

                        // Language
                        theme::card(ui, |ui| {
                            theme::section_title(ui, icon::LANGUAGE, &t("settings.languageText"));
                            ui.horizontal(|ui| {
                                for lang in Lang::ALL {
                                    let on = i18n::lang() == lang;
                                    let clicked = if on {
                                        theme::primary_button(ui, lang.label(), true).clicked()
                                    } else {
                                        theme::secondary_button(ui, lang.label()).clicked()
                                    };
                                    if clicked && !on {
                                        lang_changed = Some(lang);
                                    }
                                }
                            });
                        });

                        // This app
                        theme::card(ui, |ui| {
                            theme::section_title(ui, icon::COMPUTER, &t("native.appSection"));
                            // Store build: no autostart (the package can't register itself).
                            if !cfg!(feature = "store")
                                && theme::toggle(
                                    ui,
                                    &mut self.settings.autostart,
                                    &t("native.autostart"),
                                )
                                .changed()
                            {
                                platform::set_autostart(self.settings.autostart);
                                settings_changed = true;
                            }
                            settings_changed |= theme::toggle(
                                ui,
                                &mut self.settings.close_to_tray,
                                &t("native.closeToTray"),
                            )
                            .changed();
                        });

                        // Devices
                        theme::card(ui, |ui| {
                            theme::section_title(ui, icon::DEVICES, &t("devices.title"));
                            theme::hint(ui, &t("devices.hint"));
                            for device in &devices {
                                ui.separator();
                                ui.horizontal(|ui| {
                                    let name = device
                                        .user_agent
                                        .as_deref()
                                        .map(device_name)
                                        .unwrap_or_else(|| "?".into());
                                    ui.vertical(|ui| {
                                        ui.horizontal(|ui| {
                                            ui.label(RichText::new(name).strong().color(p.text));
                                            if device.current {
                                                ui.label(
                                                    RichText::new(t("devices.thisDevice"))
                                                        .size(12.5)
                                                        .color(p.accent_soft),
                                                );
                                            }
                                            if device.main {
                                                ui.label(
                                                    RichText::new(t("devices.main"))
                                                        .size(12.5)
                                                        .color(p.muted),
                                                );
                                            }
                                        });
                                        if !device.approved {
                                            ui.label(
                                                RichText::new(t("devices.waiting")).color(p.warn),
                                            );
                                        } else if let Some(seen) = &device.last_seen {
                                            ui.label(
                                                RichText::new(tf(
                                                    "devices.lastActive",
                                                    &[("time", &format_date_time(seen))],
                                                ))
                                                .size(12.5)
                                                .color(p.muted),
                                            );
                                        }
                                    });
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if !is_main {
                                            return;
                                        }
                                        if !device.approved {
                                            if theme::secondary_button(ui, &t("devices.deny"))
                                                .clicked()
                                            {
                                                cmds.push(Cmd::ApproveDevice {
                                                    id: device.id.clone(),
                                                    allow: false,
                                                });
                                            }
                                            if theme::primary_button(ui, &t("devices.allow"), true)
                                                .clicked()
                                            {
                                                cmds.push(Cmd::ApproveDevice {
                                                    id: device.id.clone(),
                                                    allow: true,
                                                });
                                            }
                                        } else if !device.current {
                                            if theme::secondary_button(ui, &t("devices.logOut"))
                                                .clicked()
                                            {
                                                cmds.push(Cmd::LogOutDevice(device.id.clone()));
                                            }
                                            if theme::secondary_button(ui, &t("devices.makeMain"))
                                                .clicked()
                                            {
                                                cmds.push(Cmd::MakeMain(device.id.clone()));
                                            }
                                        }
                                    });
                                });
                            }
                            ui.separator();
                            if is_main {
                                if theme::icon_text_button(ui, icon::QR_CODE, &t("link.enterCode"))
                                    .clicked()
                                {
                                    open_sub = Some(Sub::LinkCode);
                                }
                            } else {
                                theme::hint(ui, &t("link.mainOnly"));
                            }
                        });

                        // Fingerprint
                        theme::card(ui, |ui| {
                            theme::section_title(ui, icon::KEY, &t("native.fingerprint"));
                            theme::hint(ui, &t("settings.fingerprintText"));
                            ui.add(
                                egui::Label::new(
                                    RichText::new(spaced(&fingerprint))
                                        .monospace()
                                        .size(13.0)
                                        .color(p.text),
                                )
                                .selectable(true)
                                .wrap(),
                            );
                        });

                        // Two-factor login
                        theme::card(ui, |ui| {
                            theme::section_title(ui, icon::SHIELD, &t("twofa.title"));
                            match &state.twofa {
                                None => {
                                    ui.spinner();
                                }
                                Some(status) => {
                                    theme::hint(
                                        ui,
                                        &t(if status.enabled {
                                            "twofa.statusOn"
                                        } else {
                                            "twofa.statusOff"
                                        }),
                                    );
                                    for (id, name, used) in &status.passkeys {
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                theme::icon_text(icon::PASSKEY, 18.0).color(p.text),
                                            );
                                            ui.label(RichText::new(name).color(p.text));
                                            let meta = match used {
                                                Some(at) => tf(
                                                    "twofa.lastUsed",
                                                    &[("date", &format_date_time(at))],
                                                ),
                                                None => t("twofa.neverUsed"),
                                            };
                                            ui.label(RichText::new(meta).size(12.5).color(p.muted));
                                            ui.with_layout(
                                                Layout::right_to_left(Align::Center),
                                                |ui| {
                                                    if theme::secondary_button(
                                                        ui,
                                                        &t("twofa.remove"),
                                                    )
                                                    .clicked()
                                                    {
                                                        open_sub = Some(Sub::AskPassword {
                                                            purpose: Purpose::PasskeyRemove(
                                                                id.clone(),
                                                            ),
                                                            password: String::new(),
                                                            code: String::new(),
                                                        });
                                                    }
                                                },
                                            );
                                        });
                                    }
                                    if status.totp {
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                RichText::new(t("twofa.totpOn")).color(p.text),
                                            );
                                            ui.with_layout(
                                                Layout::right_to_left(Align::Center),
                                                |ui| {
                                                    if theme::secondary_button(
                                                        ui,
                                                        &t("twofa.remove"),
                                                    )
                                                    .clicked()
                                                    {
                                                        open_sub = Some(Sub::AskPassword {
                                                            purpose: Purpose::TotpRemove,
                                                            password: String::new(),
                                                            code: String::new(),
                                                        });
                                                    }
                                                },
                                            );
                                        });
                                    } else if state.totp.is_none()
                                        && theme::icon_text_button(
                                            ui,
                                            icon::LOCK,
                                            &t("twofa.setupTotp"),
                                        )
                                        .clicked()
                                    {
                                        open_sub = Some(Sub::AskPassword {
                                            purpose: Purpose::TotpSetup,
                                            password: String::new(),
                                            code: String::new(),
                                        });
                                    }
                                    if crate::passkey::supported() {
                                        if theme::icon_text_button(
                                            ui,
                                            icon::PASSKEY,
                                            &t("twofa.addPasskey"),
                                        )
                                        .clicked()
                                        {
                                            open_sub = Some(Sub::AskPassword {
                                                purpose: Purpose::PasskeyAdd,
                                                password: String::new(),
                                                code: String::new(),
                                            });
                                        }
                                    } else {
                                        theme::hint(ui, &t("native.passkeySettings"));
                                    }
                                }
                            }
                            if let Some((qr, secret)) = &state.totp {
                                ui.separator();
                                theme::hint(ui, &t("twofa.totpScan"));
                                if let Some(qr) = qr {
                                    ui.add(
                                        egui::Image::new(qr).fit_to_exact_size(Vec2::splat(190.0)),
                                    );
                                }
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(spaced(secret)).monospace().color(p.text),
                                    )
                                    .selectable(true),
                                );
                                ui.horizontal(|ui| {
                                    ui.scope(|ui| {
                                        ui.set_width(160.0);
                                        theme::input(ui, &mut state.totp_code, "123456");
                                    });
                                    let code: String = state
                                        .totp_code
                                        .chars()
                                        .filter(|c| !c.is_whitespace())
                                        .collect();
                                    if theme::primary_button(
                                        ui,
                                        &t("twofa.totpConfirm"),
                                        !state.busy && code.len() >= 6,
                                    )
                                    .clicked()
                                    {
                                        state.busy = true;
                                        cmds.push(Cmd::TotpEnable { code });
                                    }
                                    if theme::secondary_button(ui, &t("common.cancel")).clicked() {
                                        state.totp = None;
                                        state.totp_code.clear();
                                    }
                                });
                            }
                            message(ui, &state.twofa_message);
                        });

                        // Backup codes
                        theme::card(ui, |ui| {
                            theme::section_title(ui, icon::KEY, &t("settings.codesText"));
                            if let Some((unused, total)) = state.codes {
                                let text = if total > 0 {
                                    tf(
                                        "settings.codesLeft",
                                        &[
                                            ("unused", &unused.to_string()),
                                            ("total", &total.to_string()),
                                        ],
                                    )
                                } else {
                                    t("settings.codesNone")
                                };
                                ui.label(RichText::new(text).size(13.0).color(if unused == 0 {
                                    p.warn
                                } else {
                                    p.muted
                                }));
                            }
                            if theme::icon_text_button(ui, icon::KEY, &t("settings.codesButton"))
                                .clicked()
                            {
                                open_sub = Some(Sub::AskPassword {
                                    purpose: Purpose::Codes,
                                    password: String::new(),
                                    code: String::new(),
                                });
                            }
                            message(ui, &state.codes_message);
                        });

                        // Password
                        theme::card(ui, |ui| {
                            theme::section_title(ui, icon::PASSWORD, &t("settings.passwordText"));
                            if theme::icon_text_button(
                                ui,
                                icon::PASSWORD,
                                &t("settings.changeButton"),
                            )
                            .clicked()
                            {
                                open_sub = Some(Sub::Password {
                                    old: String::new(),
                                    new: String::new(),
                                    repeat: String::new(),
                                });
                            }
                        });

                        // Delete account
                        theme::card(ui, |ui| {
                            theme::section_title(ui, icon::DELETE, &t("account.deleteText"));
                            if theme::danger_button(ui, &t("account.deleteButton")).clicked() {
                                open_sub = Some(Sub::Delete {
                                    name: String::new(),
                                    password: String::new(),
                                    code: String::new(),
                                });
                            }
                        });

                        // About
                        ui.horizontal_wrapped(|ui| {
                            if ui.link(t("menu.changelog").trim()).clicked() {
                                platform::open_url(&format!(
                                    "{}/changelog.html",
                                    self.settings.server
                                ));
                            }
                            if ui.link(t("menu.privacy").trim()).clicked() {
                                platform::open_url(&format!(
                                    "{}/privacy.html",
                                    self.settings.server
                                ));
                            }
                            if ui.link(t("native.openWebsite")).clicked() {
                                platform::open_url(&self.settings.server);
                            }
                        });
                        ui.label(
                            RichText::new(format!(
                                "{} · {}: {}",
                                tf("native.about", &[("version", VERSION)]),
                                t("native.server"),
                                self.settings.server
                            ))
                            .size(12.5)
                            .color(p.muted),
                        );
                        if theme::icon_text_button(ui, icon::LOGOUT, &t("menu.logout")).clicked() {
                            logout = true;
                        }
                    });
            });

        if ctx.input(|i| i.key_pressed(egui::Key::Escape))
            && self.settings_ui.as_ref().is_some_and(|u| u.sub.is_none())
            && self.link_found.is_none()
            && self.confirm.is_none()
        {
            close = true;
        }
        if let Some(sub) = open_sub {
            if let Some(state) = &mut self.settings_ui {
                state.sub = Some(sub);
                state.sub_message = (String::new(), false);
                state.devices_message.clear();
            }
        }
        self.settings_sub(ctx, &mut cmds);
        if let Some(lang) = lang_changed {
            i18n::set_lang(lang);
            self.settings.lang = lang.code().into();
            settings_changed = true;
        }
        if settings_changed {
            theme::apply(ctx, self.settings.dark);
            self.save_settings();
        }
        for cmd in cmds {
            self.send(cmd);
        }
        if logout {
            self.start_logout();
        }
        if close {
            self.settings_ui = None;
        }
    }

    /// The small dialog on top of the settings (or on its own for the hand-over).
    pub(super) fn settings_sub(&mut self, ctx: &egui::Context, cmds: &mut Vec<Cmd>) {
        let p = pal();
        let me = self.me.clone().unwrap_or_default();
        let devices = self.devices.clone();
        let Some(state) = self.settings_ui.as_mut() else {
            return;
        };
        let Some(sub) = state.sub.as_mut() else {
            return;
        };
        let mut close = false;
        let busy = state.busy;
        let mut set_busy = false;
        let mut error: Option<String> = None;
        let sub_message = state.sub_message.clone();
        let enter = ctx.input(|i| i.key_pressed(egui::Key::Enter));
        let escape = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        egui::Modal::new(egui::Id::unique("settings-sub"))
            .backdrop_color(p.overlay)
            .frame(
                egui::Frame::new()
                    .fill(p.main)
                    .stroke(egui::Stroke::new(1.0, p.border))
                    .corner_radius(egui::CornerRadius::same(20))
                    .inner_margin(egui::Margin::same(24)),
            )
            .show(ctx, |ui| {
                ui.set_width(420.0);
                ui.spacing_mut().item_spacing.y = 8.0;
                let heading = |ui: &mut egui::Ui, text: String| {
                    ui.label(
                        RichText::new(text.trim().trim_end_matches(':'))
                            .size(20.0)
                            .strong()
                            .color(p.text),
                    );
                };
                // Cancel / confirm at the bottom; returns (cancel, confirm).
                let buttons = |ui: &mut egui::Ui, confirm: String, danger: bool| {
                    let mut result = (false, false);
                    ui.add_space(6.0);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        result.1 = if danger {
                            ui.add_enabled_ui(!busy, |ui| theme::danger_button(ui, &confirm))
                                .inner
                                .clicked()
                        } else {
                            theme::primary_button(ui, &confirm, !busy).clicked()
                        };
                        result.0 = theme::secondary_button(ui, &t("common.cancel")).clicked();
                    });
                    result
                };
                match sub {
                    Sub::Name(name) => {
                        heading(ui, t("settings.displayNamePlaceholder"));
                        theme::hint(ui, &t("native.displayNameHint"));
                        theme::input(ui, name, &t("settings.displayNamePlaceholder"))
                            .request_focus();
                        message(ui, &sub_message);
                        let (cancel, ok) = buttons(ui, t("settings.displayNameSave"), false);
                        close = cancel;
                        if (ok || enter) && !busy {
                            if name.chars().count() > 32 {
                                error = Some(t("native.nameTooLong"));
                            } else {
                                set_busy = true;
                                cmds.push(Cmd::Profile {
                                    what: "display_name".into(),
                                    body: serde_json::json!({ "display_name": name.trim() }),
                                    done: "settings.displayNameSaved".into(),
                                });
                            }
                        }
                    }
                    Sub::Status(status) => {
                        heading(ui, t("status.title"));
                        theme::hint(ui, &t("status.hint"));
                        theme::input(ui, status, &t("status.placeholder")).request_focus();
                        message(ui, &sub_message);
                        ui.add_space(6.0);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let save =
                                theme::primary_button(ui, &t("status.save"), !busy).clicked();
                            let clear = theme::secondary_button(ui, &t("status.clear")).clicked();
                            close = theme::secondary_button(ui, &t("common.cancel")).clicked();
                            if clear {
                                status.clear();
                            }
                            if (save || clear || enter) && !busy {
                                let text: String = status.trim().chars().take(140).collect();
                                set_busy = true;
                                cmds.push(Cmd::Profile {
                                    what: "status".into(),
                                    body: serde_json::json!({ "status": text }),
                                    done: if text.is_empty() {
                                        "status.cleared".into()
                                    } else {
                                        "status.saved".into()
                                    },
                                });
                            }
                        });
                    }
                    Sub::Password { old, new, repeat } => {
                        heading(ui, t("settings.changeButton"));
                        theme::password_input(ui, old, &t("settings.oldPassword"));
                        theme::password_input(ui, new, &t("settings.newPassword"));
                        theme::password_input(ui, repeat, &t("settings.repeatPassword"));
                        message(ui, &sub_message);
                        let (cancel, ok) = buttons(ui, t("settings.changeButton"), false);
                        close = cancel;
                        if (ok || enter) && !busy {
                            if old.is_empty() {
                                error = Some(t("twofa.needPassword"));
                            } else if new.chars().count() < 8 {
                                error = Some(t("settings.passwordShort"));
                            } else if new != repeat {
                                error = Some(t("settings.passwordMismatch"));
                            } else {
                                set_busy = true;
                                cmds.push(Cmd::ChangePassword {
                                    old: old.clone(),
                                    new: new.clone(),
                                });
                            }
                        }
                    }
                    Sub::Delete {
                        name,
                        password,
                        code,
                    } => {
                        heading(ui, t("account.deleteTitle"));
                        theme::hint(ui, &t("account.deleteWarning"));
                        theme::input(ui, name, &t("account.deleteConfirm"));
                        theme::password_input(ui, password, &t("settings.oldPassword"));
                        theme::input(ui, code, &t("account.deleteCode"));
                        message(ui, &sub_message);
                        let (cancel, ok) = buttons(ui, t("account.deleteButton"), true);
                        close = cancel;
                        if ok && !busy {
                            if name.trim().to_lowercase() != me.username.to_lowercase() {
                                error = Some(t("account.deleteNameMismatch"));
                            } else if password.is_empty() {
                                error = Some(t("twofa.needPassword"));
                            } else {
                                set_busy = true;
                                cmds.push(Cmd::DeleteAccount {
                                    password: password.clone(),
                                    code: code.chars().filter(|c| !c.is_whitespace()).collect(),
                                });
                            }
                        }
                    }
                    Sub::AskPassword {
                        purpose,
                        password,
                        code,
                    } => {
                        heading(ui, t("pwPrompt.title"));
                        let removing =
                            matches!(purpose, Purpose::TotpRemove | Purpose::PasskeyRemove(_));
                        ui.label(
                            RichText::new(t(match purpose {
                                Purpose::Codes => "pwPrompt.codes",
                                _ => "pwPrompt.twofa",
                            }))
                            .color(p.text),
                        );
                        theme::password_input(ui, password, &t("settings.oldPassword"))
                            .request_focus();
                        if removing {
                            theme::input(ui, code, &t("account.deleteCode"));
                            theme::hint(ui, &t("twofa.codeNeeded"));
                        }
                        message(ui, &sub_message);
                        let (cancel, ok) = buttons(ui, t("pwPrompt.confirm"), false);
                        close = cancel;
                        if (ok || enter) && !busy {
                            if password.is_empty() {
                                error = Some(t("twofa.needPassword"));
                            } else {
                                set_busy = true;
                                let password = password.clone();
                                let code: String =
                                    code.chars().filter(|c| !c.is_whitespace()).collect();
                                cmds.push(match purpose.clone() {
                                    Purpose::TotpSetup => Cmd::TotpSetup { password },
                                    Purpose::PasskeyAdd => Cmd::PasskeyAdd {
                                        password,
                                        name: t("twofa.passkeyDefault"),
                                    },
                                    Purpose::TotpRemove => Cmd::TwofaRemove {
                                        passkey: None,
                                        password,
                                        code,
                                    },
                                    Purpose::PasskeyRemove(id) => Cmd::TwofaRemove {
                                        passkey: Some(id),
                                        password,
                                        code,
                                    },
                                    Purpose::Codes => Cmd::GenerateCodes { password },
                                });
                            }
                        }
                    }
                    Sub::LinkCode => {
                        heading(ui, t("link.enterCode"));
                        ui.label(RichText::new(t("link.enterCodeText")).color(p.text));
                        theme::input(ui, &mut state.link_code, "ABCD-EFGH").request_focus();
                        let (cancel, ok) = buttons(ui, t("link.continue"), false);
                        close = cancel;
                        if (ok || enter) && !state.link_code.trim().is_empty() {
                            cmds.push(Cmd::FindLink(state.link_code.trim().to_string()));
                            close = true;
                        }
                    }
                    Sub::Handover(choice) => {
                        heading(ui, t("devices.handoverTitle"));
                        ui.label(RichText::new(t("devices.handoverText")).color(p.text));
                        for device in devices.iter().filter(|d| d.approved && !d.current) {
                            let name = device
                                .user_agent
                                .as_deref()
                                .map(device_name)
                                .unwrap_or_else(|| "?".into());
                            let on = choice.as_deref() == Some(device.id.as_str());
                            ui.horizontal(|ui| {
                                let glyph = if on { icon::RADIO_ON } else { icon::RADIO_OFF };
                                let color = if on { p.accent_soft } else { p.muted };
                                let a = ui.add(
                                    egui::Label::new(theme::icon_text(glyph, 20.0).color(color))
                                        .sense(egui::Sense::click()),
                                );
                                let b = ui.add(
                                    egui::Label::new(RichText::new(name).color(p.text))
                                        .sense(egui::Sense::click()),
                                );
                                if a.clicked() || b.clicked() {
                                    *choice = Some(device.id.clone());
                                }
                            });
                        }
                        message(ui, &sub_message);
                        let (cancel, ok) = buttons(ui, t("devices.choose"), false);
                        close = cancel;
                        if ok {
                            match choice.clone() {
                                Some(id) => {
                                    cmds.push(Cmd::LogoutHandover(id));
                                    close = true;
                                }
                                None => error = Some(t("devices.handoverText")),
                            }
                        }
                    }
                }
            });
        if set_busy {
            state.busy = true;
            state.sub_message = (String::new(), false);
        }
        if let Some(error) = error {
            state.sub_message = (error, true);
        }
        if close || (escape && !busy) {
            state.sub = None;
            state.sub_message = (String::new(), false);
            state.busy = false;
        }
    }
}
