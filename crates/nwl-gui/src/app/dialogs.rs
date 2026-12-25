//! Dialogs that belong to no tab: settings, About, and the question about a
//! new app.

use super::*;

/// Text sizes offered in the settings, as zoom factors.
const TEXT_SIZES: [(u32, &str, usize); 4] =
    [(90, "Small", 0), (100, "Normal", 0), (115, "Large", 0), (135, "Larger", 0)];

impl NwlApp {
    pub(super) fn settings_window(&mut self, ctx: &egui::Context) {
        if !self.show_settings {
            return;
        }
        let mut open = true;
        open &= dialog(ctx, "settings", "Settings", 560.0, |ui| {
            self.daemon_settings(ui);
            self.driver_settings(ui);
            // Notifications and startup are the desktop app's; a browser tab
            // has neither.
            if cfg!(not(target_arch = "wasm32")) {
                self.desktop_settings(ui);
            }
            heading(ui, "Appearance");
            if let Some(theme) = theme_choices(ui, &self.theme) {
                self.set_theme(theme);
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                // As tall as the choices, so the words line up.
                ui.set_min_height(34.0);
                ui.label("Text size");
                let mut size = (self.zoom * 100.0).round() as u32;
                if segmented(ui, &mut size, &TEXT_SIZES) {
                    self.zoom = size as f32 / 100.0;
                    ui.ctx().set_zoom_factor(self.zoom);
                    self.report(crate::prefs::save("text-size", &self.zoom.to_string()));
                }
            });
        });
        self.show_settings = open;
    }

    /// Asking about new apps, and who else may use the dashboard: the
    /// daemon's settings, an administrator's.
    fn daemon_settings(&mut self, ui: &mut Ui) {
        let (settings, unix_accounts, holds) = {
            let d = lock(&self.data);
            let settings = d.settings.clone().filter(|_| d.is_admin() && d.connected);
            (settings, d.session.as_ref().is_some_and(|s| s.uid.is_some()), d.can("ask_first_packet"))
        };
        let Some(before) = settings else { return };
        let mut s = before.clone();
        heading(ui, "New apps");
        checkbox(ui, &mut s.ask_new_apps, RichText::new("Ask before new apps use the network").strong());
        ui.weak(if holds {
            "An app using the network for the first time is held until you allow it."
        } else {
            "An app using the network for the first time is blocked until you allow it. It is noticed \
             within a second, so its very first packets may get through."
        });
        if s.ask_new_apps {
            ui.indent("ask-system", |ui| {
                checkbox(ui, &mut s.ask_system_services, "Also ask about system services").on_hover_text(
                    "Programs run by the system (root or system accounts; on Windows, programs in the \
                     Windows folder).",
                );
                if s.ask_system_services {
                    ui.colored_label(
                        ink(col_accent()),
                        "⚠ Holding the network service, time sync or the DNS resolver until you answer can \
                         take this computer offline.",
                    );
                }
            });
        }
        heading(ui, "Other accounts on this computer");
        checkbox(ui, &mut s.local_viewers, "Can see apps, traffic and rules").on_hover_text(
            "They see what every app connects to, which is private. They can't change anything.",
        );
        // Per-account rules need accounts the firewall can tell apart (Unix:
        // the session has a uid).
        if unix_accounts {
            checkbox(ui, &mut s.local_members, "Can also block and limit their own traffic").on_hover_text(
                "Watch, and add or change blocks, limits and quotas that cover only their own account's \
                 traffic (at most 20 rules each). They can't allow anything or change your rules.",
            );
        }
        let done = if s.ask_new_apps != before.ask_new_apps {
            if s.ask_new_apps {
                "New apps will wait for your answer"
            } else {
                "New apps are allowed"
            }
        } else if s.ask_system_services != before.ask_system_services {
            if s.ask_system_services {
                "System services will wait for your answer too"
            } else {
                "System services are allowed"
            }
        } else if (s.local_viewers, s.local_members) != (before.local_viewers, before.local_members) {
            match (s.local_viewers, s.local_members) {
                (_, true) => "Other accounts can manage their own traffic",
                (true, false) => "Other accounts can watch",
                (false, false) => "Only administrators can use the dashboard",
            }
        } else {
            return;
        };
        self.act("PUT", "/api/settings", serde_json::to_value(&s).ok(), done);
    }

    /// Notifications and starting at login.
    fn desktop_settings(&mut self, ui: &mut Ui) {
        let (mut settings, error) = {
            let d = lock(&self.data);
            (d.notify.clone(), d.notify_error.clone())
        };
        let before = settings.clone();
        let mut autostart = self.autostart;
        heading(ui, "Notifications");
        checkbox(ui, &mut settings.enabled, RichText::new("Show desktop notifications").strong());
        ui.add_enabled_ui(settings.enabled, |ui| {
            ui.indent("kinds", |ui| {
                checkbox(ui, &mut settings.new_app, "An app uses the network for the first time");
                checkbox(ui, &mut settings.traffic_spike, "An app moves far more data than usual");
                checkbox(ui, &mut settings.quota_warning, "A quota passes 80%");
                checkbox(ui, &mut settings.quota_exhausted, "A quota is used up");
                checkbox(ui, &mut settings.enforcement, "Rules stop (or start again) being applied");
                checkbox(ui, &mut settings.network, "You join a metered network, or network rules switch");
                checkbox(ui, &mut settings.program_changed, "An app's program changes (updated or replaced)");
            });
        });
        ui.weak("Only events from now on; past events stay in the Events tab.");
        if let Some(e) = &error {
            ui.colored_label(ink(col_bad()), format!("⚠ Notification service: {e}"));
        }
        #[cfg(not(target_arch = "wasm32"))]
        if ui.button("Send a test notification").clicked() {
            let result = crate::notify::show("NattoWok Limiter", "Notifications are working.");
            lock(&self.data).notify_error = result.err();
        }
        heading(ui, "Startup");
        checkbox(ui, &mut autostart, "Start NattoWok Limiter when I log in");
        ui.weak("It starts in the tray. Without a tray, the window opens.");
        if autostart != self.autostart {
            match crate::autostart::set(autostart) {
                Ok(()) => self.autostart = autostart,
                Err(e) => self.report(Err(e)),
            }
        }
        if settings != before {
            let saved = settings.save();
            lock(&self.data).notify = settings;
            self.report(saved);
        }
    }

    /// Name, version, copyright, license and where the source is.
    pub(super) fn about_window(&mut self, ctx: &egui::Context) {
        if !self.show_about {
            return;
        }
        let service = {
            let d = lock(&self.data);
            d.status.as_ref().filter(|_| d.connected).map(|s| (s.version.clone(), s.enforcement.clone()))
        };
        self.show_about = dialog(ctx, "about", "About NattoWok Limiter", 480.0, |ui| {
            ui.strong(format!("Version {}", env!("CARGO_PKG_VERSION")));
            ui.label("See which apps use your network, then block or limit them.");
            ui.add_space(6.0);
            for line in nwl_core::NOTICE.lines() {
                ui.label(line);
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                web_link(ui, "Source code", nwl_core::SOURCE);
                ui.label("·");
                web_link(ui, "License text", "https://www.gnu.org/licenses/gpl-3.0.html");
            });
            ui.add_space(6.0);
            egui::CollapsingHeader::new("The service").id_salt("about-service").show(ui, |ui| {
                ui.weak(format!("At {}", self.client.base()));
                match service {
                    Some((version, e)) => {
                        ui.weak(format!(
                            "nwld {version}, watching by {}, enforcing by {}",
                            e.monitor, e.enforcer
                        ));
                    }
                    None => drop(ui.weak("Not answering")),
                }
            });
        });
    }

    /// Asks about the oldest app waiting to use the network: a card in the
    /// corner, so what the app is doing can be looked up first.
    pub(super) fn prompt_window(&mut self, ctx: &egui::Context) {
        let (prompt, more, conns) = {
            let d = lock(&self.data);
            // Only an administrator can answer.
            let prompts = d.overview.as_ref().map(|o| o.prompts.as_slice()).filter(|_| d.is_admin());
            let mut due = prompts.unwrap_or_default().iter().filter(|p| p.since > self.ask_later);
            let Some(p) = due.next().cloned() else { return };
            let more = due.count();
            let conns: Vec<ConnView> = d
                .connections
                .iter()
                .filter(|c| c.app.as_ref() == Some(&p.app) && c.conn.key.remote.is_some())
                .cloned()
                .collect();
            (p, more, conns)
        };
        // A dialog in front comes first.
        if ctx.memory(|m| m.top_modal_layer().is_some()) {
            return;
        }
        let p = prompt;
        let icons = self.icon_uris.clone();
        let palette = crate::theme::current();
        let mut answer = None;
        let mut details = false;
        let mut later = false;
        let width = (ctx.content_rect().width() - 60.0).min(400.0);
        egui::Window::new("A new app wants to go online")
            .id(egui::Id::new("prompt"))
            .title_bar(false)
            .resizable(false)
            .frame(
                egui::Frame::window(&ctx.global_style())
                    .stroke(Stroke::new(1.5, palette.accent))
                    .inner_margin(16),
            )
            .anchor(egui::Align2::RIGHT_BOTTOM, [-14.0, -44.0])
            .show(ctx, |ui| {
                ui.set_width(width);
                ui.label(RichText::new("A new app wants to go online").strong().size(16.0));
                ui.add_space(4.0);
                app_cell(ui, &p.name, &p.app.0, Some(&p.app.0), &icons, false);
                ui.add_space(4.0);
                let mut hosts: Vec<String> = conns
                    .iter()
                    .filter_map(|c| {
                        let remote = c.conn.key.remote?;
                        let host = c.domain.clone().or(c.remote_host.clone());
                        Some(host.unwrap_or_else(|| remote.ip().to_string()))
                    })
                    .collect();
                hosts.sort();
                hosts.dedup();
                let mins = (chrono::Utc::now().timestamp_millis() - p.since) / 60_000;
                let since =
                    if mins < 1 { "just now".to_string() } else { format!("{} ago", plural(mins, "minute")) };
                ui.label(format!("First seen {since}. It's on hold until you decide."));
                if !hosts.is_empty() {
                    let rest = if hosts.len() > 3 {
                        format!(" and {} more", hosts.len() - 3)
                    } else {
                        String::new()
                    };
                    hosts.truncate(3);
                    ui.label(format!("Trying to reach {}{rest}.", hosts.join(", ")));
                }
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    use nwl_core::api::Answer;
                    if ui.add(primary("Allow")).on_hover_text("Allow it from now on").clicked() {
                        answer = Some(Answer::Allow);
                    }
                    if ui.add(danger("Block")).on_hover_text("Adds a block rule for it").clicked() {
                        answer = Some(Answer::Block);
                    }
                    if ui.button("Allow this time").on_hover_text("Ask again after a restart").clicked() {
                        answer = Some(Answer::Once);
                    }
                    // Decide for a while: asked again once the time is up.
                    ui.menu_button("For a while…", |ui| {
                        for secs in [900, 3600, 28_800] {
                            let how = crate::actions::how_long(secs);
                            if ui.button(format!("Allow for {how}")).clicked() {
                                answer = Some(Answer::AllowFor(secs));
                            }
                        }
                        ui.separator();
                        for secs in [900, 3600, 28_800] {
                            let how = crate::actions::how_long(secs);
                            if ui.button(format!("Block for {how}")).clicked() {
                                answer = Some(Answer::BlockFor(secs));
                            }
                        }
                    })
                    .response
                    .on_hover_text("Allow or block it for a while, then ask again");
                });
                ui.horizontal_wrapped(|ui| {
                    details = link(ui, "See what it's doing").clicked();
                    ui.weak("·");
                    later = link(ui, "Later")
                        .on_hover_text("Keep new apps on hold and answer when you like")
                        .clicked();
                    if more > 0 {
                        ui.weak(format!("· {more} more waiting after this one"));
                    }
                });
            });
        if details {
            self.show_app(p.app.clone());
        }
        if later {
            let d = lock(&self.data);
            let prompts = d.overview.iter().flat_map(|o| &o.prompts);
            self.ask_later = prompts.map(|p| p.since).max().unwrap_or(p.since);
        }
        if let Some(answer) = answer {
            let target =
                crate::actions::Target { app: p.app.clone(), name: p.name.clone(), block: None, limit: None };
            self.quick_action(&target, &crate::actions::QuickAction::Answer(answer));
        }
    }
}

pub(super) fn heading(ui: &mut Ui, title: &str) {
    ui.add_space(8.0);
    ui.label(RichText::new(title).strong().size(16.0));
    ui.add_space(2.0);
}
