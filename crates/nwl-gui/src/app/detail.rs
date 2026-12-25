//! One app's details, beside the application list (or in its place in a
//! narrow window): what it does now, which rules cover it, who it talks to.

use super::*;
use crate::actions::QuickAction;

impl NwlApp {
    /// `beside`: next to the list, else in its place.
    pub(super) fn app_detail(&mut self, ui: &mut Ui, id: &AppId, view: Option<&AppView>, beside: bool) {
        if beside {
            ui.horizontal(|ui| {
                ui.label(RichText::new("DETAILS").small().strong().weak());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if icon_button(ui, "×", "Close the details (Esc)").clicked() {
                        self.expanded = None;
                    }
                });
            });
        } else if ui.button("← All applications").clicked() {
            self.expanded = None;
        }
        ui.add_space(4.0);
        let Some(a) = view else {
            ui.strong(id.display_name());
            ui.weak("It isn't using the network any more.");
            if ui.button("Show its history").clicked() {
                self.show_history(Some(id.clone()));
            }
            return;
        };
        let icons = self.icon_uris.clone();
        let (history, rules, quota, conns, remotes, admin, may_add) = {
            let d = lock(&self.data);
            let rules: Vec<Rule> = d.rules.iter().filter(|r| a.rules.contains(&r.id)).cloned().collect();
            let quotas = d.overview.as_ref().map(|o| o.quotas.as_slice()).unwrap_or_default();
            let quota = app_quota(&a.rules, quotas).cloned();
            let conns: Vec<ConnView> = d
                .connections
                .iter()
                .filter(|c| c.app.as_ref() == Some(&a.app) && c.conn.key.remote.is_some())
                .cloned()
                .collect();
            let history = d.app_history.get(&a.app).cloned().unwrap_or_default();
            let remotes = if d.remotes_app.as_ref() == Some(id) { d.remotes.clone() } else { vec![] };
            (history, rules, quota, conns, remotes, d.is_admin(), d.may_add_rules())
        };
        let mut action: Option<AppAction> = None;
        let mut conn_action = None;
        let mut open_rule = None;
        egui::ScrollArea::vertical().id_salt(("detail", id)).auto_shrink([false, false]).show(ui, |ui| {
            app_cell(ui, &a.name, &a.app.0, &a.app.0, a.blocked, None, &icons, false);
            ui.add_space(6.0);
            sparkline(ui, &history, egui::vec2(ui.available_width() - 12.0, 44.0));
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(format!("↓ {}", rate(a.rate_down))).strong().color(ink(col_down())));
                ui.label(RichText::new(format!("↑ {}", rate(a.rate_up))).strong().color(ink(col_up())));
                ui.weak(format!("· {} this session", format_bytes(a.total_up + a.total_down)));
            });
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                let blocked = a.block_rule.is_some();
                let button = if blocked { danger("Unblock") } else { egui::Button::new("Block") };
                let block = ui.add_enabled(admin, button).on_disabled_hover_text(NOT_ADMIN);
                if block.clicked() {
                    let quick = if blocked { QuickAction::Unblock } else { QuickAction::Block };
                    action = Some(AppAction::Quick(quick));
                }
                let limit = ui.add_enabled(admin, egui::Button::new("Limit speed…"));
                if limit.on_disabled_hover_text(NOT_ADMIN).clicked() {
                    action = Some(AppAction::Limit);
                }
                if ui.add_enabled(may_add, egui::Button::new("Cap data…")).clicked() {
                    action = Some(AppAction::Cap);
                }
                if let Some(chosen) = app_menu_button(ui, a, admin, may_add) {
                    action = Some(chosen);
                }
            });

            section(ui, "Rules for this app");
            if a.waiting {
                ui.colored_label(
                    ink(col_accent()),
                    "⏳ On hold until you answer whether it may use the network.",
                );
            }
            if rules.is_empty() && !a.waiting {
                ui.weak("None. Rules for all apps still apply.");
            }
            for r in &rules {
                ui.horizontal_wrapped(|ui| {
                    action_badge(ui, r);
                    let title = if r.name.is_empty() { r.action_summary() } else { r.name.clone() };
                    let text = if r.enabled { RichText::new(&title) } else { RichText::new(&title).weak() };
                    if link(ui, text).on_hover_text("Show it in the Rules tab").clicked() {
                        open_rule = Some(r.id);
                    }
                    let state = if r.enabled { r.action_summary() } else { "off".into() };
                    if state != title {
                        ui.weak(RichText::new(state).small());
                    }
                });
            }
            if let Some(q) = &quota {
                ui.horizontal_wrapped(|ui| {
                    let color = quota_color(q);
                    quota_bar(ui, 120.0, q.used as f32 / q.limit.max(1) as f32, color);
                    ui.label(RichText::new(quota_text(q)).small().color(ink(color)));
                    if let Some(f) = quota_forecast(q) {
                        ui.weak(RichText::new(format!("· {f}")).small());
                    }
                });
            }

            section(ui, "Talks to");
            remotes_list(ui, &remotes);

            section(ui, &format!("Open connections · {}", conns.len()));
            if conns.is_empty() {
                ui.weak("None right now.");
            }
            conn_action = conn_list(ui, &conns, false, admin);

            section(ui, "Program");
            let pids: Vec<String> = a.pids.iter().take(12).map(u32::to_string).collect();
            if !pids.is_empty() {
                let more = if a.pids.len() > 12 { ", …" } else { "" };
                ui.weak(format!("Running as process {}{more}", pids.join(", ")));
            }
            // Its fingerprint: changes when the program is updated or replaced.
            if let Some(sha) = &a.sha256 {
                ui.horizontal_wrapped(|ui| {
                    ui.weak("SHA-256");
                    ui.monospace(RichText::new(&sha[..16.min(sha.len())]).small()).on_hover_text(sha);
                    if ui.small_button("Copy").on_hover_text("Copy the whole fingerprint").clicked() {
                        ui.ctx().copy_text(sha.clone());
                    }
                    if let Some(since) = a.program_since.and_then(|t| chrono::DateTime::from_timestamp(t, 0))
                    {
                        let day = since.with_timezone(&chrono::Local).format("%Y-%m-%d");
                        ui.weak(format!("since {day}"));
                    }
                });
            }
            ui.add_space(8.0);
        });
        if let Some(action) = action {
            let ctx = ui.ctx().clone();
            self.app_action(&ctx, a, action);
        }
        if let Some(action) = conn_action {
            self.conn_action(action);
        }
        if let Some(id) = open_rule {
            self.show_rule(id);
        }
    }
}

fn section(ui: &mut Ui, title: &str) {
    ui.add_space(12.0);
    ui.label(RichText::new(title).strong());
    ui.add_space(2.0);
}
