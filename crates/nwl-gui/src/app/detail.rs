//! One app's details, beside the application list (or in its place in a
//! narrow window): what it does now, what restricts it and why, who it talks
//! to.

use super::*;
use crate::status::{self, Tone};
use crate::words;

impl NwlApp {
    /// `beside`: next to the list, else in its place.
    pub(super) fn app_detail(&mut self, ui: &mut Ui, id: &AppId, view: Option<&AppView>, beside: bool) {
        if !beside && ui.button("← All applications").clicked() {
            self.expanded = None;
        }
        let Some(a) = view else {
            ui.strong(id.display_name());
            ui.weak("It isn't using the network any more.");
            ui.horizontal(|ui| {
                if ui.button("Usage over time").clicked() {
                    self.show_history(Some(id.clone()));
                }
                if beside && ui.button("Close").clicked() {
                    self.expanded = None;
                }
            });
            return;
        };
        let icons = self.icon_uris.clone();
        let (row, history, rules, conns, remotes, admin, may_add) = {
            let d = lock(&self.data);
            let about = |r: &&Rule| a.rules.contains(&r.id) || a.off_rules.contains(&r.id);
            let rules: Vec<Rule> = d.rules.iter().filter(about).cloned().collect();
            let conns: Vec<ConnView> = d
                .connections
                .iter()
                .filter(|c| c.app.as_ref() == Some(&a.app) && c.conn.key.remote.is_some())
                .cloned()
                .collect();
            let history = d.app_history.get(&a.app).cloned().unwrap_or_default();
            let remotes = if d.remotes_app.as_ref() == Some(id) { d.remotes.clone() } else { vec![] };
            (AppRow::new(&d, a), history, rules, conns, remotes, d.is_admin(), d.may_add_rules())
        };
        let mut action: Option<AppAction> = None;
        let mut conn_action = None;
        let mut rule_op: Option<(Rule, RuleOp)> = None;
        end_first(ui, |ui| {
            if beside && icon_button(ui, "×", "Close the details (Esc)").clicked() {
                self.expanded = None;
            }
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                app_cell(ui, &a.name, &a.app.0, Some(&a.app.0), &icons, false);
            });
        });
        ui.add_space(4.0);
        egui::ScrollArea::vertical().id_salt(("detail", id)).auto_shrink([false, false]).show(ui, |ui| {
            ui.set_max_width(ui.available_width() - 8.0);
            if let Some(op) = self.status_card(ui, &row) {
                rule_op = Some(op);
            }
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                let limit = ui.add_enabled(admin, egui::Button::new("Limit…"));
                if limit.on_disabled_hover_text(NOT_ADMIN).clicked() {
                    action = Some(AppAction::Limit);
                }
                // The card above has a button for it otherwise.
                let own_quota = row.status.quota.as_ref().is_some_and(|q| row.status.rule == Some(q.rule));
                if !own_quota && ui.add_enabled(may_add, egui::Button::new("Quota…")).clicked() {
                    action = Some(AppAction::Quota);
                }
                let gap = ui.spacing().item_spacing.x;
                let chosen = block_controls(ui, &row, admin, true);
                ui.spacing_mut().item_spacing.x = gap;
                if let Some(chosen) = chosen {
                    action = Some(chosen);
                }
                if let Some(chosen) = app_menu_button(ui, &row, admin, may_add, false) {
                    action = Some(chosen);
                }
            });
            ui.add_space(8.0);
            sparkline(ui, &history, egui::vec2(ui.available_width(), 40.0));
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(format!("↓ {}", rate(a.rate_down))).strong().color(ink(col_down())));
                ui.label(RichText::new(format!("↑ {}", rate(a.rate_up))).strong().color(ink(col_up())));
                ui.weak(format!("· {} since start", format_bytes(a.total_up + a.total_down)));
                if link(ui, "Usage over time").clicked() {
                    action = Some(AppAction::History);
                }
            });

            // The one the status is about is up there, with its buttons.
            let explained = row.status.rule.filter(|_| row.status.tone != Tone::Quiet);
            let others = rules.iter().filter(|r| Some(r.id) != explained).count();
            if others > 0 {
                section(
                    ui,
                    if explained.is_some() { "Other rules for this app" } else { "Rules for this app" },
                );
            } else {
                ui.add_space(6.0);
            }
            {
                let d = lock(&self.data);
                let names = words::Names::of(d.apps());
                for r in rules.iter().filter(|r| Some(r.id) != explained) {
                    if let Some(op) = rule_row(ui, &d, r, &names, None, &[]) {
                        rule_op = Some((r.clone(), op));
                    }
                }
            }
            ui.horizontal_wrapped(|ui| {
                ui.weak("Something it can't reach?");
                if link(ui, "Check whether a rule is why").clicked() {
                    action = Some(AppAction::Test);
                }
            });

            section(ui, "Talks to");
            remotes_list(ui, &remotes);

            section(ui, &format!("Open connections · {}", conns.len()));
            if conns.is_empty() {
                ui.weak("None right now.");
            }
            conn_action = conn_list(ui, &conns, false, admin);

            ui.add_space(8.0);
            egui::CollapsingHeader::new("About the program").id_salt("program").show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.add(egui::Label::new(RichText::new(&a.app.0).monospace().small()).wrap());
                    if ui.small_button("Copy").on_hover_text("Copy the path").clicked() {
                        action = Some(AppAction::CopyPath);
                    }
                });
                let pids: Vec<String> = a.pids.iter().take(12).map(u32::to_string).collect();
                if !pids.is_empty() {
                    let more = if a.pids.len() > 12 { ", …" } else { "" };
                    ui.weak(format!("Running as process {}{more}", pids.join(", ")));
                }
                // Its fingerprint: changes when the program is updated or replaced.
                if let Some(sha) = &a.sha256 {
                    ui.horizontal_wrapped(|ui| {
                        ui.weak("Fingerprint (SHA-256)");
                        ui.monospace(RichText::new(&sha[..16.min(sha.len())]).small()).on_hover_text(sha);
                        if ui.small_button("Copy").on_hover_text("Copy the whole fingerprint").clicked() {
                            ui.ctx().copy_text(sha.clone());
                        }
                        if let Some(t) = a.program_since.and_then(|t| chrono::DateTime::from_timestamp(t, 0))
                        {
                            let day = t.with_timezone(&chrono::Local).format("%-d %b %Y");
                            ui.weak(format!("the same since {day}"));
                        }
                    });
                }
            });
            ui.add_space(8.0);
        });
        if let Some(action) = action {
            let ctx = ui.ctx().clone();
            self.app_action(&ctx, &row, action);
        }
        if let Some(action) = conn_action {
            self.conn_action(action);
        }
        if let Some((rule, op)) = rule_op {
            self.rule_op(&rule, 0, op);
        }
    }

    /// What restricts the app now, why, and what to do about that rule.
    /// Nothing when it isn't restricted.
    fn status_card(&self, ui: &mut Ui, row: &AppRow) -> Option<(Rule, RuleOp)> {
        let s = &row.status;
        if s.tone == Tone::Quiet {
            let text =
                if s.detail.is_empty() { s.text.clone() } else { format!("{} · {}", s.text, s.detail) };
            ui.weak(text);
            return None;
        }
        let color = tone_color(s.tone);
        let fill = crate::theme::tint(color);
        let d = lock(&self.data);
        let rule = d.rule(s.rule);
        let mut op = None;
        egui::Frame::new().fill(fill).corner_radius(8).inner_margin(egui::Margin::symmetric(10, 8)).show(
            ui,
            |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 3.0;
                // Shown only with the rule it belongs to, which then has the figures.
                let quota = s.quota.as_ref().filter(|q| s.rule == Some(q.rule));
                let head = if s.detail.is_empty() || quota.is_some_and(|q| !q.exhausted) {
                    s.text.clone()
                } else {
                    format!("{} · {}", s.text, s.detail)
                };
                let head = format!("{} {head}", tone_symbol(s.tone));
                ui.label(RichText::new(head).strong().color(crate::theme::ink(color, fill)));
                if row.view.waiting {
                    ui.label("It's new. Nothing gets through until you allow it.");
                }
                let Some(r) = rule else { return };
                let names = words::Names::of(d.apps());
                let sentence = words::sentence(r, &names);
                let named = if r.name.is_empty() { String::new() } else { format!(" “{}”", r.name) };
                use status::Force;
                ui.label(match status::force(&d, r.id) {
                    Force::Yes | Force::Applying => format!("Because of the rule{named}: {sentence}."),
                    Force::Gap(_) => format!("The rule{named} can't be fully enforced. It says: {sentence}."),
                    _ => format!("The rule{named} isn't in force. It says: {sentence}."),
                });
                let others = d.apps().iter().filter(|b| b.app != row.view.app && b.rules.contains(&r.id));
                let others: Vec<&str> = others.map(|b| b.name.as_str()).take(4).collect();
                if r.matcher.app.is_none() {
                    ui.label("⚠ This rule is for every app: changing it changes them all.");
                } else if !others.is_empty() {
                    ui.label(format!(
                        "⚠ It also covers {}: changing it changes them too.",
                        others.join(", ")
                    ));
                }
                if let Some(q) = quota {
                    quota_line(ui, q);
                }
                if d.may_change(r) {
                    ui.horizontal_wrapped(|ui| {
                        let edit = if status::own_quota(&d, &row.view).is_some_and(|q| q.id == r.id) {
                            "Change the quota…"
                        } else {
                            "Edit the rule…"
                        };
                        if ui.button(edit).clicked() {
                            op = Some((r.clone(), RuleOp::Edit));
                        }
                        if ui.button("Turn it off").on_hover_text("Keeps the rule, for later").clicked() {
                            op = Some((r.clone(), RuleOp::Enable(false)));
                        }
                        if ui.button("Remove it").clicked() {
                            op = Some((r.clone(), RuleOp::Delete));
                        }
                    });
                }
            },
        );
        op
    }
}

fn section(ui: &mut Ui, title: &str) {
    ui.add_space(12.0);
    ui.label(RichText::new(title).strong());
    ui.add_space(2.0);
}
