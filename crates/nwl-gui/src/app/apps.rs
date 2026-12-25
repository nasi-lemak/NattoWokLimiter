//! The Applications tab: the app table, what a new user sees first, and the
//! speed-limit and data-cap dialogs. An app's details are in `detail`.

use super::*;
use crate::actions::QuickAction;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum AppCol {
    Name,
    Down,
    Up,
    Session,
    Conns,
}

impl AppCol {
    const ALL: [(AppCol, &'static str); 5] = [
        (AppCol::Name, "name"),
        (AppCol::Down, "down"),
        (AppCol::Up, "up"),
        (AppCol::Session, "session"),
        (AppCol::Conns, "conns"),
    ];
}

/// The saved order of the app table, as `column` or `column-desc`.
pub(super) fn load_app_sort() -> Sort<AppCol> {
    let saved = crate::prefs::load("apps-sort")?;
    let (name, desc) = saved.strip_suffix("-desc").map_or((saved.as_str(), false), |n| (n, true));
    AppCol::ALL.iter().find(|(_, n)| *n == name).map(|(c, _)| (*c, desc))
}

fn save_app_sort(sort: Sort<AppCol>) -> Result<(), String> {
    let name = |c: AppCol| AppCol::ALL.iter().find(|(k, _)| *k == c).map_or("", |(_, n)| n);
    let text =
        sort.map_or(String::new(), |(c, desc)| format!("{}{}", name(c), if desc { "-desc" } else { "" }));
    crate::prefs::save("apps-sort", &text)
}

fn sort_apps(apps: &mut [AppView], sort: Sort<AppCol>) {
    let Some((col, desc)) = sort else { return };
    // Stable, so equal rows keep the daemon's order.
    apps.sort_by(|a, b| {
        let order = match col {
            AppCol::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
            AppCol::Down => a.rate_down.cmp(&b.rate_down),
            AppCol::Up => a.rate_up.cmp(&b.rate_up),
            AppCol::Session => (a.total_up + a.total_down).cmp(&(b.total_up + b.total_down)),
            AppCol::Conns => a.connections.cmp(&b.connections),
        };
        if desc {
            order.reverse()
        } else {
            order
        }
    });
}

/// What can be done with an app, from its row, its menu or its details.
#[derive(Clone)]
pub(super) enum AppAction {
    Quick(QuickAction),
    /// Open or close its details.
    Toggle,
    Limit,
    Cap,
    /// A new rule with the app filled in.
    Rule,
    Test,
    History,
    CopyPath,
}

pub(super) const NOT_ADMIN: &str = "Only an administrator can block or limit an app for everyone; \
    your own blocks and limits are in the Rules tab";

/// Everything else that can be done with an app.
pub(super) fn app_menu(ui: &mut Ui, a: &AppView, admin: bool, may_add: bool) -> Option<AppAction> {
    let mut out = None;
    let mut item = |ui: &mut Ui, label: &str, action: AppAction| {
        if ui.button(label).clicked() {
            out = Some(action);
            ui.close();
        }
    };
    ui.set_min_width(190.0);
    if admin {
        if a.block_rule.is_some() {
            item(ui, "Unblock", AppAction::Quick(QuickAction::Unblock));
        } else {
            item(ui, "Block", AppAction::Quick(QuickAction::Block));
            for secs in [900, 3600, 28_800] {
                let label = format!("Block for {}", crate::actions::how_long(secs));
                item(ui, &label, AppAction::Quick(QuickAction::BlockFor(secs)));
            }
        }
        ui.separator();
        item(ui, "Limit speed…", AppAction::Limit);
    }
    if may_add {
        item(ui, "Cap data…", AppAction::Cap);
        item(ui, "New rule for this app…", AppAction::Rule);
        ui.separator();
    }
    item(ui, "Test a connection…", AppAction::Test);
    item(ui, "Show its history", AppAction::History);
    item(ui, "Copy the path", AppAction::CopyPath);
    out
}

/// "⋯", opening [`app_menu`].
pub(super) fn app_menu_button(ui: &mut Ui, a: &AppView, admin: bool, may_add: bool) -> Option<AppAction> {
    // Keyed by the app, not the row: rows re-sort every second.
    ui.push_id(&a.app, |ui| {
        let menu = ui.menu_button("⋯", |ui| app_menu(ui, a, admin, may_add));
        named(menu.response, &format!("More for {}", a.name)).on_hover_text("More");
        menu.inner.flatten()
    })
    .inner
}

pub(super) struct LimitDialog {
    pub(super) app: AppId,
    pub(super) name: String,
    pub(super) rule: Option<u64>,
    pub(super) down: String,
    pub(super) up: String,
    pub(super) error: Option<String>,
    /// Just opened: the cursor goes in the first field.
    pub(super) fresh: bool,
}

/// "Cap data": a quota rule for one app. Holds the rule form, so an existing
/// quota keeps the conditions this short dialog doesn't show.
pub(super) struct CapDialog {
    pub(super) name: String,
    pub(super) form: RuleForm,
    pub(super) slow: bool,
    pub(super) fresh: bool,
}

/// A row of values to pick for a text field.
fn suggestions(ui: &mut Ui, values: &[&str], text: &mut String) {
    ui.horizontal_wrapped(|ui| {
        for v in values {
            if ui.selectable_label(text.trim() == *v, *v).clicked() {
                *text = v.to_string();
            }
        }
    });
}

impl NwlApp {
    pub(super) fn app_action(&mut self, ctx: &egui::Context, a: &AppView, action: AppAction) {
        match action {
            AppAction::Quick(q) => self.quick_action(&a.into(), &q),
            AppAction::Toggle => {
                self.expanded =
                    if self.expanded.as_ref() == Some(&a.app) { None } else { Some(a.app.clone()) }
            }
            AppAction::Limit => {
                let (down, up) = match lock(&self.data).rule(a.limit_rule).map(|r| &r.action) {
                    Some(Action::Limit { download, upload }) => {
                        let text = |r: &Option<Rate>| r.map(|r| exact_rate(r.0)).unwrap_or_default();
                        (text(download), text(upload))
                    }
                    _ => Default::default(),
                };
                self.limit = Some(LimitDialog {
                    app: a.app.clone(),
                    name: a.name.clone(),
                    rule: a.limit_rule,
                    down,
                    up,
                    error: None,
                    fresh: true,
                });
            }
            AppAction::Cap => {
                let d = lock(&self.data);
                let existing = d
                    .rules
                    .iter()
                    .find(|r| {
                        a.rules.contains(&r.id) && matches!(r.action, Action::Quota { .. }) && d.may_change(r)
                    })
                    .cloned();
                drop(d);
                let form = match &existing {
                    Some(rule) => RuleForm::from_rule(rule),
                    None => RuleForm {
                        action: FormAction::Quota,
                        name: format!("Cap {}", a.name),
                        ..RuleForm::for_app(&a.app)
                    },
                };
                let slow = !form.quota_then.is_empty();
                self.cap = Some(CapDialog { name: a.name.clone(), form, slow, fresh: true });
            }
            AppAction::Rule => self.open_form(RuleForm::for_app(&a.app)),
            AppAction::Test => self.tester = Some(check::Tester::for_app(&a.app.0)),
            AppAction::History => self.show_history(Some(a.app.clone())),
            AppAction::CopyPath => ctx.copy_text(a.app.0.clone()),
        }
    }

    pub(super) fn apps_tab(&mut self, ui: &mut Ui) {
        if self.expanded.is_none() {
            self.welcome(ui);
        }
        // The details sit beside the list, or replace it where both don't fit.
        let open = {
            let d = lock(&self.data);
            self.expanded.as_ref().map(|id| (id.clone(), d.apps().iter().find(|a| a.app == *id).cloned()))
        };
        if self.asked_remotes != self.expanded {
            self.asked_remotes = self.expanded.clone();
            let _ = self.poller.send(Request::Remotes(self.expanded.clone()));
        }
        let Some((id, view)) = open else { return self.app_list(ui, false) };
        if ui.available_width() < 860.0 {
            self.app_detail(ui, &id, view.as_ref(), false);
            return;
        }
        let p = crate::theme::current();
        egui::Panel::right("app-detail")
            // No draggable edge: Tab would stop at it, with nothing to do there.
            .resizable(false)
            .exact_size((ui.available_width() * 0.42).clamp(380.0, 560.0))
            .frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin {
                left: 14,
                right: 0,
                top: 0,
                bottom: 0,
            }))
            .show(ui, |ui| self.app_detail(ui, &id, view.as_ref(), true));
        egui::CentralPanel::default()
            .frame(egui::Frame::new().inner_margin(egui::Margin { left: 0, right: 10, top: 0, bottom: 0 }))
            .show(ui, |ui| self.app_list(ui, true));
    }

    /// For someone who just installed this: what to do first. Shown until
    /// dismissed or the first rule exists.
    fn welcome(&mut self, ui: &mut Ui) {
        if self.welcomed {
            return;
        }
        let settings = {
            let d = lock(&self.data);
            // Once there are rules, the user has found their way.
            if !d.is_admin() || !d.connected || !d.rules.is_empty() {
                return;
            }
            let Some(settings) = d.settings.clone() else { return };
            settings
        };
        let p = crate::theme::current();
        let (mut done, mut presets) = (false, false);
        let mut ask = settings.ask_new_apps;
        egui::Frame::new()
            .fill(crate::theme::tint(p.accent))
            .corner_radius(10)
            .inner_margin(egui::Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Getting started").strong().size(16.0));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        done = ui.button("Got it").on_hover_text("Hide this for good").clicked();
                    });
                });
                ui.label("• Click an app to see who it talks to. Limit or block it from its row; any rule can be undone.");
                ui.horizontal_wrapped(|ui| {
                    ui.label("•");
                    checkbox(ui, &mut ask, "Ask me before a new app uses the network")
                        .on_hover_text("New apps are held until you allow or block them. Change it any time in Settings.");
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label("• Or start from ready-made rules:");
                    presets = ui.button("See the presets…").clicked();
                });
            });
        ui.add_space(8.0);
        if ask != settings.ask_new_apps {
            let new = nwl_core::api::DaemonSettings { ask_new_apps: ask, ..settings };
            let text = if ask { "New apps will wait for your answer" } else { "New apps are allowed" };
            self.act("PUT", "/api/settings", serde_json::to_value(&new).ok(), text);
        }
        if presets {
            self.show_presets = true;
        }
        if done {
            self.welcomed = true;
            self.report(crate::prefs::save("welcomed", "yes"));
        }
    }

    fn app_list(&mut self, ui: &mut Ui, beside_detail: bool) {
        let icons = self.icon_uris.clone();
        let w = ui.available_width();
        search(ui, &mut self.app_filter, "Search applications…", w, &mut self.focus_search);
        ui.add_space(4.0);
        let d = lock(&self.data);
        let filter = self.app_filter.trim().to_lowercase();
        let any = !d.apps().is_empty();
        let mut apps: Vec<AppView> = d
            .apps()
            .iter()
            .filter(|a| {
                filter.is_empty()
                    || a.name.to_lowercase().contains(&filter)
                    || a.app.0.to_lowercase().contains(&filter)
            })
            .cloned()
            .collect();
        if self.freeze_order || self.limit.is_some() || self.cap.is_some() {
            let pos = |a: &AppView| self.app_order.iter().position(|id| *id == a.app).unwrap_or(usize::MAX);
            apps.sort_by_key(pos);
        } else {
            sort_apps(&mut apps, self.app_sort);
        }
        self.app_order = apps.iter().map(|a| a.app.clone()).collect();
        let histories: Vec<VecDeque<(u64, u64)>> =
            apps.iter().map(|a| d.app_history.get(&a.app).cloned().unwrap_or_default()).collect();
        let quotas = d.overview.as_ref().map(|o| o.quotas.clone()).unwrap_or_default();
        let limit_rules: Vec<Option<Rule>> = apps.iter().map(|a| d.rule(a.limit_rule).cloned()).collect();
        // One-click blocks and limits are rules for every account: an
        // administrator's. A member makes its own in the Rules tab.
        let (admin, may_add) = (d.is_admin(), d.may_add_rules());
        drop(d);

        if apps.is_empty() {
            if any {
                empty(
                    ui,
                    "No application matches",
                    &format!("Nothing here is called \u{201c}{}\u{201d}.", self.app_filter.trim()),
                );
                ui.vertical_centered(|ui| {
                    if ui.button("Clear the search").clicked() {
                        self.app_filter.clear();
                    }
                });
            } else {
                empty(ui, "Nothing is using the network", "Apps appear here as soon as they do.");
            }
            return;
        }
        // Columns by the room there is: the essentials first.
        let speeds = w >= 460.0;
        let buttons = w >= 660.0;
        let session = w >= 760.0;
        let conns = w >= 840.0 && !beside_detail;
        let activity = w >= 960.0;

        let mut clicked: Option<(usize, AppAction)> = None;
        let mut sort = self.app_sort;
        let selected = self.expanded.clone();
        let table = ui
            .scope(|ui| {
                // The open app's row: a tint, not the full accent color.
                let text = ui.visuals().text_color();
                ui.visuals_mut().selection.bg_fill = crate::theme::tint(col_accent());
                ui.visuals_mut().selection.stroke.color = text;
                let mut t = TableBuilder::new(ui)
                    .id_salt(("apps", speeds, buttons, session, conns, activity))
                    .striped(true)
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                    // Not a stop for Tab: the name in it is.
                    .sense(egui::Sense::CLICK)
                    .column(Column::remainder().at_least(120.0).clip(true));
                for (shown, width) in
                    [(activity, 110.0), (speeds, 100.0), (speeds, 100.0), (session, 95.0), (conns, 60.0)]
                {
                    if shown {
                        t = t.column(Column::exact(width));
                    }
                }
                t.column(Column::exact(if buttons { 232.0 } else { 40.0 }))
                    .header(26.0, |mut h| {
                        let mut title = |shown: bool, title: &str, col: AppCol, desc: bool| {
                            if shown {
                                h.col(|ui| {
                                    sort_header(ui, title, col, &mut sort, desc);
                                });
                            }
                        };
                        title(true, "APPLICATION", AppCol::Name, false);
                        if activity {
                            h.col(|ui| column_title(ui, "LAST MINUTE"));
                        }
                        let mut title = |shown: bool, title: &str, col: AppCol| {
                            if shown {
                                h.col(|ui| {
                                    sort_header(ui, title, col, &mut sort, true);
                                });
                            }
                        };
                        title(speeds, "DOWNLOAD", AppCol::Down);
                        title(speeds, "UPLOAD", AppCol::Up);
                        title(session, "SESSION", AppCol::Session);
                        title(conns, "CONNS", AppCol::Conns);
                        h.col(|_| {});
                    })
                    .body(|mut body| {
                        for (i, a) in apps.iter().enumerate() {
                            body.row(46.0, |mut row| {
                                row.set_selected(selected.as_ref() == Some(&a.app));
                                row.col(|ui| {
                                    let tag = if a.waiting {
                                        Some(("waiting for your answer".to_string(), col_accent(), None))
                                    } else {
                                        app_quota(&a.rules, &quotas).map(|q| {
                                            let used = q.used as f32 / q.limit.max(1) as f32;
                                            (quota_text(q), quota_color(q), Some(used))
                                        })
                                    };
                                    // Without speed columns, the speeds take the path's place.
                                    let below = if speeds {
                                        a.app.0.clone()
                                    } else {
                                        format!("↓ {}  ↑ {}", rate(a.rate_down), rate(a.rate_up))
                                    };
                                    if app_cell(ui, &a.name, &a.app.0, &below, a.blocked, tag, &icons, true) {
                                        clicked = Some((i, AppAction::Toggle));
                                    }
                                });
                                if activity {
                                    row.col(|ui| sparkline(ui, &histories[i], egui::vec2(100.0, 24.0)));
                                }
                                if speeds {
                                    row.col(|ui| {
                                        let text = RichText::new(rate(a.rate_down)).monospace();
                                        ui.label(text.color(ink(col_down())));
                                    });
                                    row.col(|ui| {
                                        let text = RichText::new(rate(a.rate_up)).monospace();
                                        ui.label(text.color(ink(col_up())));
                                    });
                                }
                                if session {
                                    row.col(|ui| {
                                        ui.monospace(format_bytes(a.total_up + a.total_down));
                                    });
                                }
                                if conns {
                                    row.col(|ui| {
                                        ui.label(a.connections.to_string());
                                    });
                                }
                                row.col(|ui| {
                                    if buttons {
                                        if let Some(action) =
                                            limit_and_block(ui, a, limit_rules[i].as_ref(), admin)
                                        {
                                            clicked = Some((i, action));
                                        }
                                    }
                                    if let Some(action) = app_menu_button(ui, a, admin, may_add) {
                                        clicked = Some((i, action));
                                    }
                                });
                                if row.response().clicked() && clicked.is_none() {
                                    clicked = Some((i, AppAction::Toggle));
                                }
                            });
                        }
                    })
            })
            .inner;
        self.freeze_order = ui.rect_contains_pointer(table.inner_rect) || ui.ctx().any_popup_open();
        if sort != self.app_sort {
            self.app_sort = sort;
            self.freeze_order = false;
            self.report(save_app_sort(sort));
        }
        if let Some((i, action)) = clicked {
            let ctx = ui.ctx().clone();
            self.app_action(&ctx, &apps[i], action);
        }
    }

    pub(super) fn limit_window(&mut self, ctx: &egui::Context) {
        let Some(mut dialog) = self.limit.take() else { return };
        let (mut apply, mut remove, mut cancel) = (false, false, false);
        let open = super::dialog(ctx, "limit", &format!("Limit {}", dialog.name), 400.0, false, |ui| {
            for (label, text) in [("Download", &mut dialog.down), ("Upload", &mut dialog.up)] {
                ui.label(RichText::new(label).strong());
                let edit = ui.add(
                    egui::TextEdit::singleline(text)
                        .hint_text("no limit")
                        .desired_width(f32::INFINITY)
                        .margin(egui::Margin::symmetric(8, 5)),
                );
                text_name(&edit, label);
                if std::mem::take(&mut dialog.fresh) {
                    edit.request_focus();
                }
                apply |= edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                suggestions(ui, &["256kB/s", "1MB/s", "5MB/s", "10Mbit"], text);
                ui.add_space(8.0);
            }
            ui.weak("Leave a field empty for no limit in that direction.");
            if let Some(e) = &dialog.error {
                ui.colored_label(ink(col_bad()), format!("⚠ {e}"));
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                apply |= ui.add(primary("Apply")).clicked();
                cancel = ui.button("Cancel").clicked();
                if dialog.rule.is_some() {
                    remove = ui.button("Remove the limit").clicked();
                }
            });
        });
        if remove {
            if let Some(id) = dialog.rule {
                self.act(
                    "DELETE",
                    &format!("/api/rules/{id}"),
                    None,
                    &format!("Removed limit of {}", dialog.name),
                );
            }
            return;
        }
        if !apply {
            if open && !cancel {
                self.limit = Some(dialog);
            }
            return;
        }
        let parse = |s: &str| -> Result<Option<u64>, String> {
            if s.trim().is_empty() {
                Ok(None)
            } else {
                s.parse::<Rate>().map(|r| Some(r.0)).map_err(|e| e.to_string())
            }
        };
        match (parse(&dialog.down), parse(&dialog.up)) {
            (Ok(None), Ok(None)) => match dialog.rule {
                Some(id) => self.act("DELETE", &format!("/api/rules/{id}"), None, "Limit removed"),
                None => {
                    dialog.error = Some("Enter a download or upload limit, or cancel.".into());
                    self.limit = Some(dialog);
                }
            },
            (Ok(down), Ok(up)) => {
                let body = json!({"name": format!("Limit {}", dialog.name), "match": {"app": nwl_core::rules::glob_escape(&dialog.app.0)}, "action": {"type": "limit", "download": down, "upload": up}});
                let (method, path) = match dialog.rule {
                    Some(id) => ("PUT", format!("/api/rules/{id}")),
                    None => ("POST", "/api/rules".to_string()),
                };
                self.act(method, &path, Some(body), &format!("Limited {}", dialog.name));
            }
            (Err(e), _) | (_, Err(e)) => {
                dialog.error = Some(e);
                self.limit = Some(dialog);
            }
        }
    }

    pub(super) fn cap_window(&mut self, ctx: &egui::Context) {
        let Some(mut dialog) = self.cap.take() else { return };
        let (mut apply, mut remove, mut cancel) = (false, false, false);
        let title = format!("Cap {}'s data", dialog.name);
        let open = super::dialog(ctx, "cap", &title, 420.0, false, |ui| {
            let f = &mut dialog.form;
            ui.label(RichText::new("It may use").strong());
            let edit = ui.add(
                egui::TextEdit::singleline(&mut f.quota)
                    .hint_text("e.g. 20GB")
                    .desired_width(f32::INFINITY)
                    .margin(egui::Margin::symmetric(8, 5)),
            );
            text_name(&edit, "It may use");
            if std::mem::take(&mut dialog.fresh) {
                edit.request_focus();
            }
            apply |= edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            suggestions(ui, &["1GB", "5GB", "20GB", "100GB"], &mut f.quota);
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label("per");
                segmented(
                    ui,
                    &mut f.period,
                    &[(Period::Day, "Day", 0), (Period::Week, "Week", 0), (Period::Month, "Month", 0)],
                );
            });
            ui.add_space(8.0);
            ui.label(RichText::new("When that is used up").strong());
            radio(ui, &mut dialog.slow, false, "Block it until the next period");
            radio(ui, &mut dialog.slow, true, "Slow it down to");
            if dialog.slow {
                ui.indent("slow", |ui| {
                    let edit =
                        ui.add(egui::TextEdit::singleline(&mut f.quota_then).hint_text("e.g. 100kB/s"));
                    text_name(&edit, "Slow it down to");
                    suggestions(ui, &["100kB/s", "500kB/s", "1MB/s"], &mut f.quota_then);
                });
            }
            if let Some(e) = &f.error {
                ui.colored_label(ink(col_bad()), format!("⚠ {e}"));
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                apply |= ui.add(primary("Apply")).clicked();
                cancel = ui.button("Cancel").clicked();
                if f.editing.is_some() {
                    remove = ui.button("Remove the cap").clicked();
                }
            });
        });
        let id = dialog.form.editing.as_ref().map(|r| r.id);
        if let (true, Some(id)) = (remove, id) {
            self.act(
                "DELETE",
                &format!("/api/rules/{id}"),
                None,
                &format!("Removed the cap on {}", dialog.name),
            );
            return;
        }
        if apply {
            if !dialog.slow {
                dialog.form.quota_then.clear();
            }
            let built = if dialog.slow && dialog.form.quota_then.trim().is_empty() {
                Err("Enter the speed to slow down to.".into())
            } else {
                dialog.form.build()
            };
            match built {
                Ok(rule) => {
                    let (method, path) = match id {
                        Some(id) => ("PUT", format!("/api/rules/{id}")),
                        None => ("POST", "/api/rules".to_string()),
                    };
                    self.act(method, &path, Some(rule), &format!("Capped {}'s data", dialog.name));
                    return;
                }
                Err(e) => dialog.form.error = Some(e),
            }
        } else if cancel || !open {
            return;
        }
        self.cap = Some(dialog);
    }
}

/// The two actions used most, in reach without a menu.
fn limit_and_block(ui: &mut Ui, a: &AppView, limit: Option<&Rule>, admin: bool) -> Option<AppAction> {
    let mut out = None;
    let text = match limit.map(|r| &r.action) {
        Some(Action::Limit { download, upload }) => {
            let part = |arrow: &str, r: &Option<Rate>| r.map(|r| format!("{arrow}{}/s", short_bytes(r.0)));
            let parts: Vec<String> = [part("↓", download), part("↑", upload)].into_iter().flatten().collect();
            RichText::new(parts.join(" "))
                .color(crate::theme::ink(col_accent(), crate::theme::current().surface))
        }
        _ => RichText::new("Limit…"),
    };
    // The same widths in every row, so the buttons line up.
    let button = egui::Button::new(text).truncate().min_size(egui::vec2(104.0, 0.0));
    let response = ui.add_enabled_ui(admin, |ui| ui.add_sized([104.0, 26.0], button)).inner;
    let hint = if limit.is_some() { "Change or remove the speed limit" } else { "Limit its speed" };
    if response.on_hover_text(hint).on_disabled_hover_text(NOT_ADMIN).clicked() {
        out = Some(AppAction::Limit);
    }
    let blocked = a.block_rule.is_some();
    let button = if blocked { danger("Blocked") } else { egui::Button::new("Block") };
    let response = ui.add_enabled_ui(admin, |ui| ui.add_sized([70.0, 26.0], button)).inner;
    let hint =
        if blocked { "Click to unblock" } else { "Block all its traffic (⋯ to block it for a while)" };
    if response.on_hover_text(hint).on_disabled_hover_text(NOT_ADMIN).clicked() {
        out = Some(AppAction::Quick(if blocked { QuickAction::Unblock } else { QuickAction::Block }));
    }
    out
}
