//! The Rules tab: the rule list, ready-made rules, backup and restore. The
//! form for one rule is in `form`.

use super::*;
use crate::status::{self, Force};
use crate::words;

/// Restoring a backup: the file (dropped on the window or, on the desktop,
/// given by path) and how to apply it.
#[derive(Default)]
pub(super) struct ImportDialog {
    /// File name and contents.
    pub(super) file: Option<(String, String)>,
    pub(super) path: String,
    pub(super) merge: bool,
    pub(super) error: Option<String>,
}

impl ImportDialog {
    pub(super) fn load(&mut self, name: String, text: String) {
        self.error = match serde_json::from_str::<nwl_core::api::Backup>(&text) {
            Ok(b) if b.format == nwl_core::api::BACKUP_FORMAT => None,
            _ => Some(format!("{name} is not a NattoWok Limiter backup.")),
        };
        self.file = Some((name, text));
    }

    /// The backup, when a valid one is loaded.
    pub(super) fn backup(&self) -> Option<nwl_core::api::Backup> {
        let (_, text) = self.file.as_ref()?;
        serde_json::from_str::<nwl_core::api::Backup>(text)
            .ok()
            .filter(|b| b.format == nwl_core::api::BACKUP_FORMAT)
    }
}

/// The rule's kind as a colored word.
pub(super) fn action_badge(ui: &mut Ui, rule: &Rule) {
    let (word, color) = match &rule.action {
        Action::Block { .. } => ("BLOCK", col_bad()),
        Action::Allow => ("ALLOW", col_ok()),
        Action::Limit { .. } => ("LIMIT", col_down()),
        Action::Quota { .. } => ("QUOTA", col_down()),
    };
    let color = if rule.enabled { color } else { crate::theme::current().weak };
    let fill = crate::theme::tint(color);
    // The same width for every kind, so the titles after it line up.
    let (rect, response) = ui.allocate_exact_size(egui::vec2(52.0, 20.0), egui::Sense::hover());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Label, true, word));
    ui.painter().rect_filled(rect, 5.0, fill);
    let font = egui::FontId::proportional(12.0);
    ui.painter().text(rect.center(), egui::Align2::CENTER_CENTER, word, font, crate::theme::ink(color, fill));
}

/// What was chosen on a rule's row.
pub(super) enum RuleOp {
    Enable(bool),
    Confirm,
    Edit,
    Duplicate,
    Delete,
    MoveTo(usize),
    ShowRule(u64),
}

/// Whether the rule's place in the list matters.
fn ordered(r: &Rule) -> bool {
    matches!(r.action, Action::Block { .. } | Action::Allow)
}

impl NwlApp {
    pub(super) fn rules_tab(&mut self, ui: &mut Ui) {
        let (admin, may_add) = {
            let d = lock(&self.data);
            (d.is_admin(), d.may_add_rules())
        };
        let mut export = false;
        ui.horizontal_wrapped(|ui| {
            if may_add
                && ui
                    .add(primary("New rule"))
                    .on_hover_text("Block, allow, limit or set a quota (N)")
                    .clicked()
            {
                self.open_form(RuleForm::default());
            }
            if admin && ui.button("Ready-made…").on_hover_text("Rules for common situations").clicked() {
                self.show_presets = true;
            }
            let hint = "See whether the rules let a program reach something, and which rule decides";
            if ui.button("Check a connection…").on_hover_text(hint).clicked() {
                self.tester = Some(check::Tester::default());
            }
            let menu = ui.menu_button("Backup ▾", |ui| {
                if ui.button("Save to a file").on_hover_text("All rules and network choices").clicked() {
                    export = true;
                    ui.close();
                }
                if admin && ui.button("Restore from a file…").clicked() {
                    self.import = Some(ImportDialog::default());
                    ui.close();
                }
            });
            combo_name(&menu.response, "Backup", "");
            let w = ui.available_width().clamp(160.0, 360.0);
            search(ui, &mut self.rule_filter, "Search rules…", w, &mut self.focus_search);
        });
        if export {
            self.export_backup(ui.ctx());
        }
        ui.add_space(4.0);
        let d = lock(&self.data);
        let rules = d.rules.clone();
        let names = words::Names::of(d.apps());
        drop(d);
        if rules.is_empty() {
            empty(ui, "No rules yet", "Every app can use the network at full speed.");
            ui.vertical_centered(|ui| {
                ui.weak("Block or limit an app from Applications, or start here:");
                ui.add_space(4.0);
                if may_add && ui.add(primary("Make a rule")).clicked() {
                    self.open_form(RuleForm::default());
                }
                if admin && ui.button("See the ready-made rules…").clicked() {
                    self.show_presets = true;
                }
            });
            return;
        }
        let needle = self.rule_filter.trim().to_lowercase();
        let matches = |r: &Rule| {
            needle.is_empty()
                || format!("#{} {} {} {}", r.id, r.name, r.action_summary(), words::sentence(r, &names))
                    .to_lowercase()
                    .contains(&needle)
        };
        let shown: Vec<usize> = (0..rules.len()).filter(|&i| matches(&rules[i])).collect();
        if shown.is_empty() {
            empty(ui, "No rule matches", "Try part of a name, an app, \u{201c}block\u{201d} or #3.");
            return;
        }
        let pointed = self.shown_rule.filter(|(_, at)| at.elapsed() < Duration::from_secs(4));
        if pointed.is_some() {
            ui.ctx().request_repaint_after(Duration::from_millis(250));
        }
        let shadowed = nwl_core::rules::RuleSet::new(rules.clone()).map(|s| s.shadowed()).unwrap_or_default();
        let places: Vec<usize> = (0..rules.len()).filter(|&i| ordered(&rules[i])).collect();
        let mut op: Option<(usize, RuleOp)> = None;
        egui::ScrollArea::vertical().id_salt("rules").auto_shrink([false, false]).show(ui, |ui| {
            for (title, hint, group) in [
                (
                    "Blocks and allows",
                    "Checked from the top: the first one about a connection decides. Without one, it is allowed.",
                    true,
                ),
                (
                    "Limits and quotas",
                    "They all apply to what is allowed. Where two limits meet, the lower one counts.",
                    false,
                ),
            ] {
                let list: Vec<usize> = shown.iter().copied().filter(|&i| ordered(&rules[i]) == group).collect();
                if list.is_empty() {
                    continue;
                }
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(title).strong());
                    ui.weak(RichText::new(hint).small());
                });
                for i in list {
                    let r = &rules[i];
                    let p = crate::theme::current();
                    let here = pointed.filter(|(id, _)| *id == r.id);
                    let mut frame = egui::Frame::new().inner_margin(egui::Margin::symmetric(8, 5));
                    if here.is_some() {
                        frame = frame.stroke(Stroke::new(2.0, p.accent)).corner_radius(6);
                    }
                    // Its neighbours among the ordered ones; moving among
                    // search results would skip over hidden rules.
                    let place = places.iter().position(|&at| at == i).filter(|_| needle.is_empty());
                    let moves = place.map(|at| Moves {
                        up: at.checked_sub(1).map(|n| places[n]),
                        down: places.get(at + 1).copied(),
                        top: places[0],
                        bottom: places[places.len() - 1],
                    });
                    let row = frame.show(ui, |ui| {
                        let d = lock(&self.data);
                        if let Some(chosen) = rule_row(ui, &d, r, &names, moves, &shadowed) {
                            op = Some((i, chosen));
                        }
                    });
                    let rect = row.response.rect;
                    ui.painter().hline(rect.x_range(), rect.bottom() + 1.0, Stroke::new(1.0, p.border));
                    if here.is_some_and(|(_, at)| at.elapsed() < Duration::from_millis(400)) {
                        row.response.scroll_to_me(Some(egui::Align::Center));
                    }
                }
                ui.add_space(14.0);
            }
        });
        if let Some((i, op)) = op {
            self.rule_op(&rules[i], i, op);
        }
    }

    pub(super) fn rule_op(&mut self, r: &Rule, i: usize, op: RuleOp) {
        let id = r.id;
        let name = words::title(r, &words::Names::of(lock(&self.data).apps()));
        let path = format!("/api/rules/{id}");
        match op {
            RuleOp::Edit => self.open_form(RuleForm::from_rule(r)),
            RuleOp::Duplicate => {
                let mut form = RuleForm::from_rule(r);
                // A new rule: no id, and none of what the form doesn't show.
                form.editing = None;
                form.name = if r.name.is_empty() { String::new() } else { format!("{name} (copy)") };
                self.open_form(form);
            }
            RuleOp::Delete => self.act("DELETE", &path, None, &format!("Removed: {name}")),
            RuleOp::Confirm => self.act("POST", &format!("{path}/confirm"), None, &format!("Kept: {name}")),
            RuleOp::MoveTo(index) => {
                let done =
                    if index < i { format!("Moved up: {name}") } else { format!("Moved down: {name}") };
                self.act("POST", &format!("{path}/move"), Some(json!({ "index": index })), &done);
                self.shown_rule = Some((id, Instant::now() - Duration::from_secs(1)));
            }
            RuleOp::Enable(on) => {
                let rule = Rule { enabled: on, ..r.clone() };
                let done = format!("Turned {}: {name}", if on { "on" } else { "off" });
                self.act("PUT", &path, serde_json::to_value(rule).ok(), &done)
            }
            RuleOp::ShowRule(id) => self.show_rule(id),
        }
    }

    /// Ready-made rule sets: what each does, and Add or Remove.
    pub(super) fn presets_window(&mut self, ctx: &egui::Context) {
        if !self.show_presets {
            return;
        }
        let rules = lock(&self.data).rules.clone();
        let mut choice: Option<(&'static nwl_core::presets::Preset, bool)> = None;
        self.show_presets = dialog(ctx, "presets", "Ready-made rules", 500.0, |ui| {
            ui.weak("Each adds ordinary rules, which you can edit or delete one by one.");
            for preset in &nwl_core::presets::PRESETS {
                ui.separator();
                let added = rules.iter().filter(|r| preset.owns(r)).count();
                ui.horizontal(|ui| {
                    ui.label(RichText::new(preset.name).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if added > 0 && ui.button("Remove").clicked() {
                            choice = Some((preset, false));
                        }
                        let label = if added > 0 { "Add missing" } else { "Add" };
                        let all = added >= preset.rules().len();
                        if !all && ui.add(primary(label)).clicked() {
                            choice = Some((preset, true));
                        }
                        if all {
                            ui.colored_label(ink(col_ok()), "✔ Added");
                        }
                    });
                });
                ui.label(preset.description);
                ui.weak(format!("Covers {}.", preset.app_labels().join(", ")));
            }
        });
        match choice {
            Some((preset, true)) => {
                // Merging skips rules already there, so adding twice is harmless.
                let backup = nwl_core::api::Backup {
                    format: nwl_core::api::BACKUP_FORMAT.into(),
                    version: nwl_core::api::BACKUP_VERSION,
                    exported: String::new(),
                    rules: preset.rules(),
                    network: Default::default(),
                };
                let done = format!("Added {}", preset.name);
                self.act_bulk("/api/import?mode=merge", serde_json::to_value(backup).ok(), &done);
            }
            Some((preset, false)) => {
                let ids = rules.iter().filter(|r| preset.owns(r)).map(|r| r.id).collect();
                let _ = self.poller.send(Request::RemoveRules(ids, format!("Removed {}", preset.name)));
            }
            None => {}
        }
    }

    /// Saves a backup of rules and network choices in the Downloads folder
    /// (in the browser: downloads it).
    pub(super) fn export_backup(&self, ctx: &egui::Context) {
        #[cfg(target_arch = "wasm32")]
        ctx.open_url(egui::OpenUrl::same_tab(format!("{}/api/export", self.client.base())));
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = ctx;
            let name = format!("nattowok-backup-{}.json", chrono::Local::now().format("%Y-%m-%d"));
            let result = self.client.get_text("/api/export").and_then(|json| {
                let file = downloads_dir().join(&name);
                std::fs::write(&file, json).map_err(|e| format!("saving {}: {e}", file.display()))?;
                Ok(file)
            });
            lock(&self.data).toast = Some(match result {
                Ok(file) => (format!("Backup saved to {}", file.display()), true, Instant::now()),
                Err(e) => (e, false, Instant::now()),
            });
        }
    }

    /// Restoring a backup: takes files dropped on the window (anywhere), and
    /// asks whether to replace or merge.
    pub(super) fn import_window(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if let Some(file) = dropped.into_iter().next() {
            let name = file
                .path()
                .file_name()
                .map_or_else(|| file.path().display().to_string(), |n| n.to_string_lossy().into_owned());
            let text =
                |bytes: Result<Vec<u8>, String>| bytes.map(|b| String::from_utf8_lossy(&b).into_owned());
            #[cfg(not(target_arch = "wasm32"))]
            {
                lock(&self.data).dropped_file = Some((name, text(file.bytes())));
            }
            #[cfg(target_arch = "wasm32")]
            {
                // Browsers read files asynchronously.
                let (data, ctx) = (self.data.clone(), ctx.clone());
                wasm_bindgen_futures::spawn_local(async move {
                    let read = text(file.bytes_async().await);
                    lock(&data).dropped_file = Some((name, read));
                    ctx.request_repaint();
                });
            }
        }
        if let Some((name, read)) = lock(&self.data).dropped_file.take() {
            let dialog = self.import.get_or_insert_with(ImportDialog::default);
            match read {
                Ok(text) => dialog.load(name, text),
                Err(e) => dialog.error = Some(format!("{name}: {e}")),
            }
            self.tab = Tab::Rules;
        }
        let Some(dialog) = &mut self.import else { return };
        let mut restore = false;
        let mut open = super::dialog(ctx, "import", "Restore a backup", 460.0, |ui| {
            match dialog.backup() {
                Some(b) => {
                    let (name, _) = dialog.file.as_ref().expect("a backup is loaded");
                    ui.label(RichText::new(name).strong());
                    let when = b.exported.get(..10).unwrap_or("an unknown date");
                    ui.label(format!(
                        "{} rules and {} network choices, saved {when}.",
                        b.rules.len(),
                        b.network.metered.len()
                    ));
                }
                None => {
                    ui.label("Drop a NattoWok Limiter backup file (.json) onto this window.");
                }
            }
            #[cfg(not(target_arch = "wasm32"))]
            ui.horizontal(|ui| {
                ui.label("Or its path:");
                let edit = ui.add(egui::TextEdit::singleline(&mut dialog.path).desired_width(220.0));
                let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if (ui.button("Open").clicked() || enter) && !dialog.path.trim().is_empty() {
                    let path = dialog.path.trim().to_string();
                    match std::fs::read_to_string(&path) {
                        Ok(text) => dialog.load(path, text),
                        Err(e) => dialog.error = Some(format!("{path}: {e}")),
                    }
                }
            });
            if let Some(e) = &dialog.error {
                problem(ui, e);
            }
            ui.separator();
            radio(ui, &mut dialog.merge, false, "Replace my rules with the backup's");
            radio(ui, &mut dialog.merge, true, "Add the backup's rules I don't have yet");
            ui.add_space(4.0);
            let ready = dialog.backup().is_some();
            restore = ui.add_enabled(ready, primary("Restore")).clicked();
        });
        if restore {
            if let Some(backup) = dialog.backup() {
                let mode = if dialog.merge { "merge" } else { "replace" };
                let done = if dialog.merge { "Backup merged" } else { "Rules restored from the backup" };
                self.act_bulk(&format!("/api/import?mode={mode}"), serde_json::to_value(backup).ok(), done);
            }
            open = false;
        }
        if !open {
            self.import = None;
        }
    }
}

/// Where a rule can be moved to, as places in the whole list.
pub(super) struct Moves {
    up: Option<usize>,
    down: Option<usize>,
    top: usize,
    bottom: usize,
}

/// A rule: whether it is on, what it does, what to know about it, and what
/// can be done with it. Also in an app's details (without `moves`).
pub(super) fn rule_row(
    ui: &mut Ui,
    d: &crate::data::Data,
    r: &Rule,
    names: &words::Names,
    moves: Option<Moves>,
    shadowed: &[(u64, u64)],
) -> Option<RuleOp> {
    let mut op = None;
    let mine = d.may_change(r);
    let wide = ui.available_width() >= 560.0;
    end_first(ui, |ui| {
        if mine {
            op = rule_buttons(ui, r, moves, wide);
        }
        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
            let mut enabled = r.enabled;
            let title = words::title(r, names);
            let check = ui.add_enabled_ui(mine, |ui| checkbox(ui, &mut enabled, "")).inner;
            check.widget_info(|| {
                let name = format!("On: {title}");
                egui::WidgetInfo::selected(egui::WidgetType::Checkbox, mine, enabled, name)
            });
            let hint = if r.enabled { "On. Click to turn it off" } else { "Off. Click to turn it on" };
            if check.on_hover_text(hint).changed() {
                op = Some(RuleOp::Enable(enabled));
            }
            if wide {
                action_badge(ui, r);
            }
            column(ui, ui.available_width(), |ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                ui.spacing_mut().interact_size.y = 18.0;
                let strong = RichText::new(&title).strong();
                let strong = if r.enabled { strong } else { strong.weak() };
                ui.add(egui::Label::new(strong).wrap()).on_hover_text(format!("Rule #{}", r.id));
                if !r.name.is_empty() {
                    let text = RichText::new(words::sentence(r, names)).weak();
                    ui.add(egui::Label::new(text).wrap());
                }
                let member = d.role() == Role::Member;
                match r.owner {
                    Some(_) if member && mine => drop(ui.weak(RichText::new("Yours").small())),
                    Some(uid) if !member => {
                        ui.weak(RichText::new(format!("Added by user {uid}, for their own traffic")).small());
                    }
                    _ => {}
                }
                op = rule_notes(ui, d, r, mine, shadowed).or(op.take());
            });
        });
    });
    op
}

/// The buttons at the end of a rule's row; in a narrow window all but Edit
/// are in the menu.
fn rule_buttons(ui: &mut Ui, r: &Rule, moves: Option<Moves>, wide: bool) -> Option<RuleOp> {
    let mut op = None;
    let menu = ui.push_id(("rule-menu", r.id), |ui| {
        let menu = ui.menu_button("⋯", |ui| {
            let mut item = |ui: &mut Ui, on: bool, label: &str, chosen: RuleOp| {
                if ui.add_enabled(on, egui::Button::new(label)).clicked() {
                    op = Some(chosen);
                    ui.close();
                }
            };
            if let Some(m) = &moves {
                item(ui, m.up.is_some(), "Move to the top", RuleOp::MoveTo(m.top));
                if !wide {
                    item(ui, m.up.is_some(), "Move up", RuleOp::MoveTo(m.up.unwrap_or(m.top)));
                    item(ui, m.down.is_some(), "Move down", RuleOp::MoveTo(m.down.unwrap_or(m.bottom)));
                }
                item(ui, m.down.is_some(), "Move to the bottom", RuleOp::MoveTo(m.bottom));
                ui.separator();
            }
            item(ui, true, "Duplicate…", RuleOp::Duplicate);
            item(ui, true, "Remove", RuleOp::Delete);
        });
        menu.response
    });
    named(menu.inner, &format!("More for rule #{}", r.id)).on_hover_text("More");
    if wide && icon_button(ui, "×", "Remove").clicked() {
        op = Some(RuleOp::Delete);
    }
    if ui.button("Edit").clicked() {
        op = Some(RuleOp::Edit);
    }
    if let Some(m) = moves.filter(|_| wide) {
        for (to, symbol, name) in [(m.down, "↓", "Move down"), (m.up, "↑", "Move up")] {
            ui.add_enabled_ui(to.is_some(), |ui| {
                if icon_button(ui, symbol, name).clicked() {
                    op = to.map(RuleOp::MoveTo);
                }
            });
        }
    }
    op
}

/// What to know about a rule beyond what it says: off, not in effect or not
/// in force, waiting for confirmation, never deciding, how much of its quota
/// is used.
fn rule_notes(
    ui: &mut Ui,
    d: &crate::data::Data,
    r: &Rule,
    mine: bool,
    shadowed: &[(u64, u64)],
) -> Option<RuleOp> {
    let mut op = None;
    let note = |text: String| RichText::new(text).small().color(ink(col_accent()));
    if r.unconfirmed.is_some() {
        ui.horizontal_wrapped(|ui| {
            ui.label(note("⏳ Undone soon unless you keep it".into()));
            if mine && ui.small_button("Keep").on_hover_text("Keep this change").clicked() {
                op = Some(RuleOp::Confirm);
            }
        });
    }
    if !r.enabled {
        ui.weak(RichText::new("Switched off").small());
        return op;
    }
    if let Some(why) = status::idle(d, r.id) {
        ui.weak(RichText::new(format!("Not in effect now: {why}")).small());
    }
    match status::force(d, r.id) {
        // Said once, above the tabs.
        Force::Yes | Force::Applying | Force::Paused | Force::WatchOnly | Force::Failing(_) => {}
        Force::Gap(why) => drop(ui.label(note(format!("⚠ Not fully enforced: {why}")))),
    }
    if let Some((_, by)) = shadowed.iter().find(|(id, _)| *id == r.id) {
        let by_name = d
            .rule(Some(*by))
            .map_or(format!("rule #{by}"), |b| format!("“{}”", words::title(b, &words::Names::of(d.apps()))));
        ui.horizontal_wrapped(|ui| {
            ui.label(note(format!("⚠ Never decides: {by_name} comes first and covers it")));
            if ui.small_button("Show it").clicked() {
                op = Some(RuleOp::ShowRule(*by));
            }
        });
    }
    let quotas = d.overview.as_ref().map(|o| o.quotas.as_slice()).unwrap_or_default();
    if let Some(q) = quotas.iter().find(|q| q.rule == r.id) {
        quota_line(ui, q);
    }
    op
}
