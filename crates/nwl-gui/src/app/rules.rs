//! The Rules tab: the rule list and form, presets, backup and restore.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FormAction {
    Block,
    Allow,
    Limit,
    Quota,
}

#[derive(Clone)]
pub(super) struct RuleForm {
    pub(super) name: String,
    pub(super) action: FormAction,
    pub(super) direction: Direction,
    pub(super) download: String,
    pub(super) upload: String,
    pub(super) quota: String,
    pub(super) period: Period,
    pub(super) quota_direction: Direction,
    /// Once the quota is used up: empty blocks, a rate slows to it.
    pub(super) quota_then: String,
    pub(super) app: String,
    pub(super) remote: String,
    pub(super) ports: String,
    /// Remote domains, comma-separated.
    pub(super) domains: String,
    pub(super) protocol: Option<Protocol>,
    pub(super) days: [bool; 7],
    pub(super) from: String,
    pub(super) until: String,
    /// Only on metered (`Some(true)`) or unmetered networks.
    pub(super) metered: Option<bool>,
    /// Only on networks with these names (comma-separated).
    pub(super) networks: String,
    /// The rule being edited; saving replaces it. Fields the form doesn't
    /// show (local ports, user) are kept from it.
    pub(super) editing: Option<Rule>,
    pub(super) error: Option<String>,
    /// The rule last sent for a preview; the answer is shown while the form
    /// still builds the same rule.
    pub(super) previewed: Option<Value>,
    /// Shows the conditions beyond the app (ports, times, networks…).
    pub(super) more: bool,
    /// [`content`](Self::content) when it was opened, to tell whether
    /// anything was typed since.
    pub(super) opened_with: String,
}

impl Default for RuleForm {
    fn default() -> Self {
        Self {
            name: String::new(),
            action: FormAction::Block,
            direction: Direction::Both,
            download: String::new(),
            upload: String::new(),
            quota: String::new(),
            period: Period::Month,
            quota_direction: Direction::Both,
            quota_then: String::new(),
            app: String::new(),
            remote: String::new(),
            ports: String::new(),
            domains: String::new(),
            protocol: None,
            days: [false; 7],
            from: String::new(),
            until: String::new(),
            metered: None,
            networks: String::new(),
            editing: None,
            error: None,
            previewed: None,
            more: false,
            opened_with: String::new(),
        }
    }
}

pub(super) fn split_list(s: &str) -> Vec<String> {
    s.split([',', ' ']).map(str::trim).filter(|x| !x.is_empty()).map(String::from).collect()
}

/// A size for a text field: readable when that is exact (`5.00 MB`),
/// otherwise the exact byte count, so editing never changes a value by itself.
pub(super) fn exact_size(bytes: u64) -> String {
    let pretty = format_bytes(bytes);
    if pretty.parse::<ByteSize>().is_ok_and(|b| b.0 == bytes) {
        pretty
    } else {
        bytes.to_string()
    }
}

pub(super) fn exact_rate(bytes: u64) -> String {
    let pretty = format!("{}/s", format_bytes(bytes));
    if pretty.parse::<Rate>().is_ok_and(|r| r.0 == bytes) {
        pretty
    } else {
        format!("{bytes}B/s")
    }
}

impl RuleForm {
    /// The form filled in from an existing rule, to edit it.
    pub(super) fn from_rule(rule: &Rule) -> Self {
        let mut f = RuleForm { name: rule.name.clone(), editing: Some(rule.clone()), ..Self::default() };
        match &rule.action {
            Action::Allow => f.action = FormAction::Allow,
            Action::Block { direction } => {
                f.action = FormAction::Block;
                f.direction = *direction;
            }
            Action::Limit { download, upload } => {
                f.action = FormAction::Limit;
                f.download = download.map(|r| exact_rate(r.0)).unwrap_or_default();
                f.upload = upload.map(|r| exact_rate(r.0)).unwrap_or_default();
            }
            Action::Quota { limit, period, direction, then_limit } => {
                f.action = FormAction::Quota;
                f.quota = exact_size(limit.0);
                f.period = *period;
                f.quota_direction = *direction;
                f.quota_then = then_limit.map(|r| exact_rate(r.0)).unwrap_or_default();
            }
        }
        let m = &rule.matcher;
        f.app = m.app.as_ref().map(|a| a.0.clone()).unwrap_or_default();
        f.protocol = m.protocol;
        f.remote = m.remote.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(", ");
        f.ports = m.remote_ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ");
        f.domains = m.domains.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(", ");
        if let Some(s) = &rule.schedule {
            for (i, day) in Day::ALL.iter().enumerate() {
                f.days[i] = s.days.contains(day);
            }
            f.from = s.from.map(|t| t.to_string()).unwrap_or_default();
            f.until = s.until.map(|t| t.to_string()).unwrap_or_default();
        }
        if let Some(n) = &rule.network {
            f.metered = n.metered;
            f.networks = n.names.join(", ");
        }
        f.more = f.conditions() > 0;
        f
    }

    /// A new rule for one app.
    pub(super) fn for_app(app: &AppId) -> Self {
        Self { app: nwl_core::rules::glob_escape(&app.0), ..Self::default() }
    }

    /// How many of the conditions behind "Only when…" are set.
    fn conditions(&self) -> usize {
        let texts = [&self.remote, &self.ports, &self.domains, &self.networks];
        texts.iter().filter(|t| !t.trim().is_empty()).count()
            + usize::from(self.protocol.is_some())
            + usize::from(self.metered.is_some())
            + usize::from(self.days.contains(&true) || !self.from.is_empty() || !self.until.is_empty())
    }

    /// Everything typed or chosen, to compare.
    fn content(&self) -> String {
        format!(
            "{:?}",
            (
                (&self.name, self.action, self.direction, &self.download, &self.upload),
                (&self.quota, self.period, self.quota_direction, &self.quota_then, &self.app),
                (&self.remote, &self.ports, &self.domains, self.protocol, self.days),
                (&self.from, &self.until, self.metered, &self.networks),
            )
        )
    }

    /// The rule in words, once it is complete, and whether it would block
    /// everything.
    fn in_words(&self) -> Option<(String, bool)> {
        let rule: Rule = serde_json::from_value(self.build().ok()?).ok()?;
        let everything = matches!(rule.action, Action::Block { .. })
            && self.app.trim().is_empty()
            && self.conditions() == 0
            && rule.matcher.uid.is_none()
            && rule.matcher.local_ports.is_empty();
        Some((format!("{} · {}", rule.action_summary(), rule.scope_summary()), everything))
    }

    /// Builds the rule JSON, validating what can be checked locally.
    pub(super) fn build(&self) -> Result<Value, String> {
        let mut m = serde_json::Map::new();
        if !self.app.trim().is_empty() {
            m.insert("app".into(), json!(self.app.trim()));
        }
        if let Some(p) = self.protocol {
            m.insert("protocol".into(), json!(p));
        }
        let nets: Vec<String> = split_list(&self.remote)
            .into_iter()
            .map(|n| {
                if n.contains('/') {
                    n
                } else if n.contains(':') {
                    n + "/128"
                } else {
                    n + "/32"
                }
            })
            .collect();
        if !nets.is_empty() {
            m.insert("remote".into(), json!(nets));
        }
        let ports = split_list(&self.ports);
        if !ports.is_empty() {
            m.insert("remote_ports".into(), json!(ports));
        }
        let domains = split_list(&self.domains);
        if !domains.is_empty() {
            m.insert("domains".into(), json!(domains));
        }
        let opt_rate = |s: &str| -> Result<Option<u64>, String> {
            if s.trim().is_empty() {
                Ok(None)
            } else {
                s.parse::<Rate>().map(|r| Some(r.0)).map_err(|e| e.to_string())
            }
        };
        let action = match self.action {
            FormAction::Block => json!({"type": "block", "direction": self.direction}),
            FormAction::Allow => json!({"type": "allow"}),
            FormAction::Limit => {
                let (down, up) = (opt_rate(&self.download)?, opt_rate(&self.upload)?);
                if down.is_none() && up.is_none() {
                    return Err("Enter a download and/or upload limit.".into());
                }
                json!({"type": "limit", "download": down, "upload": up})
            }
            FormAction::Quota => {
                let limit = self.quota.parse::<ByteSize>().map_err(|e| e.to_string())?;
                let mut q = json!({"type": "quota", "limit": limit.0, "period": self.period, "direction": self.quota_direction});
                if let Some(r) = opt_rate(&self.quota_then)? {
                    if r == 0 {
                        return Err("Leave \"then\" empty to block once the quota is used up.".into());
                    }
                    q["then_limit"] = json!(r);
                }
                q
            }
        };
        // When editing, keep what the form doesn't show (id, enabled, local
        // ports, user).
        if let Some(orig) = &self.editing {
            if !orig.matcher.local_ports.is_empty() {
                m.insert("local_ports".into(), json!(orig.matcher.local_ports));
            }
            if let Some(uid) = orig.matcher.uid {
                m.insert("uid".into(), json!(uid));
            }
        }
        let mut rule = json!({"name": self.name.trim(), "match": m, "action": action});
        if let Some(orig) = &self.editing {
            rule["id"] = json!(orig.id);
            rule["enabled"] = json!(orig.enabled);
        }
        let days: Vec<Day> = (0..7).filter(|&i| self.days[i]).map(Day::from_index).collect();
        let (from, until) = (self.from.trim(), self.until.trim());
        if from.is_empty() != until.is_empty() {
            return Err("Set both From and Until, or neither.".into());
        }
        if !days.is_empty() || !from.is_empty() {
            let mut sched = json!({"days": days});
            if !from.is_empty() {
                sched["from"] = json!(from.parse::<TimeOfDay>()?);
                sched["until"] = json!(until.parse::<TimeOfDay>()?);
            }
            rule["schedule"] = sched;
        }
        // Network names may contain spaces, so only commas separate them.
        let names: Vec<&str> = self.networks.split(',').map(str::trim).filter(|n| !n.is_empty()).collect();
        if self.metered.is_some() || !names.is_empty() {
            rule["network"] = json!({"metered": self.metered, "names": names});
        }
        Ok(rule)
    }
}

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
        Action::Limit { .. } => ("LIMIT", col_accent()),
        Action::Quota { .. } => ("CAP", col_down()),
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
enum RuleOp {
    Enable(bool),
    Confirm,
    Edit,
    Duplicate,
    Delete,
    MoveTo(usize),
    ShowRule(u64),
}

impl NwlApp {
    /// Opens the rule form.
    pub(super) fn open_form(&mut self, mut form: RuleForm) {
        form.opened_with = form.content();
        lock(&self.data).rule_form_result = None;
        self.form = Some(form);
    }

    pub(super) fn rules_tab(&mut self, ui: &mut Ui) {
        let (admin, may_add, asking) = {
            let d = lock(&self.data);
            (d.is_admin(), d.may_add_rules(), d.settings.as_ref().map(|s| s.ask_new_apps))
        };
        let mut export = false;
        ui.horizontal_wrapped(|ui| {
            if may_add
                && ui.add(primary("New rule")).on_hover_text("Block, allow, limit or cap (N)").clicked()
            {
                self.open_form(RuleForm::default());
            }
            if admin && ui.button("Presets…").on_hover_text("Ready-made rule sets").clicked() {
                self.show_presets = true;
            }
            if ui.button("Test…").on_hover_text("See which rule decides for a connection").clicked() {
                self.tester = Some(check::Tester::default());
            }
            let menu = ui.menu_button("Backup", |ui| {
                if ui.button("Export to a file").on_hover_text("Save all rules and network choices").clicked()
                {
                    export = true;
                    ui.close();
                }
                if admin && ui.button("Import from a file…").clicked() {
                    self.import = Some(ImportDialog::default());
                    ui.close();
                }
            });
            menu.response.on_hover_text("Save the rules to a file, or restore them");
            let w = ui.available_width().clamp(160.0, 420.0);
            search(ui, &mut self.rule_filter, "Search rules…", w, &mut self.focus_search);
        });
        if export {
            self.export_backup(ui.ctx());
        }
        ui.horizontal_wrapped(|ui| {
            ui.weak("The first block or allow rule that matches decides; limits and caps always apply.");
            if let Some(asking) = asking.filter(|_| admin) {
                let state = if asking { "New apps wait for your answer." } else { "New apps are allowed." };
                ui.weak(state);
                if link(ui, "Change").on_hover_text("Settings: ask before new apps use the network").clicked()
                {
                    self.show_settings = true;
                }
            }
        });
        ui.add_space(4.0);
        let d = lock(&self.data);
        let rules = d.rules.clone();
        let quotas = d.overview.as_ref().map(|o| o.quotas.clone()).unwrap_or_default();
        let gaps = d.status.as_ref().map(|s| s.enforcement.gaps.clone()).unwrap_or_default();
        let mine: Vec<bool> = rules.iter().map(|r| d.may_change(r)).collect();
        let member = d.role() == nwl_core::api::Role::Member;
        drop(d);
        if rules.is_empty() {
            empty(ui, "No rules yet", "Everything is allowed at full speed.");
            ui.vertical_centered(|ui| {
                ui.weak("Block or limit an app from Applications, or start here:");
                ui.add_space(4.0);
                if may_add && ui.add(primary("Create a rule")).clicked() {
                    self.open_form(RuleForm::default());
                }
                if admin && ui.button("See the presets…").clicked() {
                    self.show_presets = true;
                }
            });
            return;
        }
        let needle = self.rule_filter.trim().to_lowercase();
        let shown: Vec<usize> = (0..rules.len())
            .filter(|&i| {
                let r = &rules[i];
                needle.is_empty()
                    || format!("#{} {} {} {}", r.id, r.name, r.action_summary(), r.scope_summary())
                        .to_lowercase()
                        .contains(&needle)
            })
            .collect();
        if shown.is_empty() {
            empty(ui, "No rule matches", "Try part of a name, an app, \u{201c}block\u{201d} or #3.");
            return;
        }
        let shadowed = nwl_core::rules::RuleSet::new(rules.clone()).map(|s| s.shadowed()).unwrap_or_default();
        let pointed = self.shown_rule.filter(|(_, at)| at.elapsed() < Duration::from_secs(4));
        if pointed.is_some() {
            ui.ctx().request_repaint_after(Duration::from_millis(250));
        }
        let mut op: Option<(usize, RuleOp)> = None;
        egui::ScrollArea::vertical().id_salt("rules").auto_shrink([false, false]).show(ui, |ui| {
            for i in shown {
                let r = &rules[i];
                let p = crate::theme::current();
                let here = pointed.filter(|(id, _)| *id == r.id);
                let stroke =
                    if here.is_some() { Stroke::new(2.0, p.accent) } else { Stroke::new(1.0, p.border) };
                let frame = egui::Frame::new()
                    .stroke(stroke)
                    .corner_radius(8)
                    .inner_margin(egui::Margin::symmetric(10, 7));
                let row = frame.show(ui, |ui| {
                    let wide = ui.available_width() >= 560.0;
                    end_first(ui, |ui| {
                        if mine[i] {
                            // Moving among search results would skip over hidden rules.
                            let reorder = needle.is_empty();
                            if let Some(chosen) = rule_buttons(ui, r, i, rules.len(), wide, reorder) {
                                op = Some((i, chosen));
                            }
                        }
                        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            let mut enabled = r.enabled;
                            let check = ui.add_enabled_ui(mine[i], |ui| checkbox(ui, &mut enabled, "")).inner;
                            let title = if r.name.is_empty() { r.action_summary() } else { r.name.clone() };
                            check.widget_info(|| {
                                let name = format!("{title} is on");
                                egui::WidgetInfo::selected(egui::WidgetType::Checkbox, mine[i], enabled, name)
                            });
                            let hint = if r.enabled {
                                "On: click to turn it off"
                            } else {
                                "Off: click to turn it on"
                            };
                            if check.on_hover_text(hint).changed() {
                                op = Some((i, RuleOp::Enable(enabled)));
                            }
                            if wide {
                                action_badge(ui, r);
                            }
                            column(ui, ui.available_width(), |ui| {
                                ui.spacing_mut().item_spacing.y = 2.0;
                                ui.spacing_mut().interact_size.y = 18.0;
                                ui.horizontal(|ui| {
                                    let mut t = RichText::new(&title).strong();
                                    if !r.enabled {
                                        t = t.weak();
                                    }
                                    ui.add(egui::Label::new(t).truncate());
                                    ui.weak(RichText::new(format!("#{}", r.id)).small());
                                });
                                let whose = match r.owner {
                                    Some(_) if member && mine[i] => " · yours",
                                    Some(_) if !member => " · a member's",
                                    _ => "",
                                };
                                let off = if r.enabled { "" } else { "Off · " };
                                ui.weak(format!(
                                    "{off}{} · {}{whose}",
                                    r.action_summary(),
                                    r.scope_summary()
                                ));
                                if let Some(chosen) = rule_notes(ui, r, mine[i], &shadowed, &gaps, &quotas) {
                                    op = Some((i, chosen));
                                }
                            });
                        });
                    });
                });
                if here.is_some_and(|(_, at)| at.elapsed() < Duration::from_millis(400)) {
                    row.response.scroll_to_me(Some(egui::Align::Center));
                }
            }
        });
        if let Some((i, op)) = op {
            self.rule_op(&rules[i], i, op);
        }
    }

    fn rule_op(&mut self, r: &Rule, i: usize, op: RuleOp) {
        let id = r.id;
        let name = if r.name.is_empty() { format!("rule #{id}") } else { r.name.clone() };
        let path = format!("/api/rules/{id}");
        match op {
            RuleOp::Edit => self.open_form(RuleForm::from_rule(r)),
            RuleOp::Duplicate => {
                let mut form = RuleForm::from_rule(r);
                // A new rule: no id, and none of what the form doesn't show.
                form.editing = None;
                form.name = format!("{name} (copy)");
                self.open_form(form);
            }
            RuleOp::Delete => self.act("DELETE", &path, None, &format!("Deleted {name}")),
            RuleOp::Confirm => {
                self.act("POST", &format!("{path}/confirm"), None, &format!("Kept the change to {name}"))
            }
            RuleOp::MoveTo(index) => {
                let done = if index < i { format!("Moved {name} up") } else { format!("Moved {name} down") };
                self.act("POST", &format!("{path}/move"), Some(json!({ "index": index })), &done);
                self.shown_rule = Some((id, Instant::now() - Duration::from_secs(1)));
            }
            RuleOp::Enable(on) => {
                let rule = Rule { enabled: on, ..r.clone() };
                let done = format!("Turned {name} {}", if on { "on" } else { "off" });
                self.act("PUT", &path, serde_json::to_value(rule).ok(), &done)
            }
            RuleOp::ShowRule(id) => self.show_rule(id),
        }
    }

    /// The rule form, over whatever tab it was opened from.
    pub(super) fn rule_form_window(&mut self, ctx: &egui::Context) {
        let Some(mut form) = self.form.take() else { return };
        // The daemon's answer to the last submission.
        match lock(&self.data).rule_form_result.take() {
            Some(Ok(())) => return,
            Some(Err(e)) => form.error = Some(e),
            None => {}
        }
        let (app_names, member): (Vec<(String, String)>, bool) = {
            let d = lock(&self.data);
            (
                d.apps().iter().map(|a| (nwl_core::rules::glob_escape(&a.app.0), a.name.clone())).collect(),
                d.role() == nwl_core::api::Role::Member,
            )
        };
        let title = match &form.editing {
            Some(orig) => format!("Edit rule #{}", orig.id),
            None => "New rule".into(),
        };
        let changed = form.content() != form.opened_with;
        let (mut save, mut preview, mut cancel) = (false, false, false);
        let open = dialog(ctx, "rule-form", &title, 620.0, changed, |ui| {
            form_fields(ui, &mut form, &app_names, member);
            if let Some(e) = &form.error {
                ui.colored_label(ink(col_bad()), format!("⚠ {e}"));
            }
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                save = ui.add(primary("Save rule")).clicked();
                preview = ui
                    .button("Preview")
                    .on_hover_text("What this change would do to the connections open now; nothing is saved")
                    .clicked();
                cancel = ui.button("Cancel").clicked();
            });
            self.preview_result(ui, &form);
        });
        if cancel || !open {
            return;
        }
        if preview || save {
            match form.build() {
                Err(e) => form.error = Some(e),
                Ok(rule) if preview => {
                    form.error = None;
                    let change = match &form.editing {
                        Some(orig) => json!({ "op": "replace", "id": orig.id, "rule": rule }),
                        None => json!({ "op": "add", "rule": rule }),
                    };
                    lock(&self.data).preview = None;
                    form.previewed = Some(rule);
                    let _ = self.poller.send(Request::Preview(change));
                }
                Ok(rule) => {
                    form.error = None;
                    let call = match &form.editing {
                        Some(orig) => Call::new(
                            "PUT",
                            format!("/api/rules/{}", orig.id),
                            Some(rule),
                            format!("Rule #{} saved", orig.id),
                        ),
                        None => Call::new("POST", "/api/rules", Some(rule), "Rule added"),
                    };
                    let _ = self.poller.send(Request::Call(Call { rule_form: true, ..call }));
                }
            }
        }
        self.form = Some(form);
    }

    /// The answer to the form's last "Preview", while the form still holds
    /// that rule.
    fn preview_result(&self, ui: &mut Ui, form: &RuleForm) {
        let Some(sent) = &form.previewed else { return };
        ui.separator();
        if form.build().ok().as_ref() != Some(sent) {
            ui.weak("The rule changed since the preview: preview again to see its effect.");
            return;
        }
        let data = lock(&self.data);
        match &data.preview {
            None => {
                ui.weak("Previewing…");
            }
            Some(Err(e)) => {
                ui.colored_label(col_bad(), e);
            }
            Some(Ok(p)) => {
                if p.changes.is_empty() {
                    ui.label(format!(
                        "No open connection would be treated differently ({} compared).",
                        p.connections
                    ));
                }
                for ch in p.changes.iter().take(8) {
                    let n = ch.connections;
                    ui.label(
                        RichText::new(format!(
                            "{} · {n} connection{}",
                            ch.name,
                            if n == 1 { "" } else { "s" }
                        ))
                        .strong(),
                    );
                    ui.label(format!("now: {}", ch.before));
                    ui.label(format!("after: {}", ch.after));
                }
                if p.changes.len() > 8 {
                    ui.weak(format!("…and {} more programs", p.changes.len() - 8));
                }
                for (rule, by) in &p.never_decide {
                    ui.label(format!(
                        "⚠ Rule #{rule} would never decide anything: rule #{by} takes its traffic first."
                    ));
                }
                for note in &p.notes {
                    ui.weak(note);
                }
            }
        }
    }

    /// Ready-made rule sets: what each does, and Add or Remove.
    pub(super) fn presets_window(&mut self, ctx: &egui::Context) {
        if !self.show_presets {
            return;
        }
        let rules = lock(&self.data).rules.clone();
        let mut choice: Option<(&'static nwl_core::presets::Preset, bool)> = None;
        self.show_presets = dialog(ctx, "presets", "Presets", 500.0, false, |ui| {
            ui.weak("Each preset adds ordinary rules you can edit or delete one by one.");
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
                self.act("POST", "/api/import?mode=merge", serde_json::to_value(backup).ok(), &done);
            }
            Some((preset, false)) => {
                let done = format!("Removed {}", preset.name);
                for rule in rules.iter().filter(|r| preset.owns(r)) {
                    let call = Call::new("DELETE", format!("/api/rules/{}", rule.id), None, done.clone());
                    let _ = self.poller.send(Request::Call(call));
                }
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
        let mut open = super::dialog(ctx, "import", "Restore a backup", 440.0, false, |ui| {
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
                ui.colored_label(col_bad(), e);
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
                self.act(
                    "POST",
                    &format!("/api/import?mode={mode}"),
                    serde_json::to_value(backup).ok(),
                    done,
                );
            }
            open = false;
        }
        if !open {
            self.import = None;
        }
    }
}

/// The buttons at the end of a rule's row; in a narrow window all but Edit
/// are in the menu.
fn rule_buttons(ui: &mut Ui, r: &Rule, i: usize, count: usize, wide: bool, reorder: bool) -> Option<RuleOp> {
    let mut op = None;
    let menu = ui.push_id(("rule-menu", r.id), |ui| {
        let menu = ui.menu_button("⋯", |ui| {
            let mut item = |ui: &mut Ui, on: bool, label: &str, chosen: RuleOp| {
                if ui.add_enabled(on, egui::Button::new(label)).clicked() {
                    op = Some(chosen);
                    ui.close();
                }
            };
            item(ui, reorder && i > 0, "Move to the top", RuleOp::MoveTo(0));
            if !wide {
                item(ui, reorder && i > 0, "Move up", RuleOp::MoveTo(i.saturating_sub(1)));
                item(ui, reorder && i + 1 < count, "Move down", RuleOp::MoveTo(i + 1));
            }
            item(ui, reorder && i + 1 < count, "Move to the bottom", RuleOp::MoveTo(count - 1));
            ui.separator();
            item(ui, true, "Duplicate…", RuleOp::Duplicate);
            item(ui, true, "Delete", RuleOp::Delete);
        });
        menu.response
    });
    named(menu.inner, &format!("More for rule #{}", r.id)).on_hover_text("More");
    if wide && icon_button(ui, "×", "Delete").clicked() {
        op = Some(RuleOp::Delete);
    }
    if ui.button("Edit").clicked() {
        op = Some(RuleOp::Edit);
    }
    if wide {
        ui.add_enabled_ui(reorder && i + 1 < count, |ui| {
            if icon_button(ui, "↓", "Move down").clicked() {
                op = Some(RuleOp::MoveTo(i + 1));
            }
        });
        ui.add_enabled_ui(reorder && i > 0, |ui| {
            if icon_button(ui, "↑", "Move up").clicked() {
                op = Some(RuleOp::MoveTo(i - 1));
            }
        });
    }
    op
}

/// What to know about a rule beyond what it says: waiting for confirmation,
/// never deciding, not enforced, how much of its quota is used.
fn rule_notes(
    ui: &mut Ui,
    r: &Rule,
    mine: bool,
    shadowed: &[(u64, u64)],
    gaps: &[nwl_core::api::RuleGap],
    quotas: &[nwl_core::quota::QuotaStatus],
) -> Option<RuleOp> {
    let mut op = None;
    let note = |text: String| RichText::new(text).small().color(ink(col_accent()));
    if r.unconfirmed.is_some() {
        ui.horizontal_wrapped(|ui| {
            ui.label(note("⏳ Waiting for confirmation, or it is undone".into()));
            if mine && ui.small_button("Keep").on_hover_text("Keep this change").clicked() {
                op = Some(RuleOp::Confirm);
            }
        });
    }
    if let Some((_, by)) = shadowed.iter().find(|(id, _)| *id == r.id) {
        ui.horizontal_wrapped(|ui| {
            ui.label(note(format!(
                "⚠ Never decides: rule #{by} comes first and covers everything this matches. \
                 Move this one above it to make it count."
            )));
            if ui.small_button("Show it").clicked() {
                op = Some(RuleOp::ShowRule(*by));
            }
        });
    }
    if r.enabled {
        for g in gaps.iter().filter(|g| g.rule == r.id) {
            ui.label(note(format!("⚠ Not enforced: {}", g.reason)));
        }
    }
    if let Some(q) = quotas.iter().find(|q| q.rule == r.id) {
        ui.horizontal_wrapped(|ui| {
            let color = quota_color(q);
            quota_bar(
                ui,
                (ui.available_width() - 190.0).clamp(60.0, 200.0),
                q.used as f32 / q.limit.max(1) as f32,
                color,
            );
            ui.label(RichText::new(quota_text(q)).small().color(ink(color)));
            if let Some(f) = quota_forecast(q) {
                ui.weak(RichText::new(format!("· {f}")).small());
            }
        });
    }
    op
}

/// A text field with its name above it.
fn text_field(ui: &mut Ui, name: &str, text: &mut String, hint: &str) -> egui::Response {
    ui.vertical(|ui| {
        ui.label(RichText::new(name).small().strong());
        let edit = ui.add(
            egui::TextEdit::singleline(text)
                .hint_text(hint)
                .desired_width(f32::INFINITY)
                .margin(egui::Margin::symmetric(8, 5)),
        );
        text_name(&edit, name);
        edit
    })
    .inner
}

fn field_name(ui: &mut Ui, name: &str) {
    ui.label(RichText::new(name).small().strong());
}

/// Two fields side by side, or one below the other in a narrow window.
fn pair(ui: &mut Ui, add: impl FnOnce(&mut [Ui])) {
    if ui.available_width() >= 440.0 {
        ui.columns(2, add);
    } else {
        ui.columns(1, |c| add(std::slice::from_mut(&mut c[0])));
    }
    ui.add_space(2.0);
}

fn form_fields(ui: &mut Ui, f: &mut RuleForm, app_names: &[(String, String)], member: bool) {
    let mut kinds = vec![(FormAction::Block, "Block", 0)];
    // A member's rules can't allow anything (they could undo someone else's
    // block).
    if !member {
        kinds.push((FormAction::Allow, "Allow", 0));
    }
    kinds.push((FormAction::Limit, "Limit speed", 0));
    kinds.push((FormAction::Quota, "Cap data", 0));
    ui.horizontal_wrapped(|ui| segmented(ui, &mut f.action, &kinds));
    ui.add_space(6.0);

    field_name(ui, "Application");
    ui.horizontal(|ui| {
        let picker = 92.0;
        let edit = ui.add(
            egui::TextEdit::singleline(&mut f.app)
                .hint_text("all applications (or a name, path or pattern like /opt/*)")
                .desired_width(ui.available_width() - picker - 10.0)
                .margin(egui::Margin::symmetric(8, 5)),
        );
        text_name(&edit, "Application");
        egui::ComboBox::from_id_salt("pick-app").selected_text("Choose").width(picker).show_ui(ui, |ui| {
            ui.set_min_width(200.0);
            for (path, name) in app_names {
                if ui.selectable_label(f.app == *path, name).on_hover_text(path).clicked() {
                    f.app = path.clone();
                }
            }
        });
    });
    ui.add_space(4.0);

    match f.action {
        FormAction::Block => {
            field_name(ui, "Direction");
            direction_combo(ui, "dir", &mut f.direction);
        }
        FormAction::Limit => pair(ui, |c| {
            text_field(&mut c[0], "Download", &mut f.download, "no limit, or e.g. 2MB/s");
            let last = c.len() - 1;
            text_field(&mut c[last], "Upload", &mut f.upload, "no limit, or e.g. 500kB/s");
        }),
        FormAction::Quota => {
            pair(ui, |c| {
                text_field(&mut c[0], "Amount", &mut f.quota, "e.g. 20GB");
                let last = c.len() - 1;
                field_name(&mut c[last], "Per");
                c[last].horizontal_wrapped(|ui| {
                    segmented(
                        ui,
                        &mut f.period,
                        &[(Period::Day, "Day", 0), (Period::Week, "Week", 0), (Period::Month, "Month", 0)],
                    );
                });
            });
            pair(ui, |c| {
                let hint = "blocks, or a speed to slow to, e.g. 100kB/s";
                text_field(&mut c[0], "Once used up", &mut f.quota_then, hint);
                let last = c.len() - 1;
                field_name(&mut c[last], "Counting");
                direction_combo(&mut c[last], "qdir", &mut f.quota_direction);
            });
        }
        FormAction::Allow => {}
    }
    ui.add_space(6.0);

    let set = f.conditions();
    let title =
        if set == 0 { "Only when… (optional)".to_string() } else { format!("Only when… ({set} set)") };
    let more = egui::CollapsingHeader::new(title).id_salt("conditions").open(Some(f.more)).show(ui, |ui| {
        condition_fields(ui, f);
    });
    if more.header_response.clicked() {
        f.more = !f.more;
    }
    ui.add_space(6.0);
    text_field(ui, "Name (optional)", &mut f.name, "how it's listed");
    ui.add_space(6.0);
    match f.in_words() {
        Some((_, true)) => {
            let text = "⚠ This blocks every app on this computer. Choose an application or a condition to narrow it.";
            ui.colored_label(ink(col_accent()), text);
        }
        Some((words, _)) => {
            ui.weak(format!("This rule: {words}"));
        }
        None => {}
    }
    if member {
        ui.weak("Your rules cover only your own account's traffic.");
    }
}

fn condition_fields(ui: &mut Ui, f: &mut RuleForm) {
    pair(ui, |c| {
        text_field(&mut c[0], "Domains", &mut f.domains, "example.com, *.ads.example").on_hover_text(
            "A domain includes its subdomains. Matched by the addresses DNS answers gave for it.",
        );
        let last = c.len() - 1;
        text_field(&mut c[last], "Remote networks", &mut f.remote, "10.0.0.0/8, 2001:db8::/32");
    });
    pair(ui, |c| {
        text_field(&mut c[0], "Remote ports", &mut f.ports, "443, 8000-8100");
        let last = c.len() - 1;
        field_name(&mut c[last], "Protocol");
        let choices = [(None, "Any", 0), (Some(Protocol::Tcp), "TCP", 0), (Some(Protocol::Udp), "UDP", 0)];
        c[last].horizontal(|ui| segmented(ui, &mut f.protocol, &choices));
    });
    field_name(ui, "Days (none: every day) and time");
    ui.horizontal_wrapped(|ui| {
        for (i, name) in ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].iter().enumerate() {
            ui.toggle_value(&mut f.days[i], *name);
        }
        let from = ui.add(egui::TextEdit::singleline(&mut f.from).hint_text("09:00").desired_width(56.0));
        text_name(&from, "From");
        ui.label("–");
        let until = ui.add(egui::TextEdit::singleline(&mut f.until).hint_text("17:00").desired_width(56.0));
        text_name(&until, "Until");
    });
    ui.add_space(2.0);
    pair(ui, |c| {
        field_name(&mut c[0], "Network");
        egui::ComboBox::from_id_salt("metered").width(180.0).selected_text(metered_label(f.metered)).show_ui(
            &mut c[0],
            |ui| {
                for choice in [None, Some(true), Some(false)] {
                    ui.selectable_value(&mut f.metered, choice, metered_label(choice));
                }
            },
        );
        let last = c.len() - 1;
        text_field(&mut c[last], "Network names", &mut f.networks, "Home, Pixel 8 (any)");
    });
    ui.weak("Metered networks are phone hotspots, mobile data, and any you mark as metered.");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Opening a rule in the form and saving it unchanged gives the same rule,
    /// including what the form doesn't show.
    #[test]
    fn editing_a_rule_round_trips() {
        let rules = [
            r#"{"id":4,"name":"Steam on the hotspot","enabled":false,
                "match":{"app":"steam","protocol":"tcp","remote":["10.0.0.0/8","2001:db8::/32"],
                         "remote_ports":[443,"27000-27100"],"local_ports":[5000],"uid":1000,
                         "domains":["steampowered.com","*.steamcontent.com"]},
                "action":{"type":"limit","download":1234567,"upload":"1MB/s"},
                "schedule":{"days":["mon","fri"],"from":"22:00","until":"06:00"},
                "network":{"metered":true,"names":["Pixel 8","Office"]}}"#,
            r#"{"id":7,"name":"","enabled":true,"match":{"app":"/usr/bin/dropbox"},
                "action":{"type":"quota","limit":"500MB","period":"day","direction":"out"}}"#,
            r#"{"id":8,"name":"","enabled":true,"match":{"app":"steam"},
                "action":{"type":"quota","limit":"20GB","period":"month","then_limit":"100kB/s"}}"#,
            r#"{"id":9,"name":"x","enabled":true,"match":{},"action":{"type":"block","direction":"in"},
                "schedule":{"days":["sat","sun"]}}"#,
            r#"{"id":2,"name":"ok","enabled":true,"match":{"remote":["192.168.1.0/24"]},"action":{"type":"allow"}}"#,
        ];
        for json in rules {
            let rule: Rule = serde_json::from_str(json).unwrap();
            let built = RuleForm::from_rule(&rule).build().unwrap();
            let back: Rule = serde_json::from_value(built).unwrap();
            assert_eq!(back, rule, "{json}");
        }
        let everything = RuleForm::default().in_words().unwrap();
        assert!(everything.1, "warns before blocking every app: {}", everything.0);
        let one = RuleForm::for_app(&AppId("/usr/bin/steam".into())).in_words().unwrap();
        assert!(!one.1 && one.0.contains("/usr/bin/steam"));
        assert_eq!(exact_size(5_000_000), "5.00 MB");
        assert_eq!(exact_size(1_234_567), "1234567");
        assert_eq!(exact_rate(1_234_567), "1234567B/s");
    }

    #[test]
    fn a_quota_can_slow_instead_of_block() {
        let mut f = RuleForm { action: FormAction::Quota, quota: "1GB".into(), ..RuleForm::default() };
        assert!(f.build().unwrap()["action"].get("then_limit").is_none(), "empty: blocks");
        f.quota_then = "100kB/s".into();
        assert_eq!(f.build().unwrap()["action"]["then_limit"], 100_000);
        f.quota_then = "0".into();
        assert!(f.build().is_err());
        f.quota_then = "fast".into();
        assert!(f.build().is_err());
    }
}
