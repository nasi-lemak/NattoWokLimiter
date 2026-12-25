//! The rule form: every kind of rule and condition, what the rule will do in
//! a sentence, and how it gets along with the rules there are.

use super::*;
use crate::words;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FormAction {
    Block,
    Allow,
    Limit,
    Quota,
}

/// When a rule applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum When {
    Always,
    /// Until a moment; then the rule is removed.
    ForAWhile,
    Scheduled,
}

/// When a rule ends, if it does: chosen as "1 hour", kept as a moment.
#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct Ends {
    pub(super) at: Option<i64>,
    chosen: Option<usize>,
}

impl Ends {
    pub(super) fn of(at: Option<i64>) -> Self {
        Ends { at, chosen: None }
    }

    /// The choices, and until when an existing rule already runs.
    pub(super) fn show(&mut self, ui: &mut Ui, always: bool) {
        ui.horizontal_wrapped(|ui| {
            if always && chip(ui, self.at.is_none(), "Until I change it").clicked() {
                *self = Ends::default();
            }
            let now = chrono::Utc::now().timestamp();
            for (i, secs) in crate::actions::BLOCK_SPANS.into_iter().enumerate() {
                let label = crate::actions::how_long(secs);
                if chip(ui, self.chosen == Some(i), &label).clicked() {
                    *self = Ends { at: Some(now + secs as i64), chosen: Some(i) };
                }
            }
        });
        if let Some(at) = self.at {
            ui.weak(
                RichText::new(format!("Ends {}, then the rule is removed.", words::at_moment(at))).small(),
            );
        }
    }
}

#[derive(Clone)]
pub(super) struct RuleForm {
    pub(super) name: String,
    pub(super) action: FormAction,
    pub(super) direction: Direction,
    pub(super) download: SpeedCap,
    pub(super) upload: SpeedCap,
    pub(super) quota: Amount,
    pub(super) period: Period,
    pub(super) quota_direction: Direction,
    /// Once the quota is used up: slow down to this when it is on, else block.
    pub(super) quota_then: SpeedCap,
    /// The app pattern; empty until one is chosen.
    pub(super) app: String,
    /// The rule is for every app: said explicitly, so that leaving the app
    /// empty by mistake doesn't block the whole computer.
    pub(super) everyone: bool,
    pub(super) remote: String,
    pub(super) ports: String,
    /// Remote domains, comma-separated.
    pub(super) domains: String,
    pub(super) protocol: Option<Protocol>,
    pub(super) when: When,
    pub(super) ends: Ends,
    pub(super) days: [bool; 7],
    pub(super) all_day: bool,
    pub(super) from: String,
    pub(super) until: String,
    /// Only on metered (`Some(true)`) or unmetered networks.
    pub(super) metered: Option<bool>,
    /// Only on networks with these names (comma-separated).
    pub(super) networks: String,
    /// The rule being edited; saving replaces it. Fields the form doesn't
    /// show (local ports, user) are kept from it.
    pub(super) editing: Option<Rule>,
    /// A new allow or block rule goes above the one that would hide it.
    pub(super) above: bool,
    pub(super) error: Option<String>,
    /// The rule last sent for a preview; the answer is shown while the form
    /// still builds the same rule.
    pub(super) previewed: Option<Value>,
    /// Shows the conditions beyond the app (hosts, ports, networks).
    pub(super) more: bool,
    /// Put the cursor in the app box.
    pub(super) fresh: bool,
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
            download: SpeedCap { on: true, ..SpeedCap::of(None) },
            upload: SpeedCap::of(None),
            quota: Amount::new(Kind::Data),
            period: Period::Month,
            quota_direction: Direction::Both,
            quota_then: SpeedCap::of(None),
            app: String::new(),
            everyone: false,
            remote: String::new(),
            ports: String::new(),
            domains: String::new(),
            protocol: None,
            when: When::Always,
            ends: Ends::default(),
            days: [false; 7],
            all_day: true,
            from: "9:00".into(),
            until: "17:00".into(),
            metered: None,
            networks: String::new(),
            editing: None,
            above: true,
            error: None,
            previewed: None,
            more: false,
            fresh: true,
            opened_with: String::new(),
        }
    }
}

pub(super) fn split_list(s: &str) -> Vec<String> {
    s.split([',', ' ']).map(str::trim).filter(|x| !x.is_empty()).map(String::from).collect()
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
                f.download = SpeedCap::of(*download);
                f.upload = SpeedCap::of(*upload);
            }
            Action::Quota { limit, period, direction, then_limit } => {
                f.action = FormAction::Quota;
                f.quota = Amount::of(Kind::Data, limit.0);
                f.period = *period;
                f.quota_direction = *direction;
                f.quota_then = SpeedCap::of(*then_limit);
            }
        }
        let m = &rule.matcher;
        f.app = m.app.as_ref().map(|a| a.0.clone()).unwrap_or_default();
        f.everyone = m.app.is_none();
        f.protocol = m.protocol;
        f.remote = m.remote.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(", ");
        f.ports = m.remote_ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ");
        f.domains = m.domains.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(", ");
        f.ends = Ends::of(rule.expires_at);
        if rule.expires_at.is_some() {
            f.when = When::ForAWhile;
        }
        if let Some(s) = &rule.schedule {
            f.when = When::Scheduled;
            for (i, day) in Day::ALL.iter().enumerate() {
                f.days[i] = s.days.contains(day);
            }
            if let (Some(from), Some(until)) = (s.from, s.until) {
                f.all_day = false;
                f.from = from.to_string();
                f.until = until.to_string();
            }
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

    /// How many of the conditions behind "Only for some traffic…" are set.
    fn conditions(&self) -> usize {
        let texts = [&self.remote, &self.ports, &self.domains, &self.networks];
        texts.iter().filter(|t| !t.trim().is_empty()).count()
            + usize::from(self.protocol.is_some())
            + usize::from(self.metered.is_some())
    }

    /// Everything typed or chosen, to compare.
    fn content(&self) -> String {
        format!(
            "{:?}",
            (
                (&self.name, self.action, self.direction, &self.download, &self.upload),
                (&self.quota, self.period, self.quota_direction, &self.quota_then, &self.app),
                (&self.remote, &self.ports, &self.domains, self.protocol, self.days, self.everyone),
                (self.when, &self.ends, self.all_day, &self.from, &self.until),
                (self.metered, &self.networks),
            )
        )
    }

    /// The rule as it is now, once it is complete.
    pub(super) fn rule(&self) -> Result<Rule, String> {
        serde_json::from_value(self.build()?).map_err(|e| e.to_string())
    }

    /// Whether it cuts off every app, always.
    fn blocks_everything(rule: &Rule) -> bool {
        let m = &rule.matcher;
        let hosts = m.remote.len() + m.domains.len() + m.remote_ports.len() + m.local_ports.len();
        matches!(rule.action, Action::Block { .. })
            && (m.app.is_none() || m.app.as_ref().is_some_and(|a| a.0 == "*"))
            && (hosts, m.protocol, m.uid) == (0, None, None)
            && rule.network.is_none()
    }

    /// Builds the rule JSON, validating what can be checked locally.
    pub(super) fn build(&self) -> Result<Value, String> {
        let mut m = serde_json::Map::new();
        if !self.everyone {
            if self.app.trim().is_empty() {
                return Err("Choose an app, or “Every app”.".into());
            }
            m.insert("app".into(), json!(self.app.trim()));
        }
        let action = match self.action {
            FormAction::Block => json!({"type": "block", "direction": self.direction}),
            FormAction::Allow => json!({"type": "allow"}),
            FormAction::Limit => {
                let (down, up) = (self.download.bytes("download")?, self.upload.bytes("upload")?);
                if down.is_none() && up.is_none() {
                    return Err("Tick downloads, uploads or both, and type the speed.".into());
                }
                json!({"type": "limit", "download": down, "upload": up})
            }
            FormAction::Quota => {
                let limit = self.quota.bytes()?.ok_or("Type how much data it may use.")?;
                let mut q = json!({"type": "quota", "limit": limit, "period": self.period, "direction": self.quota_direction});
                if self.quota_then.on {
                    let to = self.quota_then.amount.bytes()?.ok_or("Type the speed to slow down to.")?;
                    q["then_limit"] = json!(to);
                }
                q
            }
        };
        if let Some(p) = self.protocol {
            m.insert("protocol".into(), json!(p));
        }
        let mut nets = Vec::new();
        for n in split_list(&self.remote) {
            let net = match n.parse::<std::net::IpAddr>() {
                Ok(ip) => format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 }),
                Err(_) => n.clone(),
            };
            let probe = json!({"match": {"remote": [&net]}, "action": {"type": "allow"}});
            if serde_json::from_value::<Rule>(probe).is_err() {
                return Err(format!("“{n}” isn't an address like 203.0.113.7 or 10.0.0.0/8. Names go under Websites and hosts."));
            }
            nets.push(net);
        }
        if !nets.is_empty() {
            m.insert("remote".into(), json!(nets));
        }
        let ports = split_list(&self.ports);
        if let Some(bad) = ports.iter().find(|p| p.parse::<nwl_core::rules::PortRange>().is_err()) {
            return Err(format!("“{bad}” isn't a port. Type numbers up to 65535, like 443 or 8000-8100."));
        }
        if !ports.is_empty() {
            m.insert("remote_ports".into(), json!(ports));
        }
        let domains = split_list(&self.domains);
        for d in &domains {
            let probe = json!({"match": {"domains": [d]}, "action": {"type": "allow"}});
            if serde_json::from_value::<Rule>(probe).is_err() {
                return Err(format!("“{d}” isn't a name like example.com or *.example.com."));
            }
        }
        if !domains.is_empty() {
            m.insert("domains".into(), json!(domains));
        }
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
        if self.when == When::ForAWhile && self.ends.at.is_none() {
            return Err("Choose for how long.".into());
        }
        // A scheduled rule can also end: kept from the rule being edited.
        if let (true, Some(at)) = (self.when != When::Always, self.ends.at) {
            rule["expires_at"] = json!(at);
        }
        if self.when == When::Scheduled {
            let days: Vec<Day> = (0..7).filter(|&i| self.days[i]).map(Day::from_index).collect();
            let mut sched = json!({"days": days});
            if !self.all_day {
                let (from, until) = (parse_time(&self.from)?, parse_time(&self.until)?);
                if from == until {
                    return Err("From and until are the same time. Tick “All day” for the whole day.".into());
                }
                sched["from"] = json!(from);
                sched["until"] = json!(until);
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

/// How a rule would get along with the others.
#[derive(Debug, Default, PartialEq)]
struct Overlap {
    /// An earlier rule that decides everything this one is about: its id and
    /// place in the list.
    hidden_by: Option<(u64, usize)>,
    /// A rule that would never decide anything any more.
    hides: Option<u64>,
    /// A limit or quota for exactly the same traffic.
    twin: Option<u64>,
}

fn overlap(rules: &[Rule], new: &Rule, editing: Option<u64>) -> Overlap {
    let mut out = Overlap::default();
    let same_kind = |a: &Action, b: &Action| {
        matches!(
            (a, b),
            (Action::Limit { .. }, Action::Limit { .. }) | (Action::Quota { .. }, Action::Quota { .. })
        )
    };
    out.twin = rules
        .iter()
        .find(|r| {
            Some(r.id) != editing
                && r.enabled
                && r.matcher == new.matcher
                && same_kind(&r.action, &new.action)
        })
        .map(|r| r.id);
    if !matches!(new.action, Action::Block { .. } | Action::Allow) {
        return out;
    }
    let hidden = |rules: &[Rule]| {
        nwl_core::rules::RuleSet::new(rules.to_vec()).map(|s| s.shadowed()).unwrap_or_default()
    };
    let before = hidden(rules);
    let mut after = rules.to_vec();
    let id = match editing.and_then(|id| after.iter().position(|r| r.id == id)) {
        Some(at) => {
            after[at] = new.clone();
            new.id
        }
        None => {
            let id = rules.iter().map(|r| r.id).max().unwrap_or(0) + 1;
            after.push(Rule { id, ..new.clone() });
            id
        }
    };
    let now = hidden(&after);
    out.hidden_by = now
        .iter()
        .find(|(hidden, _)| *hidden == id)
        .and_then(|(_, by)| Some((*by, rules.iter().position(|r| r.id == *by)?)));
    // Placed above the rule that hides it, it might hide others: only what
    // it does where it is now is said.
    out.hides = now.iter().find(|h| h.1 == id && !before.contains(h)).map(|(hidden, _)| *hidden);
    out
}

impl NwlApp {
    /// Opens the rule form.
    pub(super) fn open_form(&mut self, mut form: RuleForm) {
        form.opened_with = form.content();
        form.fresh = form.app.is_empty() && !form.everyone;
        lock(&self.data).rule_form_result = None;
        self.form = Some(form);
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
        let icons = self.icon_uris.clone();
        let (picks, names, rules, member, warnings) = {
            let d = lock(&self.data);
            let member = d.role() == Role::Member;
            (
                picks(&d),
                words::Names::of(d.apps()),
                d.rules.clone(),
                member,
                cannot(&d, form.action, form.everyone),
            )
        };
        let title = match &form.editing {
            Some(_) => "Edit rule".to_string(),
            None => "New rule".into(),
        };
        let changed = form.content() != form.opened_with;
        let (mut save, mut preview, mut cancel) = (false, false, false);
        let mut index = None;
        let mut edit_other = None;
        let below = if form.previewed.is_some() { 260.0 } else { 150.0 };
        let open = dialog_frame(ctx, "rule-form", &title, 600.0, changed, |ui| {
            dialog_body(ui, below, |ui| {
                form_fields(ui, &mut form, &picks, &icons, member, &warnings);
            });
            ui.separator();
            let built = form.rule();
            let mut everything = false;
            match &built {
                Ok(rule) => {
                    ui.add(egui::Label::new(
                        RichText::new(format!("{}.", words::sentence(rule, &names))).strong(),
                    ));
                    everything = RuleForm::blocks_everything(rule);
                    if everything {
                        problem(ui, "This cuts off every app on this computer, browsers included.");
                    }
                    let covers = |p: &Pick| rule.matcher.app.as_ref().is_none_or(|a| a.matches_app(&p.app));
                    if !form.everyone && !picks.iter().any(covers) {
                        let text = "⚠ No app seen so far matches this. Pick one from the list, or keep it \
                                    for a program that hasn't used the network yet.";
                        ui.label(RichText::new(text).small().color(ink(col_accent())));
                    }
                    let service = picks.iter().find(|p| covers(p) && p.app.keeps_computer_online());
                    let whole = rule.matcher.remote.is_empty()
                        && rule.matcher.domains.is_empty()
                        && rule.matcher.remote_ports.is_empty();
                    if let (Action::Block { .. }, true, false, Some(p)) =
                        (&rule.action, whole, form.everyone, service)
                    {
                        problem(
                            ui,
                            &format!(
                                "This covers {}, which other apps need to look up names or to connect: blocking \
                                 it can take this computer offline.",
                                p.name
                            ),
                        );
                    }
                    let editing = form.editing.as_ref().map(|r| r.id);
                    let o = overlap(&rules, rule, editing);
                    let called = |id: u64| {
                        let rule = rules.iter().find(|r| r.id == id);
                        rule.map_or(format!("rule #{id}"), |r| format!("“{}”", words::title(r, &names)))
                    };
                    let note = |text: String| RichText::new(text).small().color(ink(col_accent()));
                    if let Some((by, at)) = o.hidden_by {
                        let text = format!("⚠ {} comes first and already decides all of this.", called(by));
                        ui.label(note(text));
                        if editing.is_none() {
                            checkbox(ui, &mut form.above, "Put this rule above it, so that it counts");
                            index = form.above.then_some(at);
                        } else {
                            ui.weak("Move this rule above it in the list to make it count.");
                        }
                    }
                    if let Some(id) = o.hides {
                        ui.label(note(format!("⚠ {} will no longer decide anything.", called(id))));
                    }
                    if let Some(id) = o.twin {
                        ui.horizontal_wrapped(|ui| {
                            let counts = if form.action == FormAction::Limit {
                                "the lower limit counts"
                            } else {
                                "both count the same data"
                            };
                            let text = format!("⚠ {} is about the same traffic: {counts}.", called(id));
                            ui.label(note(text));
                            if form.editing.is_none() && ui.small_button("Edit that one").clicked() {
                                edit_other = Some(id);
                            }
                        });
                    }
                }
                Err(missing) => {
                    ui.weak(missing);
                }
            }
            if let Some(e) = form.error.as_ref().filter(|e| built.as_ref().err() != Some(e)) {
                problem(ui, e);
            }
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                let button = match (everything, form.editing.is_some()) {
                    (true, _) => danger("Block every app"),
                    (_, true) => primary("Save changes"),
                    _ => primary("Add rule"),
                };
                save = ui.add_enabled(built.is_ok(), button).clicked();
                cancel = ui.button("Cancel").clicked();
                let hint = "What this would change for the connections open now; nothing is saved";
                let check = ui.add_enabled(built.is_ok(), egui::Button::new("Preview"));
                preview = check.on_hover_text(hint).clicked();
            });
            self.preview_result(ui, &form);
        });
        if let Some(rule) = edit_other.and_then(|id| rules.iter().find(|r| r.id == id)) {
            self.open_form(RuleForm::from_rule(rule));
            return;
        }
        if cancel || !open {
            if changed {
                // Closed by Esc or by mistake: what was typed isn't lost.
                self.closed_form = Some((Instant::now(), form));
            }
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
                    let title = form.rule().map(|r| words::title(&r, &names)).unwrap_or_default();
                    let call = match &form.editing {
                        Some(orig) => Call::new(
                            "PUT",
                            format!("/api/rules/{}", orig.id),
                            Some(rule),
                            format!("Saved: {title}"),
                        ),
                        None => {
                            let at = index.map(|i| format!("?index={i}")).unwrap_or_default();
                            Call::new(
                                "POST",
                                format!("/api/rules{at}"),
                                Some(rule),
                                format!("Added: {title}"),
                            )
                        }
                    };
                    let _ = self.poller.send(Request::Call(Call { rule_form: true, ..call }));
                }
            }
        }
        self.form = Some(form);
    }

    /// The answer to the form's last "Preview", while the form still
    /// holds that rule.
    fn preview_result(&self, ui: &mut Ui, form: &RuleForm) {
        let Some(sent) = &form.previewed else { return };
        ui.separator();
        if form.build().ok().as_ref() != Some(sent) {
            ui.weak("The rule changed since: preview it again to see what it does.");
            return;
        }
        let data = lock(&self.data);
        let p = match &data.preview {
            None => {
                ui.weak("Checking…");
                return;
            }
            Some(Err(e)) => return problem(ui, e),
            Some(Ok(p)) => p,
        };
        egui::ScrollArea::vertical().id_salt("preview").max_height(100.0).show(ui, |ui| {
            if p.changes.is_empty() {
                let n = plural(p.connections as i64, "open connection");
                ui.label(format!("None of the {n} would be treated differently."));
                use chrono::{Datelike, Timelike};
                let now = chrono::Local::now();
                let day = Day::from_index(now.weekday().num_days_from_monday() as usize);
                let minute = (now.hour() * 60 + now.minute()) as u16;
                let outside = serde_json::from_value::<Rule>(sent.clone())
                    .is_ok_and(|r| r.schedule.is_some_and(|s| !s.active(day, minute)));
                if outside {
                    ui.weak("It is outside the rule's hours now: it changes nothing until they start.");
                }
            }
            for ch in p.changes.iter().take(8) {
                let n = plural(ch.connections as i64, "connection");
                ui.label(format!("{} ({n}): {} → {}", ch.name, ch.before, ch.after));
            }
            if p.changes.len() > 8 {
                ui.weak(format!("…and {} more programs", p.changes.len() - 8));
            }
            for note in &p.notes {
                ui.weak(note);
            }
        });
    }
}

/// What this kind of rule can't do on this computer: for the first
/// direction or the whole, and for uploads.
fn cannot(d: &crate::data::Data, action: FormAction, everyone: bool) -> [Option<String>; 2] {
    match action {
        FormAction::Limit if everyone => [d.cannot("limit_global"), d.cannot("limit_global")],
        FormAction::Limit => [d.cannot("limit_download"), d.cannot("limit_upload")],
        FormAction::Quota => [d.cannot("quota"), None],
        FormAction::Allow => [d.cannot("allow_before_block"), None],
        FormAction::Block => [d.cannot("block_app"), None],
    }
}

/// A text field with its name above it.
fn text_field(ui: &mut Ui, name: &str, text: &mut String, hint: &str) -> egui::Response {
    ui.vertical(|ui| {
        field_name(ui, name);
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

pub(super) fn field_name(ui: &mut Ui, name: &str) {
    ui.label(RichText::new(name).strong());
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

fn form_fields(
    ui: &mut Ui,
    f: &mut RuleForm,
    picks: &[Pick],
    icons: &std::collections::HashMap<AppId, String>,
    member: bool,
    cannot: &[Option<String>; 2],
) {
    let mut kinds = vec![(FormAction::Block, "Block", 0)];
    // A member's rules can't allow anything (they could undo someone else's
    // block).
    if !member {
        kinds.push((FormAction::Allow, "Allow", 0));
    }
    kinds.push((FormAction::Limit, "Limit speed", 0));
    kinds.push((FormAction::Quota, "Data quota", 0));
    ui.horizontal_wrapped(|ui| segmented(ui, &mut f.action, &kinds));
    if f.action != FormAction::Limit {
        if let Some(why) = &cannot[0] {
            problem(ui, &format!("Doesn't work on this computer: {why}"));
        }
    }
    ui.add_space(8.0);

    field_name(ui, "For");
    ui.horizontal(|ui| {
        segmented(ui, &mut f.everyone, &[(false, "An app", 0), (true, "Every app", 0)]);
    });
    if !f.everyone {
        let hint = "Search your apps, or type a path or pattern like /opt/*";
        app_picker(ui, &mut f.app, hint, picks, icons, &mut f.fresh);
    }
    ui.add_space(8.0);

    match f.action {
        FormAction::Block => {
            field_name(ui, "Block");
            let labels = ["Everything", "Incoming only", "Outgoing only"];
            direction_choice(ui, "dir", &mut f.direction, labels);
        }
        FormAction::Limit => {
            let why = [cannot[0].as_deref(), cannot[1].as_deref()];
            speed_caps(ui, &mut f.download, &mut f.upload, &mut false, why);
            if f.everyone {
                ui.weak("All apps share this speed together.");
            }
        }
        FormAction::Quota => quota_fields(ui, f, &mut false),
        FormAction::Allow => {
            ui.weak("Allowed even if a rule further down blocks it. Useful for exceptions.");
        }
    }
    ui.add_space(8.0);

    field_name(ui, "When");
    ui.horizontal_wrapped(|ui| {
        segmented(
            ui,
            &mut f.when,
            &[
                (When::Always, "Always", 0),
                (When::ForAWhile, "For a while", 0),
                (When::Scheduled, "On a schedule", 0),
            ],
        );
    });
    match f.when {
        When::Always => {}
        When::ForAWhile => f.ends.show(ui, false),
        When::Scheduled => schedule_fields(ui, f),
    }
    ui.add_space(8.0);

    let set = f.conditions();
    let title = match set {
        0 => "Only for some websites, ports or networks (optional)".to_string(),
        n => format!("Only for some websites, ports or networks ({n} set)"),
    };
    let more = egui::CollapsingHeader::new(title).id_salt("conditions").open(Some(f.more)).show(ui, |ui| {
        condition_fields(ui, f);
    });
    if more.header_response.clicked() {
        f.more = !f.more;
    }
    ui.add_space(4.0);
    text_field(ui, "Name (optional)", &mut f.name, "Shown in the list instead of what it does");
    if member {
        ui.weak("Your rules cover only your own account's traffic.");
    }
}

/// Amount, period and what happens then: also the short "Quota" dialog.
/// Returns whether Enter was pressed; `fresh` puts the cursor in the amount.
pub(super) fn quota_amount(ui: &mut Ui, f: &mut RuleForm, fresh: &mut bool) -> bool {
    field_name(ui, "It may use");
    let edit = f.quota.show(ui, "Amount of data");
    if std::mem::take(fresh) {
        edit.request_focus();
    }
    let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
    ui.horizontal_wrapped(|ui| {
        segmented(
            ui,
            &mut f.period,
            &[(Period::Day, "a day", 0), (Period::Week, "a week", 0), (Period::Month, "a month", 0)],
        );
        ui.weak(match f.period {
            Period::Day => "Starts over every midnight.",
            Period::Week => "Starts over on Monday.",
            Period::Month => "Starts over on the 1st.",
        });
    });
    enter
}

pub(super) fn quota_then(ui: &mut Ui, f: &mut RuleForm) -> bool {
    field_name(ui, "When it's used up");
    let slow = &mut f.quota_then;
    radio(ui, &mut slow.on, false, "Block it until the next one starts");
    let ticked = radio(ui, &mut slow.on, true, "Slow it down to").clicked();
    let mut enter = false;
    if slow.on {
        ui.indent("slow", |ui| {
            let edit = slow.amount.show(ui, "Slow it down to");
            if ticked {
                edit.request_focus();
            }
            enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        });
    }
    enter
}

fn quota_fields(ui: &mut Ui, f: &mut RuleForm, fresh: &mut bool) {
    quota_amount(ui, f, fresh);
    ui.add_space(8.0);
    quota_then(ui, f);
    ui.add_space(8.0);
    field_name(ui, "Counting");
    direction_choice(ui, "qdir", &mut f.quota_direction, ["Everything", "Downloads", "Uploads"]);
}

fn direction_choice(ui: &mut Ui, id: &str, dir: &mut Direction, labels: [&str; 3]) {
    let choices =
        [(Direction::Both, labels[0], 0), (Direction::In, labels[1], 0), (Direction::Out, labels[2], 0)];
    ui.push_id(id, |ui| ui.horizontal_wrapped(|ui| segmented(ui, dir, &choices)));
}

fn schedule_fields(ui: &mut Ui, f: &mut RuleForm) {
    let every = [false; 7];
    let weekdays = [true, true, true, true, true, false, false];
    let weekends = [false, false, false, false, false, true, true];
    ui.horizontal_wrapped(|ui| {
        for (label, days) in [("Every day", every), ("Weekdays", weekdays), ("Weekends", weekends)] {
            let on = f.days == days || (days == every && f.days == [true; 7]);
            if chip(ui, on, label).clicked() {
                f.days = days;
            }
        }
    });
    // A line of their own, so that none ends up alone on the next.
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        const DAYS: [&str; 7] =
            ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
        for (i, name) in DAYS.iter().enumerate() {
            let day = ui.toggle_value(&mut f.days[i], &name[..3]);
            day.widget_info(|| {
                egui::WidgetInfo::selected(egui::WidgetType::Checkbox, true, f.days[i], *name)
            });
        }
    });
    ui.horizontal_wrapped(|ui| {
        checkbox(ui, &mut f.all_day, "All day");
        if !f.all_day {
            for (name, text) in [("From", &mut f.from), ("Until", &mut f.until)] {
                ui.label(name.to_lowercase());
                let edit = ui.add(
                    egui::TextEdit::singleline(text)
                        .desired_width(56.0)
                        .margin(egui::Margin::symmetric(8, 5)),
                );
                text_name(&edit, name);
            }
            if let (Ok(from), Ok(until)) = (parse_time(&f.from), parse_time(&f.until)) {
                if from > until {
                    ui.weak("the next day");
                }
            }
        }
    });
    if let Some(at) = f.ends.at {
        ui.horizontal_wrapped(|ui| {
            ui.weak(format!("The rule also ends {}.", words::at_moment(at)));
            if ui.small_button("Don't end it").clicked() {
                f.ends = Ends::default();
            }
        });
    }
}

fn condition_fields(ui: &mut Ui, f: &mut RuleForm) {
    pair(ui, |c| {
        text_field(&mut c[0], "Websites and hosts", &mut f.domains, "example.com, *.ads.example")
            .on_hover_text(
                "A name includes everything under it. Matched by the addresses it was looked up to.",
            );
        let last = c.len() - 1;
        text_field(&mut c[last], "Addresses", &mut f.remote, "203.0.113.7, 10.0.0.0/8");
    });
    pair(ui, |c| {
        text_field(&mut c[0], "Ports", &mut f.ports, "443, 8000-8100");
        let last = c.len() - 1;
        field_name(&mut c[last], "Protocol");
        let choices = [(None, "Any", 0), (Some(Protocol::Tcp), "TCP", 0), (Some(Protocol::Udp), "UDP", 0)];
        c[last].horizontal(|ui| segmented(ui, &mut f.protocol, &choices));
    });
    pair(ui, |c| {
        field_name(&mut c[0], "Only while on");
        let combo = egui::ComboBox::from_id_salt("metered")
            .width(180.0)
            .selected_text(metered_label(f.metered))
            .show_ui(&mut c[0], |ui| {
                for choice in [None, Some(true), Some(false)] {
                    ui.selectable_value(&mut f.metered, choice, metered_label(choice));
                }
            });
        combo_name(&combo.response, "Only while on", metered_label(f.metered));
        let last = c.len() - 1;
        text_field(&mut c[last], "Networks named", &mut f.networks, "Home, Pixel 8");
    });
    ui.weak("Metered networks are phone hotspots, mobile data, and any you mark as metered.");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(json: &str) -> Rule {
        serde_json::from_str(json).unwrap()
    }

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
                "network":{"metered":true,"names":["Pixel 8","Office"]},"expires_at":4000000000}"#,
            r#"{"id":7,"name":"","enabled":true,"match":{"app":"/usr/bin/dropbox"},
                "action":{"type":"quota","limit":"500MB","period":"day","direction":"out"}}"#,
            r#"{"id":8,"name":"","enabled":true,"match":{"app":"steam"},
                "action":{"type":"quota","limit":"20GB","period":"month","then_limit":"100kB/s"}}"#,
            r#"{"id":9,"name":"x","enabled":true,"match":{},"action":{"type":"block","direction":"in"},
                "schedule":{"days":["sat","sun"]}}"#,
            r#"{"id":2,"name":"ok","enabled":true,"match":{"remote":["192.168.1.0/24"]},"action":{"type":"allow"}}"#,
            r#"{"id":3,"name":"for now","match":{"app":"curl"},"action":{"type":"block"},"expires_at":4000000000}"#,
        ];
        for json in rules {
            let rule = rule(json);
            let back = RuleForm::from_rule(&rule).rule().unwrap();
            assert_eq!(back, rule, "{json}");
        }
    }

    #[test]
    fn blocking_everything_has_to_be_meant() {
        assert!(RuleForm::default().build().unwrap_err().contains("Choose an app"));
        let all = RuleForm { everyone: true, ..RuleForm::default() };
        assert!(RuleForm::blocks_everything(&all.rule().unwrap()));
        let hosts = RuleForm { domains: "example.com".into(), ..all };
        assert!(!RuleForm::blocks_everything(&hosts.rule().unwrap()));
        let one = RuleForm::for_app(&AppId("/usr/bin/steam".into()));
        assert!(!RuleForm::blocks_everything(&one.rule().unwrap()));
    }

    #[test]
    fn mistakes_are_explained_in_words() {
        let app = || RuleForm::for_app(&AppId("/usr/bin/steam".into()));
        let error = |f: RuleForm| f.rule().unwrap_err();
        assert!(error(RuleForm { remote: "example.com".into(), ..app() }).contains("Websites and hosts"));
        assert!(error(RuleForm { ports: "http".into(), ..app() }).contains("isn't a port"));
        assert!(error(RuleForm { when: When::ForAWhile, ..app() }).contains("how long"));
        let same = |from: &str| RuleForm {
            when: When::Scheduled,
            all_day: false,
            from: from.into(),
            until: "9".into(),
            ..app()
        };
        assert!(error(same("9:00")).contains("same time"));
        assert!(error(same("noonish")).contains("isn't a time"));
        assert!(error(RuleForm { action: FormAction::Limit, ..app() }).contains("download speed"));
        assert!(error(RuleForm { action: FormAction::Quota, ..app() }).contains("how much data"));
        let mut slow = RuleForm { action: FormAction::Quota, quota: Amount::of(Kind::Data, 1_000), ..app() };
        slow.quota_then.on = true;
        assert!(error(slow.clone()).contains("slow down to"));
        slow.quota_then = SpeedCap::of(Some(Rate(100_000)));
        assert_eq!(slow.build().unwrap()["action"]["then_limit"], 100_000);
    }

    #[test]
    fn overlaps_are_noticed_before_saving() {
        let rules = vec![
            rule(r#"{"id":1,"match":{"app":"steam"},"action":{"type":"allow"}}"#),
            rule(r#"{"id":2,"match":{"app":"curl"},"action":{"type":"limit","download":5}}"#),
        ];
        let block = rule(r#"{"match":{"app":"steam"},"action":{"type":"block"}}"#);
        assert_eq!(overlap(&rules, &block, None).hidden_by, Some((1, 0)));
        let limit = rule(r#"{"match":{"app":"curl"},"action":{"type":"limit","upload":9}}"#);
        assert_eq!(overlap(&rules, &limit, None).twin, Some(2));
        assert_eq!(overlap(&rules, &limit, Some(2)).twin, None, "not itself");
        let other = rule(r#"{"match":{"app":"rclone"},"action":{"type":"block"}}"#);
        assert_eq!(overlap(&rules, &other, None), Overlap::default());
        // Widening an earlier rule can leave a later one with nothing to do.
        let rules =
            vec![rules[0].clone(), rule(r#"{"id":3,"match":{"app":"curl"},"action":{"type":"block"}}"#)];
        let everyone = rule(r#"{"id":1,"action":{"type":"allow"}}"#);
        assert_eq!(overlap(&rules, &everyone, Some(1)).hides, Some(3));
    }
}
