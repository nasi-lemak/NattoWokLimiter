//! The Applications tab: the app table, what a new user sees first, and the
//! speed-limit and quota dialogs. An app's details are in `detail`.

use super::*;
use crate::actions::{QuickAction, Target, BLOCK_SPANS};
use crate::status::{self, AppStatus, Tone};
use crate::words;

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

fn sort_apps(apps: &mut [AppRow], sort: Sort<AppCol>) {
    let Some((col, desc)) = sort else { return };
    // Stable, so equal rows keep the daemon's order.
    apps.sort_by(|a, b| {
        let (a, b) = (&a.view, &b.view);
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

/// Which apps are listed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum AppFilter {
    All,
    /// Any traffic in the last minute.
    Active,
    Restricted,
}

/// What can be done with an app, from its row, its menu or its details.
#[derive(Clone)]
pub(super) enum AppAction {
    Quick(QuickAction),
    /// Open or close its details.
    Toggle,
    Limit,
    Quota,
    /// A new rule with the app filled in.
    Rule,
    /// A block on some days or hours.
    Schedule,
    Test,
    History,
    CopyPath,
}

/// An app with what is worked out about it for a row or its details.
pub(super) struct AppRow {
    pub(super) view: AppView,
    pub(super) status: AppStatus,
    pub(super) target: Target,
}

impl AppRow {
    pub(super) fn new(d: &crate::data::Data, a: &AppView) -> Self {
        AppRow { view: a.clone(), status: status::app_status(d, a), target: status::target(d, a) }
    }
}

fn period_word(p: Period) -> &'static str {
    match p {
        Period::Day => "day",
        Period::Week => "week",
        Period::Month => "month",
    }
}

pub(super) const NOT_ADMIN: &str = "Only an administrator can block or limit an app for everyone; \
    your own rules are in the Rules tab";

pub(super) fn tone_color(tone: Tone) -> Color32 {
    match tone {
        Tone::Quiet => crate::theme::current().weak,
        Tone::Set => col_down(),
        Tone::Warn => col_accent(),
        Tone::Stop => col_bad(),
    }
}

/// Told apart by shape too, not only by color.
pub(super) fn tone_symbol(tone: Tone) -> &'static str {
    match tone {
        Tone::Quiet => "",
        Tone::Set => "●",
        Tone::Warn => "⚠",
        Tone::Stop => "🚫",
    }
}

/// How long to block for: opened by "▾" beside Block or Unblock.
fn block_menu(ui: &mut Ui, row: &AppRow) -> Option<AppAction> {
    let mut out = None;
    ui.set_min_width(180.0);
    let blocked = row.target.blocked();
    ui.weak(if blocked.is_some() { "Keep it blocked" } else { "Block it" });
    let mut item = |ui: &mut Ui, label: &str, action: AppAction| {
        if ui.button(label).clicked() {
            out = Some(action);
            ui.close();
        }
    };
    if blocked.is_none_or(|r| r.expires_at.is_some()) {
        item(ui, "Until I unblock it", AppAction::Quick(QuickAction::Block));
    }
    for secs in BLOCK_SPANS {
        let label = format!("For {}", crate::actions::how_long(secs));
        item(ui, &label, AppAction::Quick(QuickAction::BlockFor(secs)));
    }
    if blocked.is_none() {
        ui.separator();
        item(ui, "On a schedule…", AppAction::Schedule);
    }
    out
}

/// Block or Unblock, with "▾" for how long; Allow or Block for an app that
/// waits; and where the way out is when something else blocks it.
pub(super) fn block_controls(ui: &mut Ui, row: &AppRow, admin: bool, in_detail: bool) -> Option<AppAction> {
    use nwl_core::api::Answer;
    let mut out = None;
    let size = egui::vec2(70.0, 26.0);
    let mut button = |ui: &mut Ui, button: egui::Button<'static>, hint: &str, action: AppAction| {
        let response = ui.add_enabled_ui(admin, |ui| ui.add(button.min_size(size))).inner;
        if response.on_hover_text(hint).on_disabled_hover_text(NOT_ADMIN).clicked() {
            out = Some(action);
        }
    };
    if row.view.waiting {
        let answer = |a: Answer| AppAction::Quick(QuickAction::Answer(a));
        button(ui, primary("Allow"), "Allow it from now on", answer(Answer::Allow));
        button(ui, egui::Button::new("Block"), "Keep it off the network", answer(Answer::Block));
        return out;
    }
    if row.target.blocked().is_some() {
        button(
            ui,
            egui::Button::new("Unblock"),
            "Let it use the network again",
            AppAction::Quick(QuickAction::Unblock),
        );
    } else if row.view.blocked {
        // Blocked by a quota, a schedule or a rule shared with other apps.
        if !in_detail
            && ui
                .add(egui::Button::new("Why?").min_size(size))
                .on_hover_text("What blocks it, and how to change that")
                .clicked()
        {
            out = Some(AppAction::Toggle);
        }
        return out;
    } else {
        button(
            ui,
            egui::Button::new("Block"),
            "Cut it off the network now",
            AppAction::Quick(QuickAction::Block),
        );
    }
    ui.spacing_mut().item_spacing.x = 2.0;
    ui.add_enabled_ui(admin, |ui| {
        let menu = ui
            .push_id((&row.view.app, "block-for"), |ui| ui.menu_button("▾", |ui| block_menu(ui, row)))
            .inner;
        let name = format!("Block {} for a while", row.view.name);
        named(menu.response, &name).on_hover_text("Block it for a while").on_disabled_hover_text(NOT_ADMIN);
        out = menu.inner.flatten().or(out.take());
    });
    out
}

/// Everything that can be done with an app.
/// `all`: also what has a button of its own where there is room.
pub(super) fn app_menu(
    ui: &mut Ui,
    row: &AppRow,
    admin: bool,
    may_add: bool,
    all: bool,
) -> Option<AppAction> {
    let mut out = None;
    let mut item = |ui: &mut Ui, label: &str, action: AppAction| {
        if ui.button(label).clicked() {
            out = Some(action);
            ui.close();
        }
    };
    ui.set_min_width(190.0);
    if admin && all {
        item(ui, "Limit speed…", AppAction::Limit);
    }
    if may_add {
        item(ui, "Set a data quota…", AppAction::Quota);
    }
    if admin && all && !row.view.waiting {
        if row.target.blocked().is_some() {
            item(ui, "Unblock", AppAction::Quick(QuickAction::Unblock));
        } else if !row.view.blocked {
            item(ui, "Block", AppAction::Quick(QuickAction::Block));
            item(ui, "Block for 1 hour", AppAction::Quick(QuickAction::BlockFor(3600)));
            item(ui, "Block on a schedule…", AppAction::Schedule);
        }
    }
    if may_add {
        item(ui, "Another rule…", AppAction::Rule);
    }
    ui.separator();
    item(ui, "Usage over time", AppAction::History);
    item(ui, "Can it connect? Check…", AppAction::Test);
    item(ui, "Copy the program's path", AppAction::CopyPath);
    out
}

/// "⋯", opening [`app_menu`].
pub(super) fn app_menu_button(
    ui: &mut Ui,
    row: &AppRow,
    admin: bool,
    may_add: bool,
    all: bool,
) -> Option<AppAction> {
    // Keyed by the app, not the row: rows re-sort every second.
    ui.push_id(&row.view.app, |ui| {
        let menu = ui.menu_button("⋯", |ui| app_menu(ui, row, admin, may_add, all));
        named(menu.response, &format!("More for {}", row.view.name)).on_hover_text("More");
        menu.inner.flatten()
    })
    .inner
}

/// Keeps the status apart from the number before it.
const STATUS_GAP: f32 = 10.0;

/// The status in words, and below it until when, how fast or why.
fn status_cell(ui: &mut Ui, s: &AppStatus) {
    let color = ink(tone_color(s.tone));
    let hover = match &s.quota {
        Some(q) if status::quota_text(q).starts_with(&s.detail) => status::quota_text(q),
        Some(q) => format!("{}\n{}", s.detail, status::quota_text(q)),
        None => s.detail.clone(),
    };
    column(ui, ui.available_width(), |ui| {
        if s.detail.is_empty() {
            // One line: in the middle, like the name.
            ui.add_space(9.0);
        }
        ui.style_mut().interaction.selectable_labels = false;
        ui.spacing_mut().interact_size.y = 17.0;
        ui.spacing_mut().item_spacing.x = 5.0;
        ui.horizontal(|ui| {
            let symbol = tone_symbol(s.tone);
            if !symbol.is_empty() {
                ui.label(RichText::new(symbol).small().color(color));
            }
            let text = RichText::new(&s.text).color(color);
            let text = if s.tone == Tone::Quiet { text } else { text.strong() };
            ui.add(egui::Label::new(text).truncate());
        });
        if !s.detail.is_empty() {
            ui.horizontal(|ui| {
                // Full says nothing more than "used up".
                // Another rule's bar would read as the limit's.
                let own = s.quota.as_ref().filter(|q| !q.exhausted && s.rule == Some(q.rule));
                if let Some(q) = own {
                    quota_bar(ui, 30.0, q.used as f32 / q.limit.max(1) as f32, quota_color(q));
                }
                ui.add(egui::Label::new(RichText::new(&s.detail).small().weak()).truncate());
            });
        }
    })
    .on_hover_text(hover);
}

pub(super) struct LimitDialog {
    target: Target,
    pub(super) down: SpeedCap,
    pub(super) up: SpeedCap,
    ends: Ends,
    /// Another limit that covers this app too, in words.
    also: Option<(u64, String)>,
    cannot: [Option<String>; 2],
    /// Just opened: the cursor goes in the first field.
    fresh: bool,
}

/// "Data quota" for one app. Holds the rule form, so an existing quota keeps
/// the conditions this short dialog doesn't show.
pub(super) struct QuotaDialog {
    name: String,
    form: RuleForm,
    used: Option<nwl_core::quota::QuotaStatus>,
    cannot: Option<String>,
    fresh: bool,
}

impl NwlApp {
    pub(super) fn app_action(&mut self, ctx: &egui::Context, row: &AppRow, action: AppAction) {
        let a = &row.view;
        match action {
            AppAction::Quick(q) => self.quick_action(&row.target, &q),
            AppAction::Toggle => {
                self.expanded =
                    if self.expanded.as_ref() == Some(&a.app) { None } else { Some(a.app.clone()) }
            }
            AppAction::Limit => {
                let d = lock(&self.data);
                let own = row.target.limit.as_ref();
                let (down, up) = match own.map(|r| &r.action) {
                    Some(Action::Limit { download, upload }) => (*download, *upload),
                    _ => (None, None),
                };
                let mut down = SpeedCap::of(down).in_last_unit(ctx);
                // Most people mean downloads.
                down.on |= up.is_none();
                let others =
                    d.rules.iter().filter(|r| a.rules.contains(&r.id) && Some(r.id) != own.map(|o| o.id));
                let also = others
                    .filter(|r| matches!(r.action, Action::Limit { .. }))
                    .map(|r| (r.id, words::sentence(r, &words::Names::of(d.apps()))))
                    .next();
                self.limit = Some(LimitDialog {
                    target: row.target.clone(),
                    down,
                    up: SpeedCap::of(up).in_last_unit(ctx),
                    ends: Ends::of(own.and_then(|r| r.expires_at)),
                    also,
                    cannot: [d.cannot("limit_download"), d.cannot("limit_upload")],
                    fresh: true,
                });
            }
            AppAction::Quota => {
                let d = lock(&self.data);
                let existing = status::own_quota(&d, a);
                let quotas = d.overview.as_ref().map(|o| o.quotas.as_slice()).unwrap_or_default();
                let used = existing.as_ref().and_then(|r| quotas.iter().find(|q| q.rule == r.id)).cloned();
                let form = match &existing {
                    Some(rule) => RuleForm::from_rule(rule),
                    None => RuleForm {
                        action: FormAction::Quota,
                        name: format!("{} quota", a.name),
                        ..RuleForm::for_app(&a.app)
                    },
                };
                let cannot = d.cannot("quota");
                self.quota = Some(QuotaDialog { name: a.name.clone(), form, used, cannot, fresh: true });
            }
            AppAction::Rule => self.open_form(RuleForm::for_app(&a.app)),
            AppAction::Schedule => {
                // Something to start from: evenings on weekdays.
                let form = RuleForm { when: When::Scheduled, all_day: false, ..RuleForm::for_app(&a.app) };
                self.open_form(form);
            }
            AppAction::Test => self.tester = Some(check::Tester::for_app(&a.app.0)),
            AppAction::History => self.show_history(Some(a.app.clone())),
            AppAction::CopyPath => {
                ctx.copy_text(a.app.0.clone());
                lock(&self.data).say("Copied the path");
            }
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
            .exact_size((ui.available_width() * 0.42).clamp(380.0, 540.0))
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
                ui.label("• Every app that uses the network is listed below, busiest first. Click one to see who it talks to.");
                ui.label("• Use Limit… to slow an app down and Block to cut it off. Every change can be undone.");
                ui.horizontal_wrapped(|ui| {
                    ui.label("•");
                    checkbox(ui, &mut ask, "Ask me before a new app uses the network")
                        .on_hover_text("New apps are held until you allow or block them. Change it any time in Settings.");
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label("• Or start from rules for common situations:");
                    presets = ui.button("Ready-made rules…").clicked();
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
        let d = lock(&self.data);
        // Every app with its status, then those asked for.
        let all: Vec<AppRow> = d.apps().iter().map(|a| AppRow::new(&d, a)).collect();
        let active = |r: &AppRow| {
            r.view.rate_up + r.view.rate_down > 0
                || d.app_history.get(&r.view.app).is_some_and(|h| h.iter().any(|&(u, d)| u + d > 0))
        };
        let restricted = |r: &AppRow| status::restricted(&r.status);
        let counts = [
            all.len(),
            all.iter().filter(|r| active(r)).count(),
            all.iter().filter(|r| restricted(r)).count(),
        ];
        // Two programs with one name are told apart by their paths.
        let mut names = std::collections::HashMap::<&str, usize>::new();
        for r in &all {
            *names.entry(&r.view.name).or_default() += 1;
        }
        let twins: std::collections::HashSet<String> =
            names.into_iter().filter(|(_, n)| *n > 1).map(|(name, _)| name.to_string()).collect();
        let filter = self.app_filter.trim().to_lowercase();
        let found = |r: &AppRow| {
            filter.is_empty()
                || r.view.name.to_lowercase().contains(&filter)
                || r.view.app.0.to_lowercase().contains(&filter)
        };
        let kind = self.app_kind;
        let any = !all.is_empty();
        let mut rows: Vec<AppRow> = Vec::new();
        for r in all {
            let wanted = match kind {
                AppFilter::All => true,
                AppFilter::Active => active(&r),
                AppFilter::Restricted => restricted(&r),
            };
            if wanted && found(&r) {
                rows.push(r);
            }
        }
        if self.freeze_order || self.limit.is_some() || self.quota.is_some() {
            let pos =
                |r: &AppRow| self.app_order.iter().position(|id| *id == r.view.app).unwrap_or(usize::MAX);
            rows.sort_by_key(pos);
        } else {
            sort_apps(&mut rows, self.app_sort);
        }
        self.app_order = rows.iter().map(|r| r.view.app.clone()).collect();
        let histories: Vec<VecDeque<(u64, u64)>> =
            rows.iter().map(|r| d.app_history.get(&r.view.app).cloned().unwrap_or_default()).collect();
        // One-click blocks and limits are rules for every account: an
        // administrator's. A member makes its own in the Rules tab.
        let (admin, may_add) = (d.is_admin(), d.may_add_rules());
        drop(d);

        ui.horizontal_wrapped(|ui| {
            segmented(
                ui,
                &mut self.app_kind,
                &[
                    (AppFilter::All, "All", counts[0]),
                    (AppFilter::Active, "Active", counts[1]),
                    (AppFilter::Restricted, "Restricted", counts[2]),
                ],
            );
            let room = ui.available_width();
            let width = if room < 160.0 { w } else { room.min(420.0) };
            let enter =
                search(ui, &mut self.app_filter, "Search applications…", width, &mut self.focus_search);
            // The only one left is the one meant.
            if let (true, [only]) = (enter && !filter.is_empty(), rows.as_slice()) {
                self.expanded = Some(only.view.app.clone());
            }
        });
        ui.add_space(4.0);

        if rows.is_empty() {
            if !any {
                empty(ui, "Nothing is using the network", "Apps appear here as soon as they do.");
                return;
            }
            let (title, hint) = match (filter.is_empty(), kind) {
                (true, AppFilter::Restricted) => {
                    ("No app is restricted", "Limit or block one from the list of all apps.".to_string())
                }
                (true, _) => ("Nothing used the network in the last minute", String::new()),
                _ => {
                    let what = self.app_filter.trim();
                    ("No application matches", format!("Nothing here is called \u{201c}{what}\u{201d}."))
                }
            };
            empty(ui, title, &hint);
            ui.vertical_centered(|ui| {
                if ui.button("Show all apps").clicked() {
                    self.app_filter.clear();
                    self.app_kind = AppFilter::All;
                }
            });
            return;
        }
        // Columns by the room there is: the essentials first.
        let buttons = w >= 600.0 && !beside_detail;
        let speeds = w >= if beside_detail { 540.0 } else { 800.0 };
        let session = w >= 900.0;
        let activity = w >= 1020.0;
        let conns = w >= 1130.0;
        let status_width = if w >= 540.0 { 178.0 } else { 138.0 };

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
                    .id_salt(("apps", speeds, buttons, session, conns, activity, w >= 540.0))
                    .striped(true)
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                    // Not a stop for Tab: the name in it is.
                    .sense(egui::Sense::CLICK)
                    .column(Column::remainder().at_least(110.0).clip(true));
                for (shown, width) in
                    [(activity, 100.0), (speeds, 88.0), (speeds, 88.0), (session, 84.0), (conns, 96.0)]
                {
                    if shown {
                        t = t.column(Column::exact(width));
                    }
                }
                t.column(Column::exact(status_width).clip(true))
                    .column(Column::exact(if buttons { 222.0 } else { 36.0 }))
                    .header(26.0, |mut h| {
                        h.col(|ui| {
                            sort_header(ui, "APPLICATION", AppCol::Name, &mut sort, false);
                        });
                        if activity {
                            h.col(|ui| column_title(ui, "LAST MINUTE"));
                        }
                        for (shown, title, col, hint) in [
                            (speeds, "DOWNLOAD", AppCol::Down, "Speed now"),
                            (speeds, "UPLOAD", AppCol::Up, "Speed now"),
                            (
                                session,
                                "DATA",
                                AppCol::Session,
                                "Since the service started. Earlier traffic is under Usage.",
                            ),
                            (conns, "CONNECTIONS", AppCol::Conns, "Open now"),
                        ] {
                            if shown {
                                h.col(|ui| {
                                    sort_header(ui, title, col, &mut sort, true);
                                })
                                .1
                                .on_hover_text(hint);
                            }
                        }
                        h.col(|ui| {
                            ui.add_space(STATUS_GAP);
                            column_title(ui, "STATUS");
                        });
                        h.col(|_| {});
                    })
                    .body(|body| {
                        // Only the visible rows are laid out.
                        body.rows(42.0, rows.len(), |mut table_row| {
                            let i = table_row.index();
                            let r = &rows[i];
                            let a = &r.view;
                            table_row.set_selected(selected.as_ref() == Some(&a.app));
                            table_row.col(|ui| {
                                // Without speed columns, the speeds go below the name.
                                let below = if !speeds {
                                    Some(format!("↓ {}  ↑ {}", rate(a.rate_down), rate(a.rate_up)))
                                } else {
                                    twins.contains(&a.name).then(|| a.app.0.clone())
                                };
                                if app_cell(ui, &a.name, &a.app.0, below.as_deref(), &icons, true) {
                                    clicked = Some((i, AppAction::Toggle));
                                }
                            });
                            if activity {
                                table_row.col(|ui| sparkline(ui, &histories[i], egui::vec2(90.0, 22.0)));
                            }
                            if speeds {
                                for (n, color) in [(a.rate_down, col_down()), (a.rate_up, col_up())] {
                                    let color = if n == 0 { crate::theme::current().weak } else { color };
                                    table_row.col(|ui| number(ui, RichText::new(rate(n)).color(ink(color))));
                                }
                            }
                            if session {
                                table_row.col(|ui| number(ui, format_bytes(a.total_up + a.total_down)));
                            }
                            if conns {
                                table_row.col(|ui| number(ui, a.connections.to_string()));
                            }
                            table_row.col(|ui| {
                                ui.add_space(STATUS_GAP);
                                status_cell(ui, &r.status);
                            });
                            table_row.col(|ui| {
                                if buttons {
                                    let limit = ui.add_enabled_ui(admin, |ui| {
                                        ui.add(egui::Button::new("Limit…").min_size(egui::vec2(66.0, 26.0)))
                                    });
                                    let hint = "Set, change or remove its speed limit";
                                    let limit =
                                        limit.inner.on_hover_text(hint).on_disabled_hover_text(NOT_ADMIN);
                                    if limit.clicked() {
                                        clicked = Some((i, AppAction::Limit));
                                    }
                                }
                                let end = ui.max_rect().right();
                                if buttons {
                                    if let Some(action) =
                                        ui.scope(|ui| block_controls(ui, r, admin, false)).inner
                                    {
                                        clicked = Some((i, action));
                                    }
                                    // The menus line up, whatever the buttons.
                                    ui.add_space((end - 32.0 - ui.cursor().left()).max(0.0));
                                }
                                if let Some(action) = app_menu_button(ui, r, admin, may_add, !buttons) {
                                    clicked = Some((i, action));
                                }
                            });
                            let response =
                                table_row.response().on_hover_cursor(egui::CursorIcon::PointingHand);
                            if response.clicked() && clicked.is_none() {
                                clicked = Some((i, AppAction::Toggle));
                            }
                        });
                    })
            })
            .inner;
        // Rows stay put while someone aims at one, with the pointer or with
        // the keyboard.
        let focus = ui.ctx().memory(|m| m.focused()).and_then(|id| ui.ctx().read_response(id));
        let keyboard = self.keyboard && focus.is_some_and(|f| table.inner_rect.intersects(f.rect));
        self.freeze_order =
            keyboard || ui.rect_contains_pointer(table.inner_rect) || ui.ctx().any_popup_open();
        if sort != self.app_sort {
            self.app_sort = sort;
            self.freeze_order = false;
            self.report(save_app_sort(sort));
        }
        if let Some((i, action)) = clicked {
            let ctx = ui.ctx().clone();
            self.app_action(&ctx, &rows[i], action);
        }
    }

    /// Blocking what every other app depends on asks first.
    pub(super) fn confirm_block_window(&mut self, ctx: &egui::Context) {
        let Some((target, action)) = self.confirm_block.take() else { return };
        let (mut block, mut cancel) = (false, false);
        let open = dialog(ctx, "confirm-block", &format!("Block {}?", target.name), 440.0, |ui| {
            ui.label(
                "Other apps use it to look up names or to connect. With it blocked, most of them will lose the \
                 internet, also ones you didn't block.",
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                cancel = ui.add(primary("Don't block")).clicked();
                block = ui.button(RichText::new("Block it anyway").color(ink(col_bad()))).clicked();
            });
        });
        if block {
            self.run_quick(&target, &action);
        } else if open && !cancel {
            self.confirm_block = Some((target, action));
        }
    }

    pub(super) fn limit_window(&mut self, ctx: &egui::Context) {
        let Some(mut dialog) = self.limit.take() else { return };
        let (mut apply, mut remove, mut cancel, mut more) = (false, false, false, false);
        let mut show = None;
        let name = dialog.target.name.clone();
        let has_limit = dialog.target.limited().is_some();
        let speeds = |dialog: &LimitDialog| -> Result<(Option<u64>, Option<u64>), String> {
            Ok((dialog.down.bytes("download")?, dialog.up.bytes("upload")?))
        };
        let open = dialog_frame(ctx, "limit", &format!("Limit {name}"), 480.0, false, |ui| {
            dialog_body(ui, 90.0, |ui| {
                // Something to go by when choosing a number.
                let now = {
                    let d = lock(&self.data);
                    let a = d.apps().iter().find(|a| a.app == dialog.target.app);
                    a.map(|a| format!("Using now: ↓ {}  ↑ {}", rate(a.rate_down), rate(a.rate_up)))
                };
                if let Some(now) = now {
                    ui.weak(now);
                    ui.add_space(4.0);
                }
                let why = [dialog.cannot[0].as_deref(), dialog.cannot[1].as_deref()];
                apply |= speed_caps(ui, &mut dialog.down, &mut dialog.up, &mut dialog.fresh, why);
                ui.add_space(4.0);
                field_name(ui, "How long");
                dialog.ends.show(ui, true);
                if let Some((id, sentence)) = &dialog.also {
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.weak(format!("Also in place: {sentence}. The lower limit counts."));
                        if ui.small_button("Show it").clicked() {
                            show = Some(*id);
                        }
                    });
                }
            });
            ui.separator();
            let ready = speeds(&dialog);
            match &ready {
                Ok((None, None)) if has_limit => {
                    drop(ui.label(format!("{name} will have no speed limit of its own.")))
                }
                Ok((None, None)) => drop(ui.weak("Tick what to limit.")),
                Ok((down, up)) => {
                    let text = words::arrows(down.map(Rate), up.map(Rate));
                    ui.label(RichText::new(format!("{name}: {text}")).strong());
                }
                // Said at the field too, unless nothing is typed yet.
                Err(e) => drop(ui.weak(e)),
            }
            let ok = ready.is_ok_and(|s| has_limit || s != (None, None));
            ui.horizontal_wrapped(|ui| {
                let set = ui.add_enabled(ok, primary(if has_limit { "Save" } else { "Set limit" }));
                apply = ok && (apply || set.clicked());
                cancel = ui.button("Cancel").clicked();
                if has_limit {
                    remove = ui.button("Remove limit").clicked();
                }
                more = ui.button("More options…").on_hover_text("Days, hours, hosts and networks").clicked();
            });
        });
        if let Some(id) = show {
            self.show_rule(id);
            return;
        }
        if remove {
            self.quick_action(&dialog.target, &QuickAction::RemoveLimit);
            return;
        }
        if more {
            let form = match &dialog.target.limit {
                Some(rule) => RuleForm::from_rule(rule),
                None => RuleForm::for_app(&dialog.target.app),
            };
            let when = if dialog.ends.at.is_some() { When::ForAWhile } else { form.when };
            self.open_form(RuleForm {
                action: FormAction::Limit,
                download: dialog.down,
                upload: dialog.up,
                ends: dialog.ends,
                when,
                ..form
            });
            return;
        }
        if apply {
            if let Ok((download, upload)) = speeds(&dialog) {
                if dialog.down.on { &dialog.down } else { &dialog.up }.keep_unit(ctx);
                let set = QuickAction::SetLimit { download, upload, until: dialog.ends.at };
                self.quick_action(&dialog.target, &set);
            }
            return;
        }
        if open && !cancel {
            self.limit = Some(dialog);
        }
    }

    pub(super) fn quota_window(&mut self, ctx: &egui::Context) {
        let Some(mut dialog) = self.quota.take() else { return };
        let (mut apply, mut remove, mut cancel, mut more) = (false, false, false, false);
        let title = format!("Data quota for {}", dialog.name);
        let id = dialog.form.editing.as_ref().map(|r| r.id);
        let names = words::Names::of(lock(&self.data).apps());
        let open = dialog_frame(ctx, "quota", &title, 460.0, false, |ui| {
            dialog_body(ui, 90.0, |ui| {
                if let Some(why) = &dialog.cannot {
                    problem(ui, &format!("Doesn't work on this computer: {why}"));
                }
                apply |= quota_amount(ui, &mut dialog.form, &mut dialog.fresh);
                ui.add_space(8.0);
                apply |= quota_then(ui, &mut dialog.form);
                ui.add_space(6.0);
                match &dialog.used {
                    Some(q) => {
                        quota_line(ui, q);
                        ui.weak(
                            RichText::new("A new amount keeps this count; a new period starts over.").small(),
                        );
                    }
                    None => drop(ui.weak(RichText::new("Counting starts now.").small())),
                }
            });
            ui.separator();
            let ready = dialog.form.rule();
            match &ready {
                Ok(rule) => {
                    drop(ui.label(RichText::new(format!("{}.", words::sentence(rule, &names))).strong()))
                }
                Err(e) => drop(ui.weak(e)),
            }
            if let Some(e) = &dialog.form.error {
                problem(ui, e);
            }
            ui.horizontal_wrapped(|ui| {
                let set =
                    ui.add_enabled(ready.is_ok(), primary(if id.is_some() { "Save" } else { "Set quota" }));
                apply = ready.is_ok() && (apply || set.clicked());
                cancel = ui.button("Cancel").clicked();
                if id.is_some() {
                    remove = ui.button("Remove quota").clicked();
                }
                more = ui.button("More options…").on_hover_text("Days, hours, hosts and networks").clicked();
            });
        });
        if let (true, Some(id)) = (remove, id) {
            self.act(
                "DELETE",
                &format!("/api/rules/{id}"),
                None,
                &format!("Removed {}'s quota", dialog.name),
            );
            return;
        }
        if more {
            self.open_form(dialog.form);
            return;
        }
        if apply {
            if let Ok(mut rule) = dialog.form.rule() {
                // One that was switched off is meant to count again.
                rule.enabled = true;
                let amount = match &rule.action {
                    Action::Quota { limit, period, .. } => {
                        format!(": {} a {}", words::short_bytes(limit.0), period_word(*period))
                    }
                    _ => String::new(),
                };
                let done = format!("Set {}'s quota{amount}", dialog.name);
                let (method, path) = match id {
                    Some(id) => ("PUT", format!("/api/rules/{id}")),
                    None => ("POST", "/api/rules".to_string()),
                };
                self.act(method, &path, serde_json::to_value(rule).ok(), &done);
            }
            return;
        }
        if open && !cancel {
            self.quota = Some(dialog);
        }
    }
}
