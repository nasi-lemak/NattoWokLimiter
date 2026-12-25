//! The desktop UI (also the web dashboard, compiled to WebAssembly): the
//! header, live graph, tabs and footer, and the frame loop that ties them to
//! the poller's data, the tray and the theme.
//!
//! Each tab and dialog lives in its own module; they add `impl NwlApp`
//! blocks, so they share the app's state directly:
//! * `header`: what surrounds the tabs: status, graph, notices, shortcuts;
//! * `apps`: Applications, with the limit and quota dialogs;
//! * `detail`: one app's details;
//! * `connections`: connections, remote hosts and connection actions;
//! * `rules`: the rule list, ready-made rules, backup and restore;
//! * `form`: the rule form;
//! * `usage`: how much each app used, over time;
//! * `events`: the event log;
//! * `driver`: Windows' optional packet driver, in the settings;
//! * `dialogs`: settings, About, the new-app question;
//! * `input`: speeds, amounts, times and choosing an app;
//! * `widgets`: small shared pieces (colors, dialogs, app cells, menus).
//!
//! What an app's status is, and how rules read, is shared with the tray:
//! [`crate::status`] and [`crate::words`].

use crate::client::Client;
use crate::data::{lock, Call, Request, Shared, HISTORY, SPARK};
use eframe::egui::{self, Color32, RichText, Stroke, Ui};
use egui_extras::{Column, TableBuilder};
use egui_plot::{Bar, BarChart, Line, Plot};
use nwl_core::api::{AppView, ConnView, EventKind, Role};
use nwl_core::history::Range;
use nwl_core::model::{AppId, Direction, Protocol};
use nwl_core::rate::{format_bytes, ByteSize, Rate};
use nwl_core::rules::{Action, Day, Period, Rule, TimeOfDay};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::mpsc::Sender;
use std::time::Duration;
use web_time::Instant;

mod apps;
mod check;
mod connections;
mod detail;
mod dialogs;
mod driver;
mod events;
mod form;
mod header;
mod input;
mod rules;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod ui_tests;
mod usage;
mod widgets;

use apps::*;
use connections::*;
use driver::*;
use events::*;
use form::*;
use input::*;
use rules::*;
use usage::*;
use widgets::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Apps,
    Connections,
    Rules,
    Usage,
    Events,
}

impl Tab {
    /// The live graph is about what these show; elsewhere the speeds do.
    fn has_graph(self) -> bool {
        matches!(self, Tab::Apps | Tab::Connections)
    }
}

pub struct NwlApp {
    client: Client,
    data: Shared,
    poller: Sender<Request>,
    tab: Tab,
    app_filter: String,
    app_kind: AppFilter,
    conn_filter: String,
    show_listening: bool,
    expanded: Option<AppId>,
    limit: Option<LimitDialog>,
    quota: Option<QuotaDialog>,
    /// The rule form, while it is open.
    form: Option<RuleForm>,
    /// One closed with something typed in it: can be reopened for a while.
    closed_form: Option<(Instant, RuleForm)>,
    rule_filter: String,
    /// The rule another view pointed to: scrolled to and outlined for a
    /// moment.
    shown_rule: Option<(u64, Instant)>,
    /// The Usage tab: the time and app looked at, search and sorting.
    span: Span,
    usage_app: Option<AppId>,
    usage_filter: String,
    usage_sort: Sort<UsageCol>,
    show_settings: bool,
    show_about: bool,
    show_shortcuts: bool,
    show_graph: bool,
    /// The getting-started card was dismissed.
    welcomed: bool,
    /// Notices hidden until the app restarts.
    hidden_notices: std::collections::HashSet<String>,
    /// What the poller was last asked to fetch. Compared with what is on
    /// screen, not with what has arrived: that would ask again every frame
    /// until the answer is there.
    asked_history: Option<(Range, Option<AppId>)>,
    asked_days: usize,
    asked_remotes: Option<AppId>,
    /// "Later" on the new-app card: apps first seen up to then (unix ms)
    /// are only counted in a notice.
    ask_later: i64,
    event_filter: EventFilter,
    event_search: String,
    /// The newest event when the Events tab was last open; later ones count
    /// as new.
    seen_event: Option<u64>,
    /// Put the cursor in the open tab's search box.
    focus_search: bool,
    /// Moving around with the keyboard: outline the focused control.
    keyboard: bool,
    /// Text size, as a zoom factor.
    zoom: f32,
    /// The chosen theme (`"system"` or a theme id), and the palette applied.
    theme: String,
    applied_theme: &'static str,
    import: Option<ImportDialog>,
    show_presets: bool,
    /// A block that would take other apps down too, to be confirmed.
    confirm_block: Option<(crate::actions::Target, crate::actions::QuickAction)>,
    tester: Option<check::Tester>,
    show_capabilities: bool,
    /// Image URIs of app icons registered with egui.
    icon_uris: std::collections::HashMap<AppId, String>,
    /// The tray icon, where the desktop has a tray.
    tray: Option<crate::tray::Tray>,
    /// The window is hidden to the tray.
    hidden: bool,
    /// Quit was chosen: let the window close instead of hiding it.
    quitting: bool,
    /// Started hidden: when to check that a tray host shows the icon, or
    /// else show the window so the app is not unreachable.
    startup_check: Option<Instant>,
    /// Whether the app starts at login.
    autostart: bool,
    driver: Driver,
    app_sort: Sort<AppCol>,
    conn_sort: Sort<ConnCol>,
    /// Row order of the apps table last frame, and whether the pointer was
    /// over it: rows keep their place while the user aims at a button.
    app_order: Vec<AppId>,
    freeze_order: bool,
    /// The same for connections: rows hold still under the pointer and
    /// while a row's menu is open.
    conn_order: Vec<nwl_core::model::ConnKey>,
    freeze_conns: bool,
}

impl NwlApp {
    /// `start_hidden`: started at login, so stay in the tray (if there is one).
    pub fn new(
        ctx: &egui::Context,
        client: Client,
        data: Shared,
        poller: Sender<Request>,
        start_hidden: bool,
    ) -> Self {
        let tray = {
            let ctx = ctx.clone();
            crate::tray::Tray::new(move || ctx.request_repaint())
        };
        Self::with_tray(client, data, poller, tray, start_hidden)
    }

    fn with_tray(
        client: Client,
        data: Shared,
        poller: Sender<Request>,
        tray: Option<crate::tray::Tray>,
        start_hidden: bool,
    ) -> Self {
        Self {
            client,
            data,
            poller,
            tab: Tab::Apps,
            app_filter: String::new(),
            app_kind: AppFilter::All,
            conn_filter: String::new(),
            show_listening: false,
            expanded: None,
            limit: None,
            quota: None,
            form: None,
            closed_form: None,
            rule_filter: String::new(),
            shown_rule: None,
            span: Span::Day,
            usage_app: None,
            usage_filter: String::new(),
            usage_sort: None,
            show_settings: false,
            show_about: false,
            show_shortcuts: false,
            show_graph: crate::prefs::load("graph").is_none_or(|v| v != "off"),
            welcomed: crate::prefs::load("welcomed").is_some(),
            hidden_notices: Default::default(),
            ask_later: 0,
            asked_history: None,
            asked_days: 0,
            asked_remotes: None,
            event_filter: EventFilter::All,
            event_search: String::new(),
            seen_event: None,
            focus_search: false,
            keyboard: false,
            zoom: crate::prefs::load("text-size")
                .and_then(|v| v.parse().ok())
                .filter(|z| (0.5..=3.0).contains(z))
                .unwrap_or(1.0),
            theme: crate::theme::load(),
            applied_theme: "",
            icon_uris: Default::default(),
            import: None,
            show_presets: false,
            confirm_block: None,
            tester: None,
            show_capabilities: false,
            tray,
            hidden: start_hidden,
            startup_check: start_hidden.then(Instant::now),
            autostart: crate::autostart::enabled(),
            driver: Driver::default(),
            quitting: false,
            app_sort: load_app_sort(),
            conn_sort: None,
            app_order: Vec::new(),
            freeze_order: false,
            conn_order: Vec::new(),
            freeze_conns: false,
        }
    }

    /// Opens an app's details in the Applications tab.
    fn show_app(&mut self, app: AppId) {
        self.tab = Tab::Apps;
        self.app_filter.clear();
        self.expanded = Some(app);
    }

    /// Opens the Rules tab at a rule.
    fn show_rule(&mut self, id: u64) {
        self.tab = Tab::Rules;
        self.rule_filter.clear();
        self.shown_rule = Some((id, Instant::now()));
    }

    /// Runs one API call in the background; the outcome shows as a toast,
    /// with "Undo" where the poller knows what reverses it, and the views
    /// refresh.
    fn act(&self, method: &'static str, path: &str, body: Option<Value>, done: &str) {
        let call = Call::new(method, path, body, done);
        if !lock(&self.data).repeated(&call) {
            let _ = self.poller.send(Request::Call(call));
        }
    }

    /// Like [`act`](Self::act) for a POST that changes many rules: "Undo"
    /// puts all of them back.
    fn act_bulk(&self, path: &str, body: Option<Value>, done: &str) {
        let call = Call { bulk: true, ..Call::new("POST", path, body, done) };
        let _ = self.poller.send(Request::Call(call));
    }

    /// Pauses or resumes all rules in the daemon.
    pub fn set_paused(&self, paused: bool) {
        let done = if paused { "All rules paused" } else { "Rules resumed" };
        let mut call = Call::new("POST", "/api/pause", Some(json!({ "paused": paused })), done);
        let back = Call::new("POST", "/api/pause", Some(json!({ "paused": !paused })), "As it was");
        call.undo = Some(Box::new(back));
        let _ = self.poller.send(Request::Call(call));
    }

    /// The open tab's content, or help when the daemon isn't answering.
    fn tab_content(&mut self, ui: &mut Ui) {
        let (connected, error) = {
            let d = lock(&self.data);
            (d.connected, d.error.clone())
        };
        if !connected {
            if let Some(error) = error {
                self.disconnected(ui, &error);
                return;
            }
        }
        match self.tab {
            Tab::Apps => self.apps_tab(ui),
            Tab::Connections => self.connections_tab(ui),
            Tab::Rules => self.rules_tab(ui),
            Tab::Usage => {
                egui::ScrollArea::vertical().id_salt("usage-scroll").show(ui, |ui| self.usage_tab(ui)).inner
            }
            Tab::Events => self.events_tab(ui),
        }
    }

    /// Explains that the service isn't answering and how to start it.
    /// Shown instead of the app when this browser or account has no session.
    fn signed_out(&mut self, ui: &mut Ui, error: &str) {
        ui.add_space(36.0);
        ui.vertical_centered(|ui| {
            ui.set_max_width(560.0);
            if cfg!(target_arch = "wasm32") {
                ui.heading("Sign in to NattoWok Limiter");
                ui.add_space(6.0);
                ui.label(
                    "The dashboard shows which apps use the network and can change the firewall, so it \
                     only opens for accounts allowed to use NattoWok Limiter on this computer.",
                );
                ui.add_space(10.0);
                ui.label("Open it from the NattoWok Limiter app (Open in browser, at the bottom), or run:");
                ui.code("nwl dashboard");
            } else {
                ui.heading("This account can't use NattoWok Limiter");
                ui.add_space(6.0);
                ui.label(error);
            }
            ui.add_space(14.0);
            ui.weak("Trying again every second…");
        });
    }

    fn disconnected(&mut self, ui: &mut Ui, error: &str) {
        if crate::client::needs_sign_in(error) || error.contains("isn't allowed to use NattoWok Limiter") {
            self.signed_out(ui, error);
            return;
        }
        ui.add_space(36.0);
        ui.vertical_centered(|ui| {
            // The page behind may be wider than a narrow window.
            let window = ui.ctx().content_rect().width() - 32.0;
            ui.set_max_width(ui.available_width().min(window).min(560.0));
            ui.heading("The NattoWok service isn't answering");
            ui.add_space(6.0);
            ui.label(
                "The service (nwld) is what watches the network and enforces your rules; this window only \
                 shows it. When it stops normally it lifts all blocks and limits, so assume nothing is \
                 blocked or limited until it is back. Your rules are saved.",
            );
            ui.add_space(10.0);
            if cfg!(target_arch = "wasm32") {
                ui.label(
                    "It has stopped, or this browser can't reach it. To start it, on the computer it runs on:",
                );
                // The dashboard is mostly opened on the computer it is about.
                use egui::os::OperatingSystem;
                match ui.ctx().os() {
                    OperatingSystem::Windows => {
                        ui.label("Open Services from the Start menu, pick “NattoWok Limiter” and choose Start.");
                    }
                    OperatingSystem::Mac => drop(ui.code("sudo nwld")),
                    _ => drop(ui.code("sudo systemctl start nwld")),
                }
                ui.label("This page then reconnects by itself.");
            } else if cfg!(windows) {
                ui.label("Start nwld.exe as Administrator (right-click it, then \"Run as administrator\").");
            } else if cfg!(target_os = "macos") {
                ui.label("Start it in a terminal:");
                ui.code("sudo nwld");
            } else {
                ui.label("It normally runs in the background as a system service. Start it here, or in a terminal:");
                ui.code("sudo systemctl start nwld");
                ui.add_space(6.0);
                #[cfg(not(target_arch = "wasm32"))]
                if ui
                    .add(egui::Button::new(RichText::new("Start the service").color(col_on_accent())).fill(col_accent()))
                    .on_hover_text("Asks for your password, then starts nwld.service")
                    .clicked()
                {
                    start_service(self.data.clone());
                }
            }
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                ui.add_space((ui.available_width() - 220.0).max(0.0) / 2.0);
                ui.spinner();
                ui.weak("Trying again every second…");
            });
            ui.add_space(8.0);
            egui::CollapsingHeader::new("Details").id_salt("disconnected-details").show(ui, |ui| {
                ui.weak(format!("Nothing answers at {}.", self.client.base()));
                ui.weak(error);
                ui.weak("If the service was killed, its rules may still be in place: “sudo nwld --clear” removes them.");
            });
        });
    }
}

/// The apps offered in the tray: the restricted ones (so that can be undone
/// there), then the busiest by session traffic; sorted by name so the menu
/// does not reshuffle while it is open.
fn tray_apps(d: &crate::data::Data) -> Vec<crate::tray::TrayApp> {
    let mut apps: Vec<AppRow> = d.apps().iter().map(|a| AppRow::new(d, a)).collect();
    apps.sort_by_key(|r| {
        let ruled = crate::status::restricted(&r.status);
        (!ruled, std::cmp::Reverse(r.view.total_up + r.view.total_down))
    });
    let mut picked: Vec<crate::tray::TrayApp> = apps
        .into_iter()
        .take(crate::tray::MENU_APPS)
        .map(|r| crate::tray::TrayApp {
            down: r.view.rate_down,
            up: r.view.rate_up,
            blocked: r.view.blocked,
            quota: r.status.quota.as_ref().map(crate::status::quota_text),
            status: r.status,
            target: r.target,
        })
        .collect();
    picked.sort_by_key(|a| a.target.name.to_lowercase());
    picked
}

impl NwlApp {
    /// Runs a one-click action (block, limit, ...) on an app.
    fn quick_action(&mut self, target: &crate::actions::Target, action: &crate::actions::QuickAction) {
        use crate::actions::QuickAction::{Block, BlockFor};
        if !lock(&self.data).is_admin() {
            self.report(Err(NOT_ADMIN.into()));
            return;
        }
        // The one block that takes everything else down with it.
        let blocks = matches!(action, Block | BlockFor(_)) && target.blocked().is_none();
        if blocks && target.app.keeps_computer_online() {
            self.confirm_block = Some((target.clone(), action.clone()));
            return;
        }
        self.run_quick(target, action);
    }

    fn run_quick(&self, target: &crate::actions::Target, action: &crate::actions::QuickAction) {
        if let Some(r) = crate::actions::request(target, action) {
            self.act(r.method, &r.path, r.body, &r.done);
        }
    }

    fn show_window(&mut self, ctx: &egui::Context) {
        self.hidden = false;
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    }

    fn hide_window(&mut self, ctx: &egui::Context) {
        self.hidden = true;
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
    }

    /// Handles tray commands and keeps the tray icon current. Runs every
    /// tick, also while the window is hidden.
    fn drive_tray(&mut self, ctx: &egui::Context) {
        let Some(tray) = &self.tray else { return };
        let commands = tray.commands();
        let tray_visible = tray.visible();
        for command in commands {
            match command {
                crate::tray::TrayCommand::ToggleWindow => {
                    if self.hidden {
                        self.show_window(ctx);
                    } else if tray_visible {
                        self.hide_window(ctx);
                    } else {
                        self.show_window(ctx);
                    }
                }
                crate::tray::TrayCommand::SetPaused(paused) => self.set_paused(paused),
                crate::tray::TrayCommand::SetNotifications(on) => {
                    let mut d = lock(&self.data);
                    d.notify.enabled = on;
                    if let Err(e) = d.notify.save() {
                        d.toast = Some((e, false, Instant::now()));
                    }
                }
                crate::tray::TrayCommand::App(target, action) => {
                    self.quick_action(&target, &action);
                    if self.confirm_block.is_some() {
                        self.show_window(ctx);
                    }
                }
                crate::tray::TrayCommand::Quit => {
                    self.quitting = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }
        // Closing the window hides it to the tray, if a tray host shows the
        // icon; otherwise the app would become unreachable, so it closes.
        if ctx.input(|i| i.viewport().close_requested()) && !self.quitting && tray_visible {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.hide_window(ctx);
        }
        let state = {
            let d = lock(&self.data);
            let enforcement = d.status.as_ref().map(|s| &s.enforcement);
            crate::tray::TrayState {
                connected: d.connected,
                paused: enforcement.filter(|e| e.enforcing).map(|e| e.paused),
                down: d.overview.as_ref().map_or(0, |o| o.system.rate_down),
                up: d.overview.as_ref().map_or(0, |o| o.system.rate_up),
                notifications: d.notify.enabled,
                apps: tray_apps(&d),
            }
        };
        if let Some(tray) = &mut self.tray {
            tray.update(state);
        }
    }
}

impl eframe::App for NwlApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Started hidden at login. eframe shows the window after its first
        // frame, so hide it again; then watch the tray for a few seconds and
        // open the window if no tray host shows the icon (the app would be
        // unreachable otherwise).
        if let Some(at) = self.startup_check {
            if self.hidden {
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            }
            match self.tray.as_ref().map(|t| t.visible()) {
                None | Some(false) => {
                    self.startup_check = None;
                    if self.hidden {
                        self.show_window(ctx);
                    }
                }
                Some(true) if at.elapsed() > Duration::from_secs(3) => self.startup_check = None,
                Some(true) => ctx.request_repaint_after(Duration::from_millis(250)),
            }
        }
        self.drive_tray(ctx);
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.show(ui);
    }
}

impl NwlApp {
    /// One frame of the window.
    fn show(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        // The chosen theme (or the system's light/dark one), applied on change.
        let system_dark = ctx.system_theme().is_none_or(|t| t == egui::Theme::Dark);
        let palette = crate::theme::resolve(&self.theme, system_dark);
        if palette.id != self.applied_theme {
            crate::theme::apply(&ctx, &palette);
            self.applied_theme = palette.id;
            // Once at the start; later the settings (or Ctrl and +/-) change it.
            if ctx.zoom_factor() != self.zoom {
                ctx.set_zoom_factor(self.zoom);
            }
        }
        // Hand newly fetched app icons to egui's image loaders.
        {
            let d = lock(&self.data);
            for (app, icon) in &d.icons {
                if let (Some((uri, bytes)), false) = (icon, self.icon_uris.contains_key(app)) {
                    ctx.include_bytes(uri.clone(), bytes.clone());
                    self.icon_uris.insert(app.clone(), uri.clone());
                }
            }
        }
        self.shortcuts(&ctx);
        // Less margin where every point counts.
        let narrow = ui.available_width() < 600.0;
        let side = if narrow { 8 } else { 14 };
        let bar = |y: i8| {
            egui::Frame::new()
                .fill(palette.panel)
                .stroke(Stroke::new(1.0, palette.border))
                .inner_margin(egui::Margin::symmetric(side + 2, y))
        };
        egui::Panel::top("header").frame(bar(9)).show(ui, |ui| self.header(ui));
        if self.credit_due() {
            egui::Panel::bottom("footer").frame(bar(4)).show(ui, |ui| self.footer(ui));
        }
        let page = egui::Frame::new().fill(palette.bg).inner_margin(egui::Margin::same(side));
        egui::CentralPanel::default().frame(page).show(ui, |ui| {
            if lock(&self.data).connected {
                self.notices(ui);
            }
            // Above the graph, so that they stay in place from tab to tab.
            self.tabs(ui);
            ui.add_space(8.0);
            if self.tab.has_graph() && lock(&self.data).connected {
                crate::theme::card()
                    .inner_margin(egui::Margin { left: 8, right: 10, top: 8, bottom: 6 })
                    .show(ui, |ui| self.traffic(ui));
                ui.add_space(8.0);
            }
            self.sync_history_query();
            crate::theme::card().inner_margin(egui::Margin::same(if narrow { 8 } else { 12 })).show(
                ui,
                |ui| {
                    ui.set_min_size(ui.available_size());
                    self.tab_content(ui);
                },
            );
        });
        self.rule_form_window(&ctx);
        self.confirm_block_window(&ctx);
        self.limit_window(&ctx);
        self.quota_window(&ctx);
        self.driver_tick(&ctx);
        self.settings_window(&ctx);
        self.about_window(&ctx);
        self.shortcuts_window(&ctx);
        self.import_window(&ctx);
        self.presets_window(&ctx);
        self.tester_window(&ctx);
        self.capabilities_window(&ctx);
        self.prompt_window(&ctx);
        self.toast(&ctx);
        self.focus_ring(&ctx);
    }
}

/// Starts the system service through polkit (a password prompt), reporting
/// the outcome as a toast. The poller notices when it answers.
#[cfg(not(target_arch = "wasm32"))]
fn start_service(data: Shared) {
    lock(&data).toast = Some(("Starting the service…".into(), true, Instant::now()));
    std::thread::spawn(move || {
        let result =
            std::process::Command::new("pkexec").args(["systemctl", "start", "nwld.service"]).output();
        let toast = match result {
            Ok(out) if out.status.success() => ("Service started".to_string(), true),
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr);
                if err.contains("not found") || err.contains("not loaded") {
                    ("nwld.service isn't installed. Start nwld with: sudo nwld".to_string(), false)
                } else if out.status.code() == Some(126) || out.status.code() == Some(127) {
                    ("Not started: the password prompt was cancelled".to_string(), false)
                } else {
                    (format!("Starting the service failed: {}", err.trim()), false)
                }
            }
            Err(_) => ("pkexec isn't available. Run: sudo systemctl start nwld".to_string(), false),
        };
        lock(&data).toast = Some((toast.0, toast.1, Instant::now()));
    });
}
