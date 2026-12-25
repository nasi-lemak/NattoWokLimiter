//! Around the tabs: the header with the enforcement status, the traffic
//! graph, notices that need attention, the tab strip, the footer, keyboard
//! shortcuts and toasts.

use super::*;

/// The enforcement status in a few words, and its color.
fn status_text(d: &crate::data::Data) -> (String, Color32) {
    let s = match (&d.status, d.connected) {
        (_, false) if d.error.as_deref().is_some_and(crate::client::needs_sign_in) => {
            return ("Signed out".into(), col_bad())
        }
        (_, false) => return ("Disconnected".into(), col_bad()),
        (None, true) => return ("Connecting…".into(), col_accent()),
        (Some(s), true) => s,
    };
    let e = &s.enforcement;
    let (text, color) = if e.error.is_some() {
        ("Enforcement error".to_string(), col_bad())
    } else if e.paused {
        ("Paused".into(), col_accent())
    } else if !e.enforcing {
        ("Monitor only".into(), col_accent())
    } else if e.monitoring_error.is_some() {
        ("Enforcing · can't read traffic".into(), col_accent())
    } else if !e.gaps.is_empty() {
        (format!("Enforcing · {} not fully applied", rules_with_gaps(e)), col_accent())
    } else if e.applied_at.is_none() {
        ("Starting enforcement…".into(), col_accent())
    } else {
        ("Enforcing".into(), col_ok())
    };
    let demo = if e.monitor.starts_with("simulated") { "Demo · " } else { "" };
    (format!("{demo}{text}"), color)
}

/// "1 rule" or "3 rules": how many aren't (fully) in force.
fn rules_with_gaps(e: &nwl_core::api::EnforcementStatus) -> String {
    let n = e.gaps.iter().map(|g| g.rule).collect::<std::collections::BTreeSet<_>>().len();
    plural(n as i64, "rule")
}

/// What a notice's button does.
enum NoticeAction {
    Resume,
    ShowRule(u64),
    Answer,
}

/// Something the user should know, shown above the tabs.
struct Notice {
    color: Color32,
    text: String,
    button: Option<(&'static str, NoticeAction)>,
    /// Can be hidden until the app restarts (warnings that don't go away).
    hide: bool,
}

fn notices(d: &crate::data::Data) -> Vec<Notice> {
    let Some(s) = d.status.as_ref().filter(|_| d.connected) else { return vec![] };
    let e = &s.enforcement;
    let mut out = Vec::new();
    if let Some(error) = &e.error {
        let since = e.failing_since.map(|t| format!(" (since {})", local_time(t * 1000))).unwrap_or_default();
        let text = format!("Your rules could not be applied{since}: {error}");
        out.push(Notice { color: col_bad(), text, button: None, hide: false });
    }
    if e.paused {
        out.push(Notice {
            color: col_accent(),
            text: "Rules are paused: nothing is blocked or limited. Traffic is still counted.".into(),
            button: d.is_admin().then_some(("Resume rules", NoticeAction::Resume)),
            hide: false,
        });
    }
    if let Some(error) = &e.monitoring_error {
        let text = format!(
            "Traffic can't be read right now, so usage, quotas and connections aren't updating: {error}"
        );
        out.push(Notice { color: col_bad(), text, button: None, hide: false });
    }
    if let Some(gap) = e.gaps.first().filter(|_| !e.paused) {
        out.push(Notice {
            color: col_accent(),
            text: format!("{} can't be fully applied on this computer.", rules_with_gaps(e)),
            button: Some(("Show", NoticeAction::ShowRule(gap.rule))),
            hide: false,
        });
    }
    for w in &e.warnings {
        out.push(Notice { color: col_accent(), text: w.clone(), button: None, hide: true });
    }
    out
}

/// What was clicked in the header's rule and network controls.
#[derive(Default)]
struct HeaderChoice {
    pause: Option<bool>,
    metered: Option<(Option<bool>, String)>,
}

impl NwlApp {
    pub(super) fn header(&mut self, ui: &mut Ui) {
        let room = ui.available_width();
        // The rule and network controls move to a second line.
        let two_lines = room < 760.0;
        let mut choice = HeaderChoice::default();
        let mut open_capabilities = false;
        let mut new_theme: Option<String> = None;
        let d = lock(&self.data);
        ui.horizontal(|ui| {
            let (logo, _) = ui.allocate_exact_size(egui::vec2(22.0, 22.0), egui::Sense::hover());
            ui.painter().circle_filled(logo.center(), 11.0, col_accent());
            let chevron = [
                logo.center() + egui::vec2(-5.0, 3.0),
                logo.center() + egui::vec2(0.0, -3.0),
                logo.center() + egui::vec2(5.0, 3.0),
            ];
            ui.painter().add(egui::Shape::line(chevron.to_vec(), Stroke::new(2.5, col_on_accent())));
            if room >= 560.0 {
                ui.label(RichText::new("NattoWok Limiter").strong().size(18.0));
                ui.add_space(6.0);
            }
            let (text, color) = status_text(&d);
            let fill = crate::theme::tint(color);
            let label = RichText::new(format!("● {text}")).color(crate::theme::ink(color, fill)).strong();
            let pill = egui::Button::new(label)
                .fill(fill)
                .stroke(Stroke::new(1.0, crate::theme::mix(fill, color, 0.4)))
                .corner_radius(13)
                .truncate();
            let pill =
                ui.add(pill).on_hover_text("What blocking, limiting and monitoring can do on this computer");
            open_capabilities = pill.clicked() && d.connected;
            if !two_lines {
                header_controls(ui, &d, &mut choice);
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if icon_button(ui, "⚙", "Settings").clicked() {
                    self.show_settings = true;
                }
                if let Some(theme) = theme_menu(ui, &self.theme) {
                    new_theme = Some(theme);
                }
                if room >= 560.0 && icon_button(ui, "?", "Keyboard shortcuts").clicked() {
                    self.show_shortcuts = true;
                }
            });
        });
        if two_lines {
            ui.horizontal_wrapped(|ui| header_controls(ui, &d, &mut choice));
        }
        drop(d);
        if open_capabilities {
            self.show_capabilities = true;
            lock(&self.data).capabilities = None;
            let _ = self.poller.send(Request::Capabilities);
        }
        if let Some(paused) = choice.pause {
            self.set_paused(paused);
        }
        if let Some(theme) = new_theme {
            self.set_theme(theme);
        }
        if let Some((metered, name)) = choice.metered {
            let done = match metered {
                Some(true) => format!("{name} is treated as metered"),
                Some(false) => format!("{name} is treated as not metered"),
                None => format!("{name}: metered as detected"),
            };
            self.act("PUT", "/api/network", Some(json!({ "metered": metered })), &done);
        }
    }

    pub(super) fn set_theme(&mut self, theme: String) {
        self.report(crate::theme::save(&theme));
        self.theme = theme;
    }

    /// Current speeds and the last two minutes; the graph can be folded away
    /// and makes room by itself in a low window.
    pub(super) fn traffic(&mut self, ui: &mut Ui) {
        let tall = ui.ctx().content_rect().height() >= 560.0;
        let shown = self.show_graph && tall;
        let compact = ui.available_width() < 420.0;
        ui.horizontal(|ui| {
            ui.add_space(if compact { 0.0 } else { 6.0 });
            let d = lock(&self.data);
            let s = d.overview.as_ref().map(|o| &o.system);
            let value = |v: Option<u64>| v.map_or("–".into(), rate);
            total(ui, "↓ DOWNLOAD", value(s.map(|s| s.rate_down)), ink(col_down()), compact);
            total(ui, "↑ UPLOAD", value(s.map(|s| s.rate_up)), ink(col_up()), compact);
            let session = s.map_or("–".into(), |s| format_bytes(s.total_up + s.total_down));
            total(ui, "SESSION", session, ui.visuals().text_color(), compact);
            drop(d);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                let (symbol, name) =
                    if self.show_graph { ("▲", "Hide the graph") } else { ("▼", "Show the graph") };
                if tall && icon_button(ui, symbol, name).clicked() {
                    self.show_graph = !self.show_graph;
                    self.report(crate::prefs::save("graph", if self.show_graph { "on" } else { "off" }));
                }
            });
        });
        if !shown {
            return;
        }
        let d = lock(&self.data);
        let n = d.system.len();
        let points = |pick: fn(&(u64, u64)) -> u64| -> Vec<[f64; 2]> {
            d.system.iter().enumerate().map(|(i, s)| [i as f64 - n as f64 + 1.0, pick(s) as f64]).collect()
        };
        graph("system", 118.0)
            .include_x(-(HISTORY as f64))
            .include_x(0.0)
            .include_y(10_000.0)
            .show_x(false)
            .y_grid_spacer(nice_grid(4.0))
            .x_grid_spacer(|_| {
                (0..=4).map(|i| egui_plot::GridMark { value: i as f64 * -30.0, step_size: 30.0 }).collect()
            })
            .y_axis_min_width(64.0)
            .y_axis_formatter(|m, _| {
                if m.value <= 0.0 {
                    "0".into()
                } else {
                    format!("{}/s", short_bytes(m.value as u64))
                }
            })
            .x_axis_formatter(|m, _| match -m.value as i64 {
                0 => "now".into(),
                s if s % 60 == 0 => format!("{} min ago", s / 60),
                s => format!("{s} s ago"),
            })
            .label_formatter(|h| match h {
                egui_plot::HoverPosition::NearDataPoint { plot_name, position, .. } => {
                    Some(format!("{plot_name}: {}\n{} s ago", rate(position.y as u64), -position.x as i64))
                }
                _ => None,
            })
            .show(ui, |p| {
                p.line(Line::new("Download", points(|s| s.1)).color(col_down()).fill(0.0).width(1.6));
                p.line(Line::new("Upload", points(|s| s.0)).color(col_up()).fill(0.0).width(1.6));
            });
        skip_dragged(ui.ctx());
    }

    /// Problems and states that change what the rest of the window means.
    pub(super) fn notices(&mut self, ui: &mut Ui) {
        let mut list = notices(&lock(&self.data));
        let later = {
            let d = lock(&self.data);
            let prompts = d.overview.iter().filter(|_| d.is_admin()).flat_map(|o| &o.prompts);
            prompts.filter(|p| p.since <= self.ask_later).count()
        };
        if later > 0 {
            let (apps, are) = if later == 1 { ("app", "is") } else { ("apps", "are") };
            list.push(Notice {
                color: col_accent(),
                text: format!("{later} new {apps} {are} on hold until you answer."),
                button: Some(("Answer", NoticeAction::Answer)),
                hide: false,
            });
        }
        list.retain(|n| !self.hidden_notices.contains(&n.text));
        for n in list {
            let mut clicked = false;
            let mut hide = false;
            let fill = crate::theme::tint(n.color);
            egui::Frame::new()
                .fill(fill)
                .stroke(Stroke::new(1.0, crate::theme::mix(fill, n.color, 0.4)))
                .corner_radius(10)
                .inner_margin(egui::Margin::symmetric(12, 6))
                .show(ui, |ui| {
                    end_first(ui, |ui| {
                        if n.hide {
                            hide = icon_button(ui, "×", "Hide this notice").clicked();
                        }
                        if let Some((label, _)) = &n.button {
                            clicked = ui.button(*label).clicked();
                        }
                        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            let color = crate::theme::ink(n.color, fill);
                            ui.add(egui::Label::new(RichText::new("⚠").color(color)));
                            ui.add(egui::Label::new(&n.text).wrap());
                        });
                    });
                });
            ui.add_space(8.0);
            if hide {
                self.hidden_notices.insert(n.text);
            }
            match n.button {
                Some((_, NoticeAction::Resume)) if clicked => self.set_paused(false),
                Some((_, NoticeAction::ShowRule(id))) if clicked => self.show_rule(id),
                Some((_, NoticeAction::Answer)) if clicked => self.ask_later = 0,
                _ => {}
            }
        }
    }

    pub(super) fn tabs(&mut self, ui: &mut Ui) {
        let choices = {
            let d = lock(&self.data);
            // Events that arrived since the Events tab was last open.
            let newest = d.events.first().map(|e| e.id);
            if self.tab == Tab::Events || self.seen_event.is_none() {
                self.seen_event = newest;
            }
            let seen = self.seen_event.unwrap_or(0);
            let unseen = d.events.iter().take_while(|e| e.id > seen).count();
            let open = d.connections.iter().filter(|c| c.conn.key.remote.is_some()).count();
            [
                (Tab::Apps, "Applications", d.apps().len()),
                (Tab::Connections, "Connections", open),
                (Tab::Rules, "Rules", d.rules.len()),
                (Tab::History, "History", 0),
                (Tab::Usage, "Usage", 0),
                (Tab::Events, "Events", unseen),
            ]
        };
        egui::ScrollArea::horizontal().id_salt("tab-strip").show(ui, |ui| {
            segmented(ui, &mut self.tab, &choices);
        });
    }

    pub(super) fn footer(&mut self, ui: &mut Ui) {
        #[cfg_attr(target_arch = "wasm32", allow(unused_mut, unused_variables))]
        let mut open_in_browser = false;
        let d = lock(&self.data);
        end_first(ui, |ui| {
            if link(ui, "About").clicked() {
                self.show_about = true;
            }
            #[cfg(not(target_arch = "wasm32"))]
            if link(ui, "Open in browser").on_hover_text("The same dashboard in your web browser").clicked() {
                open_in_browser = true;
            }
            // DB-IP's free databases ask for a credit where their data shows.
            if d.status.as_ref().is_some_and(|s| s.geoip.iter().any(|f| f.contains("dbip"))) {
                web_link(ui, RichText::new("IP geolocation by DB-IP").small(), "https://db-ip.com");
            }
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                let text = match &d.status {
                    Some(s) => format!(
                        "nwld v{} · {} · {} · {}",
                        s.version,
                        s.enforcement.monitor,
                        s.enforcement.enforcer,
                        self.client.base()
                    ),
                    None => self.client.base().to_string(),
                };
                ui.add(egui::Label::new(RichText::new(text).small().weak()).truncate());
            });
        });
        drop(d);
        #[cfg(not(target_arch = "wasm32"))]
        if open_in_browser {
            match self.client.dashboard_link() {
                Ok(url) => ui.ctx().open_url(egui::OpenUrl::new_tab(url)),
                Err(e) => self.report(Err(format!("Couldn't open the dashboard: {e}"))),
            }
        }
    }

    /// Shows an error as a toast.
    pub(super) fn report(&self, result: Result<(), String>) {
        if let Err(e) = result {
            lock(&self.data).toast = Some((e, false, Instant::now()));
        }
    }

    /// Keys that work while no text is being typed and no dialog is open.
    pub(super) fn shortcuts(&mut self, ctx: &egui::Context) {
        use egui::Key;
        let busy =
            ctx.text_edit_focused() || ctx.any_popup_open() || ctx.memory(|m| m.top_modal_layer().is_some());
        if busy {
            return;
        }
        const TABS: [(Key, Tab); 6] = [
            (Key::Num1, Tab::Apps),
            (Key::Num2, Tab::Connections),
            (Key::Num3, Tab::Rules),
            (Key::Num4, Tab::History),
            (Key::Num5, Tab::Usage),
            (Key::Num6, Tab::Events),
        ];
        let pressed =
            |key: Key| ctx.input(|i| i.key_pressed(key) && !i.modifiers.command && !i.modifiers.alt);
        // The character is also typed: don't let it land in the box that gets
        // the cursor.
        let typed = |text: &str| {
            ctx.input_mut(|i| {
                let before = i.events.len();
                i.events.retain(|e| !matches!(e, egui::Event::Text(t) if t == text));
                i.events.len() != before
            })
        };
        for (key, tab) in TABS {
            if pressed(key) {
                self.tab = tab;
            }
        }
        if typed("/") {
            if matches!(self.tab, Tab::History | Tab::Usage) {
                self.tab = Tab::Apps;
            }
            self.focus_search = true;
        }
        if typed("?") {
            self.show_shortcuts = true;
        }
        if pressed(Key::N) && lock(&self.data).may_add_rules() {
            typed("n");
            self.tab = Tab::Rules;
            self.open_form(RuleForm::default());
        }
        if pressed(Key::Escape) && self.tab == Tab::Apps {
            self.expanded = None;
        }
    }

    pub(super) fn shortcuts_window(&mut self, ctx: &egui::Context) {
        if !self.show_shortcuts {
            return;
        }
        self.show_shortcuts = dialog(ctx, "shortcuts", "Keyboard shortcuts", 380.0, false, |ui| {
            egui::Grid::new("shortcuts").num_columns(2).spacing([24.0, 8.0]).show(ui, |ui| {
                for (key, what) in [
                    ("1 – 6", "Open a tab"),
                    ("/", "Search the open tab"),
                    ("N", "New rule"),
                    ("Tab, Enter", "Move to a control, use it"),
                    ("Esc", "Close a dialog or an app's details"),
                    ("?", "This list"),
                ] {
                    ui.label(RichText::new(key).monospace().strong());
                    ui.label(what);
                    ui.end_row();
                }
            });
        });
    }

    /// Outlines the control Tab moved to, until the mouse is used again.
    pub(super) fn focus_ring(&mut self, ctx: &egui::Context) {
        let (tab, pointer) = ctx.input(|i| (i.key_pressed(egui::Key::Tab), i.pointer.any_pressed()));
        self.keyboard = (self.keyboard || tab) && !pointer;
        if !self.keyboard {
            return;
        }
        let Some(focused) = ctx.memory(|m| m.focused()).and_then(|id| ctx.read_response(id)) else { return };
        let p = crate::theme::current();
        let painter =
            ctx.layer_painter(egui::LayerId::new(egui::Order::Tooltip, egui::Id::new("focus-ring")));
        let rect = focused.interact_rect.expand(2.0);
        painter.rect_stroke(rect, 7.0, Stroke::new(2.0, ink(p.accent)), egui::StrokeKind::Outside);
    }

    /// The outcome of the last action, with "Undo" where that is possible.
    pub(super) fn toast(&mut self, ctx: &egui::Context) {
        let (toast, undo) = {
            let d = lock(&self.data);
            let undo = d.toast_undo.clone().filter(|(at, _)| Some(*at) == d.toast.as_ref().map(|t| t.2));
            (d.toast.clone(), undo.map(|(_, call)| call))
        };
        let Some((text, ok, at)) = toast else { return };
        // Errors and undoable toasts stay longer: there is something to read
        // or decide.
        let shown = Duration::from_secs(match (ok, undo.is_some()) {
            (false, _) => 12,
            (true, true) => 8,
            (true, false) => 4,
        });
        if at.elapsed() >= shown {
            return;
        }
        let mut close = false;
        let width = (ctx.content_rect().width() - 180.0).clamp(140.0, 520.0);
        egui::Area::new(egui::Id::new("toast")).anchor(egui::Align2::CENTER_BOTTOM, [0.0, -48.0]).show(
            ctx,
            |ui| {
                egui::Frame::popup(ui.style())
                    .corner_radius(10)
                    .inner_margin(egui::Margin::symmetric(12, 8))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let (symbol, color) = if ok { ("✔", col_ok()) } else { ("⚠", col_bad()) };
                            ui.label(RichText::new(symbol).color(ink(color)));
                            ui.scope(|ui| {
                                ui.set_max_width(width);
                                ui.add(egui::Label::new(text).wrap());
                            });
                            if let Some(call) = &undo {
                                if ui.button(RichText::new("Undo").strong()).clicked() {
                                    let _ = self.poller.send(Request::Call(call.clone()));
                                    close = true;
                                }
                            }
                            close |= icon_button(ui, "×", "Dismiss").clicked();
                        });
                    });
            },
        );
        if close {
            let mut d = lock(&self.data);
            d.toast = None;
            d.toast_undo = None;
        }
        ctx.request_repaint_after(Duration::from_millis(250));
    }
}

/// Who is signed in, pausing rules, and the network.
fn header_controls(ui: &mut Ui, d: &crate::data::Data, choice: &mut HeaderChoice) {
    if !d.connected {
        return;
    }
    if let Some(s) = d.session.as_ref().filter(|s| s.role != Role::Admin) {
        let (what, hint) = if s.role == Role::Member {
            (
                "member",
                "You can watch, and add or change blocks, limits and quotas on your own account's traffic",
            )
        } else {
            ("watching only", "You can watch; an administrator can let your account do more")
        };
        crate::theme::pill(ui, format!("{} · {what}", s.user), col_accent()).on_hover_text(hint);
    }
    if !d.is_admin() {
        return;
    }
    // While paused, the notice above the tabs has the button to resume.
    if d.status.as_ref().is_some_and(|s| s.enforcement.enforcing && !s.enforcement.paused)
        && ui
            .button("Pause rules")
            .on_hover_text("Stop blocking and limiting until you resume (traffic is still counted)")
            .clicked()
    {
        choice.pause = Some(true);
    }
    if let Some(net) = d.overview.as_ref().map(|o| &o.network) {
        if let Some(metered) = network_menu(ui, net) {
            choice.metered = Some((metered, net.name.clone().unwrap_or_else(|| "this network".into())));
        }
    }
}
