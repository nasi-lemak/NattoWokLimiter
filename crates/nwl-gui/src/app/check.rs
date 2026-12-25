//! "Test a connection" (the rule simulator) and "What works on this
//! computer" (the capability matrix).

use super::*;
use crate::status::Tone;
use crate::words;
use nwl_core::api::{SimulateRequest, Support};

#[derive(Default)]
pub(super) struct Tester {
    app: String,
    /// An IP address or a domain.
    remote: String,
    port: String,
    udp: bool,
    error: Option<String>,
    fresh: bool,
    /// Check at once, without a click.
    run: bool,
}

impl Tester {
    /// Starts with an app's path filled in.
    pub(super) fn for_app(app: &str) -> Self {
        Tester { app: nwl_core::rules::glob_escape(app), run: true, ..Tester::default() }
    }

    /// Nothing filled in, with the cursor in the first field.
    pub(super) fn blank() -> Self {
        Tester { fresh: true, ..Tester::default() }
    }

    fn request(&self) -> Result<SimulateRequest, String> {
        let app = self.app.trim();
        if app.is_empty() {
            return Err("Choose a program first.".into());
        }
        let app = words::literal(app).ok_or("Choose one program, not a pattern.")?;
        let target = self.remote.trim();
        let (remote, domain) = match target.parse::<std::net::IpAddr>() {
            Ok(ip) => (Some(ip), None),
            Err(_) if target.is_empty() => (None, None),
            Err(_) if nwl_core::dns::host_and_port(target).is_none() => {
                return Err(format!("“{target}” isn't a name or an address. Type it like example.com."));
            }
            Err(_) => (None, Some(target.to_string())),
        };
        let port = match self.port.trim() {
            "" => None,
            p => Some(p.parse::<u16>().map_err(|_| "The port is a number from 0 to 65535.")?),
        };
        Ok(SimulateRequest {
            app,
            remote,
            domain,
            port,
            protocol: self.udp.then_some(Protocol::Udp),
            ..SimulateRequest::default()
        })
    }
}

fn decides(t: &nwl_core::api::RuleTrace) -> bool {
    t.outcome.starts_with("decides")
}

/// The answer in one line: what happens now, not only what the rules say.
/// `idle`: why nothing is enforced, when nothing is.
fn headline(
    r: &nwl_core::api::SimulateResult,
    idle: &str,
    title: impl Fn(&nwl_core::api::RuleTrace) -> String,
) -> (String, Tone) {
    let quoted = |t: &nwl_core::api::RuleTrace| format!("“{}”", title(t));
    let decider = r.decided_by.and_then(|id| r.rules.iter().find(|t| t.rule == id));
    let by = decider.map_or("a rule".into(), quoted);
    if r.blocked {
        let outcome = decider.map_or("", |t| t.outcome.as_str());
        let what = if outcome.contains("incoming traffic") {
            "Incoming traffic is blocked"
        } else if outcome.contains("outgoing traffic") {
            "Outgoing traffic is blocked"
        } else {
            "Blocked"
        };
        if !r.in_force {
            return (format!("Not blocked now: {idle}. Otherwise {by} would block it."), Tone::Warn);
        }
        if decider.is_some_and(|t| t.not_enforced.is_some()) {
            return (format!("{by} should block it, but can't be fully enforced here"), Tone::Warn);
        }
        return (format!("{what} by {by}"), Tone::Stop);
    }
    let mut text = match decider {
        Some(_) => format!("Allowed by {by}"),
        None => "Allowed: no rule blocks it".to_string(),
    };
    let limits: Vec<String> = r.rules.iter().filter(|t| r.limits.contains(&t.rule)).map(quoted).collect();
    if !limits.is_empty() {
        text += &if r.in_force {
            format!(", slowed down by {}", limits.join(" and "))
        } else {
            format!(". Not slowed down now: {idle}")
        };
    }
    (text, Tone::Quiet)
}

impl NwlApp {
    pub(super) fn tester_window(&mut self, ctx: &egui::Context) {
        let Some(mut tester) = self.tester.take() else { return };
        let mut run = std::mem::take(&mut tester.run);
        let before = (tester.app.clone(), tester.remote.clone(), tester.port.clone(), tester.udp);
        let mut show = None;
        let icons = self.icon_uris.clone();
        let picks = picks(&lock(&self.data));
        let (rules, names, idle, blocked_service) = {
            let d = lock(&self.data);
            let e = d.status.as_ref().map(|s| &s.enforcement);
            let idle = match e {
                Some(e) if e.paused => "all rules are paused",
                _ => "rules aren't enforced here, only watched",
            };
            let service = d.apps().iter().any(|a| a.blocked && a.app.keeps_computer_online());
            (d.rules.clone(), words::Names::of(d.apps()), idle, service)
        };
        let title = |t: &nwl_core::api::RuleTrace| {
            rules.iter().find(|r| r.id == t.rule).map_or(t.name.clone(), |r| words::title(r, &names))
        };
        let result = lock(&self.data).simulation.clone();
        let open = dialog(ctx, "tester", "Check a connection", 540.0, |ui| {
            ui.weak("Whether your rules let a program reach something right now, and which one decides. Nothing is sent.");
            ui.add_space(4.0);
            field_name(ui, "Program");
            app_picker(
                ui,
                &mut tester.app,
                "Search your apps, or type a path",
                &picks,
                &icons,
                &mut tester.fresh,
            );
            ui.add_space(4.0);
            egui::Grid::new("tester").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
                ui.label("Reaching");
                let edit = ui.add(
                    egui::TextEdit::singleline(&mut tester.remote)
                        .hint_text("anything, or a name or address like example.com")
                        .desired_width(ui.available_width().min(400.0)),
                );
                text_name(&edit, "Reaching");
                ui.end_row();
                ui.label("Port");
                ui.horizontal(|ui| {
                    let edit = ui.add(
                        egui::TextEdit::singleline(&mut tester.port).hint_text("443").desired_width(70.0),
                    );
                    text_name(&edit, "Port");
                    checkbox(ui, &mut tester.udp, "UDP");
                });
                ui.end_row();
            });
            ui.add_space(4.0);
            // Enter in a field runs the test too.
            run |= ui.add(primary("Check")).clicked()
                || (ui.input(|i| i.key_pressed(egui::Key::Enter))
                    && ui.ctx().memory(|m| m.focused()).is_none());
            if let Some(e) = &tester.error {
                problem(ui, e);
            }
            match &result {
                Some(Ok(r)) => {
                    ui.separator();
                    let (text, tone) = headline(r, idle, title);
                    let (symbol, color) = match tone {
                        Tone::Stop => ("🚫", col_bad()),
                        Tone::Warn => ("⚠", col_accent()),
                        _ => ("✔", col_ok()),
                    };
                    ui.label(RichText::new(format!("{symbol} {text}")).strong().size(15.0).color(ink(color)));
                    for note in &r.notes {
                        ui.label(RichText::new(format!("ℹ {note}")).small());
                    }
                    ui.add_space(4.0);
                    let line = |ui: &mut Ui, t: &nwl_core::api::RuleTrace| {
                        let rule = rules.iter().find(|r| r.id == t.rule);
                        let title = title(t);
                        ui.horizontal_wrapped(|ui| {
                            if rule.is_some() {
                                if link(ui, title).on_hover_text("Show the rule").clicked() {
                                    show = Some(t.rule);
                                }
                            } else {
                                ui.label(title);
                            }
                            ui.weak(format!("· {}", t.outcome));
                        });
                        if let Some(gap) = &t.not_enforced {
                            problem(ui, &format!("Not enforced on this computer: {gap}"));
                        }
                    };
                    let mut line = line;
                    // The one that decides first.
                    let mut applying: Vec<_> = r.rules.iter().filter(|t| t.applies).collect();
                    applying.sort_by_key(|t| !decides(t));
                    for t in applying {
                        line(ui, t);
                    }
                    if !(r.blocked && r.in_force || blocked_service) {
                        ui.weak(
                            "If it still can't connect, the cause is elsewhere: the app itself, the network, \
                             or another firewall.",
                        );
                    }
                    let rest: Vec<_> = r.rules.iter().filter(|t| !t.applies).collect();
                    if !rest.is_empty() {
                        let n = plural(rest.len() as i64, "rule");
                        egui::CollapsingHeader::new(format!("{n} that didn't matter"))
                            .id_salt("tester-rest")
                            .show(ui, |ui| rest.into_iter().for_each(|t| line(ui, t)));
                    }
                }
                Some(Err(e)) => {
                    problem(ui, e);
                }
                None => {}
            }
        });
        // An answer about something else would mislead.
        if before != (tester.app.clone(), tester.remote.clone(), tester.port.clone(), tester.udp) {
            tester.error = None;
            lock(&self.data).simulation = None;
        }
        if run {
            match tester.request() {
                Ok(req) => {
                    tester.error = None;
                    lock(&self.data).simulation = None;
                    let _ = self.poller.send(Request::Simulate(req));
                }
                Err(e) => tester.error = Some(e),
            }
        }
        if let Some(id) = show {
            self.show_rule(id);
            lock(&self.data).simulation = None;
        } else if open {
            self.tester = Some(tester);
        } else {
            lock(&self.data).simulation = None;
        }
    }

    pub(super) fn capabilities_window(&mut self, ctx: &egui::Context) {
        if !self.show_capabilities {
            return;
        }
        let caps = lock(&self.data).capabilities.clone();
        self.show_capabilities =
            dialog(ctx, "capabilities", "What works on this computer", 620.0, |ui| match &caps {
                None => {
                    ui.spinner();
                }
                Some(Err(e)) => {
                    problem(ui, e);
                }
                Some(Ok(c)) => {
                    let demo = lock(&self.data).status.as_ref().is_some_and(|s| header::demo(&s.enforcement));
                    ui.weak(if demo {
                        "This is a demo. Without it, this shows what your system can do."
                    } else {
                        "✔ works · ◐ works partly · × doesn't work here"
                    });
                    let status = lock(&self.data).status.as_ref().map(|s| s.enforcement.clone());
                    let mut why: Vec<String> = Vec::new();
                    if let Some(e) = &status {
                        if !e.enforcing {
                            why.push(format!("Nothing is blocked or limited. {}", header::only_watching(e)));
                        }
                        why.extend(e.warnings.iter().filter(|w| !w.contains("monitor-only")).cloned());
                    }
                    for w in why {
                        ui.label(RichText::new(format!("⚠ {w}")).color(ink(col_accent())));
                    }
                    ui.scope(|ui| {
                        for (title, list) in
                            [("Monitoring", &c.monitoring), ("Blocking and limiting", &c.enforcement)]
                        {
                            ui.add_space(6.0);
                            ui.label(RichText::new(title).strong());
                            for cap in list {
                                let (mark, color) = match cap.support {
                                    Support::Yes => ("✔", col_ok()),
                                    Support::Partial => ("◐", col_accent()),
                                    Support::No => ("×", col_bad()),
                                    Support::Simulated => ("demo", col_accent()),
                                };
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(RichText::new(mark).color(ink(color)).strong());
                                    ui.label(&cap.name);
                                    // Said once above, for all of them.
                                    if !cap.detail.is_empty() && !cap.detail.contains("monitor-only") {
                                        ui.label(RichText::new(format!("· {}", cap.detail)).small().weak());
                                    }
                                });
                            }
                        }
                    });
                    ui.add_space(6.0);
                    egui::CollapsingHeader::new("How it is done and tested").show(ui, |ui| {
                        ui.weak(format!("Watching by {}, enforcing by {}.", c.monitor, c.enforcer));
                        for cap in c.monitoring.iter().chain(&c.enforcement) {
                            let tested = if cap.evidence.is_empty() {
                                "not yet tested on a real system (unit tests only)"
                            } else {
                                &cap.evidence
                            };
                            ui.weak(RichText::new(format!("{}: {tested}", cap.name)).small());
                        }
                    });
                }
            });
    }
}
