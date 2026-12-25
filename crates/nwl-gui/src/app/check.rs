//! "Test a connection" (the rule simulator) and "What works on this
//! computer" (the capability matrix).

use super::*;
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
}

impl Tester {
    /// Starts with an app's path filled in.
    pub(super) fn for_app(app: &str) -> Self {
        Tester { app: nwl_core::rules::glob_escape(app), ..Tester::default() }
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

impl NwlApp {
    pub(super) fn tester_window(&mut self, ctx: &egui::Context) {
        let Some(mut tester) = self.tester.take() else { return };
        let mut run = false;
        let mut show = None;
        let icons = self.icon_uris.clone();
        let picks = picks(&lock(&self.data));
        let (rules, names) = {
            let d = lock(&self.data);
            (d.rules.clone(), words::Names::of(d.apps()))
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
            run = ui.add(primary("Check")).clicked()
                || (ui.input(|i| i.key_pressed(egui::Key::Enter))
                    && ui.ctx().memory(|m| m.focused()).is_none());
            if let Some(e) = &tester.error {
                problem(ui, e);
            }
            match &result {
                Some(Ok(r)) => {
                    ui.separator();
                    let color = if r.blocked { col_bad() } else { col_ok() };
                    ui.label(RichText::new(&r.verdict).strong().size(15.0).color(ink(color)));
                    for note in &r.notes {
                        ui.label(RichText::new(format!("ⓘ {note}")).small());
                    }
                    ui.add_space(4.0);
                    let line = |ui: &mut Ui, t: &nwl_core::api::RuleTrace| {
                        let rule = rules.iter().find(|r| r.id == t.rule);
                        let title = rule.map_or(t.name.clone(), |r| words::title(r, &names));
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
                    for t in r.rules.iter().filter(|t| t.applies) {
                        line(ui, t);
                    }
                    if !r.blocked {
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
                    let why = lock(&self.data).status.as_ref().map(|s| s.enforcement.warnings.clone());
                    for w in why.unwrap_or_default() {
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
                                    if !cap.detail.is_empty() {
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
