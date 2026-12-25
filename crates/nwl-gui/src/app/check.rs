//! "Test a connection" (the rule simulator) and "What works on this
//! computer" (the capability matrix).

use super::*;
use nwl_core::api::{SimulateRequest, Support};

#[derive(Default)]
pub(super) struct Tester {
    app: String,
    /// An IP address or a domain.
    remote: String,
    port: String,
    udp: bool,
    error: Option<String>,
}

impl Tester {
    /// Starts with an app's path filled in.
    pub(super) fn for_app(app: &str) -> Self {
        Tester { app: app.to_string(), ..Tester::default() }
    }

    fn request(&self) -> Result<SimulateRequest, String> {
        let app = self.app.trim();
        if app.is_empty() {
            return Err("Enter the program's path or name.".into());
        }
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
            app: app.to_string(),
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
        let result = lock(&self.data).simulation.clone();
        let open = dialog(ctx, "tester", "Test a connection", 520.0, false, |ui| {
            ui.weak("What the rules decide right now for a connection. Nothing is sent.");
            ui.add_space(4.0);
            egui::Grid::new("tester").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
                ui.label("Program");
                ui.add(
                    egui::TextEdit::singleline(&mut tester.app)
                        .hint_text("/usr/bin/firefox or C:\\Program Files\\…\\app.exe")
                        .desired_width(ui.available_width().min(400.0)),
                );
                ui.end_row();
                ui.label("To");
                ui.add(
                    egui::TextEdit::singleline(&mut tester.remote)
                        .hint_text("address or domain (optional)")
                        .desired_width(ui.available_width().min(400.0)),
                );
                ui.end_row();
                ui.label("Port");
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut tester.port)
                            .hint_text("e.g. 443")
                            .desired_width(70.0),
                    );
                    checkbox(ui, &mut tester.udp, "UDP");
                });
                ui.end_row();
            });
            ui.add_space(4.0);
            // Enter in a field runs the test too.
            run = ui.add(primary("Test")).clicked()
                || (ui.input(|i| i.key_pressed(egui::Key::Enter))
                    && ui.ctx().memory(|m| m.focused()).is_none());
            if let Some(e) = &tester.error {
                ui.colored_label(col_bad(), e);
            }
            match &result {
                Some(Ok(r)) => {
                    ui.separator();
                    let color = if r.blocked { col_bad() } else { col_ok() };
                    ui.label(RichText::new(&r.verdict).strong().size(15.0).color(color));
                    for note in &r.notes {
                        ui.label(RichText::new(format!("ⓘ {note}")).small());
                    }
                    ui.add_space(4.0);
                    ui.scope(|ui| {
                        for t in &r.rules {
                            ui.horizontal_wrapped(|ui| {
                                let mut name = RichText::new(format!("#{} {}", t.rule, t.name));
                                if t.applies {
                                    name = name.strong();
                                } else {
                                    name = name.weak();
                                }
                                ui.label(name);
                                let outcome = RichText::new(&t.outcome).small();
                                ui.label(if t.applies { outcome } else { outcome.weak() });
                            });
                            if let Some(gap) = &t.not_enforced {
                                ui.label(
                                    RichText::new(format!("⚠ Not enforced on this computer: {gap}"))
                                        .small()
                                        .color(col_accent()),
                                );
                            }
                        }
                    });
                }
                Some(Err(e)) => {
                    ui.colored_label(col_bad(), e);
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
        if open {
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
        self.show_capabilities = dialog(
            ctx,
            "capabilities",
            "What works on this computer",
            620.0,
            false,
            |ui| match &caps {
                None => {
                    ui.spinner();
                }
                Some(Err(e)) => {
                    ui.colored_label(col_bad(), e);
                }
                Some(Ok(c)) => {
                    ui.weak(format!("Monitor: {} · Enforcer: {}", c.monitor, c.enforcer));
                    ui.weak("✔ works · ◐ works with a limit · × not on this computer. Hover a row to see how it was tested.");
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
                                let tested = if cap.evidence.is_empty() {
                                    "Not yet tested on a real system (unit tests only)".to_string()
                                } else {
                                    format!("Tested: {}", cap.evidence)
                                };
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(RichText::new(mark).color(color).strong());
                                    ui.label(&cap.name);
                                    if !cap.detail.is_empty() {
                                        ui.label(RichText::new(format!("· {}", cap.detail)).small().weak());
                                    }
                                })
                                .response
                                .on_hover_text(tested);
                            }
                        }
                    });
                }
            },
        );
    }
}
