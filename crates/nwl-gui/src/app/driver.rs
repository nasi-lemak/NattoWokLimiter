//! Settings: Windows' optional packet driver, what it is for, and installing
//! or removing it.

use super::dialogs::heading;
use super::*;
use crate::driver::Tool;
use nwl_core::driver::{DriverState, Fit, PacketDriver, NEEDS_DRIVER, WORKS_WITHOUT};
use std::sync::{Arc, Mutex};

/// How a job ended, once it has.
type End = Arc<Mutex<Option<Result<bool, String>>>>;

/// Installing or removing, on a thread of its own: Windows asks for
/// permission meanwhile.
pub(super) struct Driver {
    pub(super) tool: Option<Tool>,
    /// Whether it is installing (or removing); its end, once there.
    job: Option<(bool, End)>,
    /// The state was last asked for, and until when to keep asking with
    /// Settings closed.
    asked: Option<Instant>,
    watch: Option<Instant>,
    /// Bring the section into view.
    show: bool,
}

impl Default for Driver {
    fn default() -> Self {
        Self { tool: crate::driver::tool(), job: None, asked: None, watch: None, show: false }
    }
}

fn link_id() -> egui::Id {
    egui::Id::new("show-packet-driver")
}

/// Below a limit that doesn't work without the driver: the way to it.
pub(super) fn driver_link(ui: &mut Ui, why: &str) {
    if why.contains("packet driver") && ui.small_button("About the packet driver…").clicked() {
        ui.data_mut(|d| d.insert_temp(link_id(), true));
    }
}

impl NwlApp {
    /// Every frame: opens Settings if a button asked for it, keeps the state
    /// fresh while it is on screen, and reports how a job ended.
    pub(super) fn driver_tick(&mut self, ctx: &egui::Context) {
        if ctx.data_mut(|d| d.remove_temp::<bool>(link_id())).is_some() {
            self.show_settings = true;
            self.driver.show = true;
        }
        let ended = self.driver.job.as_ref().and_then(|(install, end)| {
            let end = end.lock().unwrap_or_else(|e| e.into_inner()).take();
            end.map(|end| (*install, end))
        });
        if let Some((install, end)) = ended {
            self.driver.job = None;
            self.driver.watch = Some(Instant::now() + Duration::from_secs(10));
            let mut d = lock(&self.data);
            match end {
                Ok(true) if install => d.say("Packet driver installed"),
                Ok(true) => d.say("Packet driver removed"),
                // Changed their mind: nothing happened, nothing to say.
                Ok(false) => {}
                Err(e) => d.toast = Some((e, false, Instant::now())),
            }
        }
        let known = matches!(&lock(&self.data).capabilities, Some(Ok(c)) if c.packet_driver.is_some());
        let watching = self.show_settings || self.driver.watch.is_some_and(|t| Instant::now() < t);
        let every = Duration::from_secs(2);
        if known && watching && self.driver.asked.is_none_or(|t| t.elapsed() >= every) {
            self.driver.asked = Some(Instant::now());
            let _ = self.poller.send(Request::Capabilities);
            ctx.request_repaint_after(every);
        }
    }

    pub(super) fn driver_settings(&mut self, ui: &mut Ui) {
        let state = {
            let d = lock(&self.data);
            let known = d.capabilities.as_ref().and_then(|c| c.as_ref().ok());
            known.and_then(|c| c.packet_driver.clone()).filter(|_| d.is_admin() && d.connected)
        };
        let Some(d) = state else { return };
        if std::mem::take(&mut self.driver.show) {
            ui.scroll_to_cursor(Some(egui::Align::TOP));
        }
        heading(ui, "Packet driver (optional)");
        let installed = d.state != DriverState::NotInstalled;
        let (text, color) = match d.state {
            DriverState::NotInstalled if d.problem.is_empty() => ("Not installed", None),
            DriverState::NotInstalled | DriverState::Failed => {
                ("⚠ Installed, but it isn't working", Some(col_bad()))
            }
            DriverState::Ready => ("✔ Installed. It starts with your first speed limit", Some(col_ok())),
            DriverState::Running => ("✔ Installed and in use", Some(col_ok())),
        };
        let text = RichText::new(text).strong();
        ui.label(if let Some(c) = color { text.color(ink(c)) } else { text });
        if !d.problem.is_empty() {
            ui.label(&d.problem);
        }
        if !installed {
            ui.add_space(4.0);
            ui.label("Only these need it:");
            for what in NEEDS_DRIVER {
                ui.label(format!("  •  {what}"));
            }
            ui.weak(WORKS_WITHOUT);
        }
        other_program(ui, &d);
        ui.add_space(6.0);
        let Some(tool) = self.driver.tool else {
            ui.weak(
                "To install or remove it, open the NattoWok Limiter app on the computer it runs on, or run \
                 “nwld --install-driver” or “nwld --remove-driver” there as administrator.",
            );
            return;
        };
        if let Some((install, _)) = &self.driver.job {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(if *install { "Installing. Windows asks for permission…" } else { "Removing…" });
            });
            return;
        }
        if installed {
            if ui.button("Remove the packet driver").clicked() {
                self.start_driver_job(ui.ctx(), tool, false);
            }
            ui.weak(
                "Windows asks for permission. Limits that need it stop working. Other programs that use \
                 WinDivert keep theirs; it stays loaded until the computer restarts.",
            );
        } else if !d.can_install {
            ui.weak(nwl_core::driver::DriverError::Folder.text());
        } else {
            if ui.button("Install the packet driver").clicked() {
                self.start_driver_job(ui.ctx(), tool, true);
            }
            ui.weak(
                "Downloads WinDivert 2.2.2 (0.4 MB) from its author's website and checks that it is the \
                 original. Windows asks for permission once. Some antivirus programs warn about it, and some \
                 games' anti-cheat doesn't run beside it.",
            );
        }
        ui.horizontal(|ui| {
            web_link(ui, RichText::new("About WinDivert").small(), "https://reqrypt.org/windivert.html");
        });
    }

    fn start_driver_job(&mut self, ctx: &egui::Context, tool: Tool, install: bool) {
        let end = End::default();
        self.driver.job = Some((install, end.clone()));
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = tool(install);
            *end.lock().unwrap_or_else(|e| e.into_inner()) = Some(result);
            ctx.request_repaint();
        });
    }
}

/// What another program's WinDivert means here.
fn other_program(ui: &mut Ui, d: &PacketDriver) {
    let Some(other) = &d.other else { return };
    let version = other.version.as_deref().map(|v| format!(" {v}")).unwrap_or_default();
    let text = match other.fit {
        Fit::Shared if d.state == DriverState::NotInstalled => format!(
            "ℹ Another program already brought WinDivert{version} along, which works here too: both share one. \
             Only the files NattoWok Limiter needs to talk to it are missing."
        ),
        Fit::Shared => format!(
            "ℹ Another program brought WinDivert{version} along too. Windows runs one for both, and removing it \
             here doesn't take it away from that program."
        ),
        Fit::TooOld => format!(
            "⚠ Another program has loaded WinDivert{version}, which is too old to share. Speed limits that need \
             the driver work once that program is closed and the computer restarted."
        ),
        Fit::Missing => "⚠ Another program left an entry for WinDivert behind, but its file is gone, which keeps \
                         the driver from starting. Restarting the computer, or installing that program again, \
                         usually helps."
            .to_string(),
    };
    ui.add_space(4.0);
    let color = if other.fit == Fit::Shared { col_down() } else { col_accent() };
    ui.label(RichText::new(text).color(ink(color))).on_hover_text(&other.path);
}
