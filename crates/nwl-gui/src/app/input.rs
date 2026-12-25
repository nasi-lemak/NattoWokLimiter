//! Typed input shared by the dialogs: speeds and data amounts with a unit and
//! presets, times of day, and choosing an app.

use super::*;
use crate::words;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Speed,
    Data,
}

impl Kind {
    /// Unit names and their size in bytes (per second). Bytes come first,
    /// so that they are what is offered; providers sell speeds in bits.
    fn units(self) -> &'static [(&'static str, f64)] {
        match self {
            Kind::Speed => &[("kB/s", 1e3), ("MB/s", 1e6), ("kbit/s", 125.0), ("Mbit/s", 125e3)],
            Kind::Data => &[("MB", 1e6), ("GB", 1e9), ("TB", 1e12)],
        }
    }
}

/// An amount being typed: a number and its unit. The unit can be typed too
/// ("10mbit", "2 GB"): then that is what counts.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Amount {
    kind: Kind,
    pub(super) text: String,
    unit: usize,
}

impl Amount {
    pub(super) fn new(kind: Kind) -> Self {
        // MB/s and GB: what people mean most of the time.
        Amount { kind, text: String::new(), unit: 1 }
    }

    /// Shows exactly `bytes`, so that opening and saving never changes it.
    pub(super) fn of(kind: Kind, bytes: u64) -> Self {
        let mut a = Self::new(kind);
        a.set(bytes);
        a
    }

    fn set(&mut self, bytes: u64) {
        // Stay with bits if that is what was chosen.
        let bits = self.kind == Kind::Speed && self.unit >= 2;
        let range = match (self.kind, bits) {
            (Kind::Speed, true) => 2..4,
            (Kind::Speed, false) => 0..2,
            (Kind::Data, _) => 0..3,
        };
        let units = self.kind.units();
        self.unit = range.clone().rev().find(|&u| bytes as f64 >= units[u].1).unwrap_or(range.start);
        let text = format!("{:.9}", bytes as f64 / units[self.unit].1);
        self.text = text.trim_end_matches('0').trim_end_matches('.').to_string();
    }

    /// The bytes it stands for; `None` when nothing is typed.
    pub(super) fn bytes(&self) -> Result<Option<u64>, String> {
        let text = self.text.trim();
        if text.is_empty() {
            return Ok(None);
        }
        let example = match self.kind {
            Kind::Speed => "Type a number, like 2 or 1.5.",
            Kind::Data => "Type a number, like 20.",
        };
        // "1,5" is one and a half in much of the world, but "1,500" can be
        // either: don't guess.
        let mut plain = text.to_string();
        if let Some((whole, part)) = text.split_once(',') {
            let digits = part.chars().take_while(char::is_ascii_digit).count();
            if digits == 3 || text.contains('.') || part.contains(',') {
                return Err(format!("Write {text} without the comma."));
            }
            plain = format!("{whole}.{part}");
        }
        let bytes = if plain.contains(|c: char| c.is_alphabetic()) {
            let parsed = match self.kind {
                Kind::Speed => plain.parse::<Rate>().map(|r| r.0),
                Kind::Data => plain.parse::<ByteSize>().map(|b| b.0),
            };
            parsed.map_err(|_| example.to_string())?
        } else {
            let number: f64 = plain.parse().map_err(|_| example.to_string())?;
            let bytes = number * self.kind.units()[self.unit].1;
            if !(0.0..1e18).contains(&bytes) {
                return Err(example.into());
            }
            bytes.round() as u64
        };
        match (bytes, self.kind) {
            (0, Kind::Speed) => {
                Err("0 would stop it completely. To do that, block it instead of limiting it.".into())
            }
            (0, Kind::Data) => Err("Type an amount above 0.".into()),
            _ => Ok(Some(bytes)),
        }
    }

    /// The same speed in the other kind of unit, since "MB" and "Mbit" are
    /// so easily confused, and a warning for a speed that is barely usable.
    fn remark(&self, bytes: u64) -> Option<String> {
        let typed_unit = self.text.contains(|c: char| c.is_alphabetic());
        if self.kind == Kind::Data {
            return typed_unit.then(|| format!("= {}", words::short_bytes(bytes)));
        }
        let mut bits = Amount { kind: self.kind, text: String::new(), unit: 2 };
        bits.set(bytes);
        let bits = format!("{} {}", short_number(&bits.text), self.kind.units()[bits.unit].0);
        let in_bytes = words::short_rate(Rate(bytes));
        let mut out = match (typed_unit, self.unit >= 2) {
            (true, _) => format!("= {in_bytes} = {bits}"),
            (false, true) => format!("= {in_bytes}"),
            (false, false) => format!("= {bits}"),
        };
        if bytes < 10_000 {
            out += " · very slow: most things will stop working";
        }
        Some(out)
    }

    fn presets(&self) -> &'static [(&'static str, u64)] {
        match self.kind {
            Kind::Speed if self.unit >= 2 => {
                &[("2 Mbit/s", 250_000), ("10 Mbit/s", 1_250_000), ("50 Mbit/s", 6_250_000)]
            }
            Kind::Speed => &[("256 kB/s", 256_000), ("1 MB/s", 1_000_000), ("5 MB/s", 5_000_000)],
            Kind::Data => &[
                ("1 GB", 1_000_000_000),
                ("5 GB", 5_000_000_000),
                ("20 GB", 20_000_000_000),
                ("100 GB", 100_000_000_000),
            ],
        }
    }

    /// The number, its unit, presets, and what it comes to or what is wrong.
    /// Returns the number's text box.
    pub(super) fn show(&mut self, ui: &mut Ui, name: &str) -> egui::Response {
        let edit = ui
            .horizontal_wrapped(|ui| {
                let edit = ui.add(
                    egui::TextEdit::singleline(&mut self.text)
                        .desired_width(64.0)
                        .horizontal_align(egui::Align::RIGHT)
                        .margin(egui::Margin::symmetric(8, 5)),
                );
                text_name(&edit, name);
                let units = self.kind.units();
                let combo = egui::ComboBox::from_id_salt((name, "unit"))
                    .width(76.0)
                    .selected_text(units[self.unit].0)
                    .show_ui(ui, |ui| {
                        for (i, (unit, _)) in units.iter().enumerate() {
                            ui.selectable_value(&mut self.unit, i, *unit);
                        }
                        if self.kind == Kind::Speed {
                            ui.weak("1 MB/s = 8 Mbit/s");
                        }
                    });
                combo_name(&combo.response, &format!("{name}: unit"), units[self.unit].0);
                ui.add_space(4.0);
                let now = self.bytes().ok().flatten();
                for (label, bytes) in self.presets() {
                    if chip(ui, now == Some(*bytes), label).clicked() {
                        self.set(*bytes);
                    }
                }
                edit
            })
            .inner;
        match self.bytes() {
            Err(e) => problem(ui, &e),
            Ok(Some(bytes)) => {
                if let Some(text) = self.remark(bytes) {
                    ui.weak(RichText::new(text).small());
                }
            }
            Ok(None) => {}
        }
        edit
    }
}

/// At most three decimals, for text that explains.
fn short_number(text: &str) -> String {
    let number: f64 = text.parse().unwrap_or_default();
    let text = format!("{number:.3}");
    text.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// What is wrong, next to where.
pub(super) fn problem(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(format!("⚠ {text}")).color(ink(col_bad())));
}

/// Names a drop-down for screen readers, with its value.
pub(super) fn combo_name(response: &egui::Response, name: &str, value: &str) {
    response.ctx.accesskit_node_builder(response.id, |node| {
        node.set_label(name);
        node.set_value(value);
    });
}

/// A speed for one direction, or no limit.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct SpeedCap {
    pub(super) on: bool,
    pub(super) amount: Amount,
}

impl SpeedCap {
    pub(super) fn of(rate: Option<Rate>) -> Self {
        let amount = rate.map_or(Amount::new(Kind::Speed), |r| Amount::of(Kind::Speed, r.0));
        SpeedCap { on: rate.is_some(), amount }
    }

    pub(super) fn bytes(&self, what: &str) -> Result<Option<u64>, String> {
        if !self.on {
            return Ok(None);
        }
        self.amount.bytes()?.map(Some).ok_or(format!("Type the {what} speed, or untick it for no limit."))
    }
}

/// Download and upload, each ticked when it is limited. Returns whether
/// Enter was pressed in a field; `fresh` puts the cursor in the first one.
pub(super) fn speed_caps(
    ui: &mut Ui,
    down: &mut SpeedCap,
    up: &mut SpeedCap,
    fresh: &mut bool,
    cannot: [Option<&str>; 2],
) -> bool {
    let mut enter = false;
    for ((cap, label, name), cannot) in
        [(&mut *down, "Limit downloads to", "Download"), (&mut *up, "Limit uploads to", "Upload")]
            .into_iter()
            .zip(cannot)
    {
        let ticked = checkbox(ui, &mut cap.on, RichText::new(label).strong()).changed();
        if cap.on {
            ui.indent(name, |ui| {
                let edit = cap.amount.show(ui, name);
                if ticked || std::mem::take(fresh) {
                    edit.request_focus();
                }
                enter |= edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if let Some(why) = cannot {
                    ui.label(
                        RichText::new(format!("⚠ Doesn't work on this computer: {why}"))
                            .color(ink(col_accent())),
                    );
                }
            });
        }
        ui.add_space(6.0);
    }
    if !down.on && !up.on {
        ui.weak("Both unticked: no limit.");
    }
    enter
}

/// A time of day as people type it: `9`, `9:30`, `0930`, `17.30`, `9pm`.
pub(super) fn parse_time(text: &str) -> Result<TimeOfDay, String> {
    let bad = || format!("“{}” isn't a time. Type it like 9:00 or 21:30.", text.trim());
    let lower = text.trim().to_lowercase();
    let (digits, half) = if let Some(t) = lower.strip_suffix("am") {
        (t.trim(), Some(false))
    } else if let Some(t) = lower.strip_suffix("pm") {
        (t.trim(), Some(true))
    } else {
        (lower.as_str(), None)
    };
    let (h, m) = match digits.split_once([':', '.']) {
        Some((h, m)) if m.len() == 2 => (h, m),
        Some(_) => return Err(bad()),
        None if matches!(digits.len(), 3 | 4) && digits.is_ascii() => digits.split_at(digits.len() - 2),
        None => (digits, "00"),
    };
    let (mut h, m): (u16, u16) = (h.parse().map_err(|_| bad())?, m.parse().map_err(|_| bad())?);
    if let Some(pm) = half {
        if !(1..=12).contains(&h) {
            return Err(bad());
        }
        h = h % 12 + if pm { 12 } else { 0 };
    }
    format!("{h}:{m:02}").parse().map_err(|_| bad())
}

/// An app to pick: its rule pattern, name and icon.
pub(super) struct Pick {
    pub(super) pattern: String,
    pub(super) name: String,
    pub(super) app: AppId,
}

pub(super) fn picks(d: &crate::data::Data) -> Vec<Pick> {
    let pattern = |a: &AppView| nwl_core::rules::glob_escape(&a.app.0);
    d.apps().iter().map(|a| Pick { pattern: pattern(a), name: a.name.clone(), app: a.app.clone() }).collect()
}

/// Which program: the one chosen, with "Change", or a box to search the
/// apps in (or type a name, path or pattern).
pub(super) fn app_picker(
    ui: &mut Ui,
    text: &mut String,
    hint: &str,
    picks: &[Pick],
    icons: &std::collections::HashMap<AppId, String>,
    fresh: &mut bool,
) {
    if let Some(p) = picks.iter().find(|p| p.pattern == *text) {
        end_first(ui, |ui| {
            let change = ui.button("Change");
            combo_name(&change, "Change the app", "");
            if change.clicked() {
                text.clear();
                *fresh = true;
            }
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                app_cell(ui, &p.name, &p.app.0, Some(&p.app.0), icons, false);
            });
        });
        return;
    }
    let edit = ui.add(
        egui::TextEdit::singleline(text)
            .hint_text(hint)
            .desired_width(f32::INFINITY)
            .margin(egui::Margin::symmetric(8, 5)),
    );
    text_name(&edit, "Application");
    if std::mem::take(fresh) {
        edit.request_focus();
    }
    let needle = text.trim().to_lowercase();
    let found = |p: &&Pick| {
        needle.is_empty()
            || p.name.to_lowercase().contains(&needle)
            || p.pattern.to_lowercase().contains(&needle)
    };
    let matching: Vec<&Pick> = picks.iter().filter(found).collect();
    // Enter takes the only one left.
    let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
    if let ([only], true) = (matching.as_slice(), enter) {
        *text = only.pattern.clone();
        return;
    }
    const MOST: usize = 8;
    let more = matching.len().saturating_sub(MOST);
    let mut chosen = None;
    ui.horizontal_wrapped(|ui| {
        for p in matching.into_iter().take(MOST) {
            if ui.button(&p.name).on_hover_text(&p.app.0).clicked() {
                chosen = Some(p.pattern.clone());
            }
        }
        if more > 0 {
            ui.weak(format!("and {more} more: type to find them"));
        }
    });
    if let Some(pattern) = chosen {
        *text = pattern;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn speed(text: &str, unit: usize) -> Result<Option<u64>, String> {
        Amount { kind: Kind::Speed, text: text.into(), unit }.bytes()
    }

    #[test]
    fn amounts_mean_what_they_say() {
        assert_eq!(speed("", 1), Ok(None));
        assert_eq!(speed("2", 1), Ok(Some(2_000_000)));
        assert_eq!(speed("1.5", 1), Ok(Some(1_500_000)));
        assert_eq!(speed("1,5", 1), Ok(Some(1_500_000)), "a decimal comma");
        assert_eq!(speed("10", 3), Ok(Some(1_250_000)), "bits are an eighth");
        // A unit typed along with the number counts, whatever is selected.
        assert_eq!(speed("10mbit", 1), Ok(Some(1_250_000)));
        assert_eq!(speed("500kB/s", 1), Ok(Some(500_000)));
        for wrong in ["fast", "-1", "0", "1,500", "1.2.3", "inf", "nan"] {
            assert!(speed(wrong, 1).is_err(), "{wrong}");
        }
        assert!(speed("0", 1).unwrap_err().contains("block it"));
    }

    #[test]
    fn an_amount_shown_is_exactly_the_one_stored() {
        for bytes in [1, 5, 999, 1000, 256_000, 1_234_567, 1_250_000, 2_000_000, 123_456_789_012] {
            for kind in [Kind::Speed, Kind::Data] {
                let a = Amount::of(kind, bytes);
                assert_eq!(a.bytes(), Ok(Some(bytes)), "{a:?}");
            }
        }
        assert_eq!(Amount::of(Kind::Speed, 2_000_000).text, "2");
        let a = Amount::of(Kind::Speed, 10_000_000);
        assert_eq!(a.remark(10_000_000).as_deref(), Some("= 80 Mbit/s"));
        assert!(a.remark(5_000).unwrap().contains("very slow"));
    }

    #[test]
    fn times_as_people_type_them() {
        for (text, time) in [
            ("9", "09:00"),
            ("9:30", "09:30"),
            ("0930", "09:30"),
            ("17.30", "17:30"),
            ("9pm", "21:00"),
            ("9:15 PM", "21:15"),
            ("12am", "00:00"),
            ("24:00", "24:00"),
        ] {
            assert_eq!(parse_time(text).map(|t| t.to_string()), Ok(time.to_string()), "{text}");
        }
        for wrong in ["", "25", "9:5", "13pm", "noon", "9:75", "é99"] {
            assert!(parse_time(wrong).is_err(), "{wrong}");
        }
    }
}
