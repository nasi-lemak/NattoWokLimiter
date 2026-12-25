//! The Events tab: what happened, newest first, by day.

use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum EventFilter {
    All,
    Attention,
    Apps,
    Rules,
}

/// What an event is about: where "Show" leads.
enum Subject {
    App(AppId),
    Rule(u64),
    Nothing,
}

/// How an event reads.
struct Line {
    text: String,
    /// The group it is filtered under besides `Attention`.
    group: EventFilter,
    /// `Some`: worth noticing (its color); marked with a symbol too, so it
    /// doesn't depend on seeing colors.
    mark: Option<(&'static str, Color32)>,
    subject: Subject,
}

/// Counted on the tab: not the changes made to the rules, by hand.
pub(super) fn is_news(kind: &EventKind) -> bool {
    use EventKind::*;
    !matches!(
        kind,
        RuleAdded { .. } | RuleChanged { .. } | RuleRemoved { .. } | Paused | Resumed | Imported { .. }
    )
}

fn describe(kind: &EventKind) -> Line {
    use EventFilter::{All, Apps, Rules};
    let app = |app: &AppId| Subject::App(app.clone());
    let (warn, bad, good) = (("⚠", col_accent()), ("⚠", col_bad()), ("✔", col_ok()));
    let named = |rule: &u64, name: &str| {
        if name.is_empty() {
            format!("Rule #{rule}")
        } else {
            format!("\u{201c}{name}\u{201d}")
        }
    };
    let (text, group, mark, subject) = match kind {
        EventKind::NewApp { app: id, name } => {
            (format!("{name} used the network for the first time"), Apps, None, app(id))
        }
        EventKind::ProgramChanged { name, app: id } => {
            (format!("{name}'s program changed: updated or replaced"), Apps, Some(warn), app(id))
        }
        EventKind::AskNewApp { name, app: id } => {
            (format!("{name} wanted to use the network; held until answered"), Apps, Some(warn), app(id))
        }
        EventKind::TrafficSpike { app: id, .. } => {
            let (title, body) = crate::notify::text(kind).unwrap_or_default();
            (format!("{title}. {body}"), Apps, Some(warn), app(id))
        }
        EventKind::QuotaWarning { rule, name, percent } => {
            let text = format!("{} has used {percent}% of its quota", named(rule, name));
            (text, Rules, Some(warn), Subject::Rule(*rule))
        }
        EventKind::QuotaExhausted { rule, name, slowed_to } => {
            let then = match slowed_to {
                Some(rate) => format!("slowed to {rate}"),
                None => "blocked".into(),
            };
            let text = format!("{}: quota used up, {then} until it starts over", named(rule, name));
            (text, Rules, Some(bad), Subject::Rule(*rule))
        }
        EventKind::RuleAdded { rule, name } => {
            (format!("{} added", named(rule, name)), Rules, None, Subject::Rule(*rule))
        }
        EventKind::RuleChanged { rule, name } => {
            (format!("{} changed", named(rule, name)), Rules, None, Subject::Rule(*rule))
        }
        EventKind::RuleRemoved { rule, name } => {
            (format!("{} removed", named(rule, name)), Rules, None, Subject::Rule(*rule))
        }
        EventKind::RuleExpired { rule, name } => {
            (format!("{} ran out and was removed", named(rule, name)), Rules, None, Subject::Rule(*rule))
        }
        EventKind::RuleReverted { rule, name } => {
            let text = format!("The change to {} wasn't confirmed and was undone", named(rule, name));
            (text, Rules, Some(warn), Subject::Rule(*rule))
        }
        EventKind::EnforcementError { message } => {
            (format!("Rules couldn't be applied: {message}"), All, Some(bad), Subject::Nothing)
        }
        EventKind::EnforcementRecovered => {
            ("Rules are applied again".into(), All, Some(good), Subject::Nothing)
        }
        EventKind::Paused => ("All rules paused".into(), Rules, Some(warn), Subject::Nothing),
        EventKind::Resumed => ("All rules resumed".into(), Rules, Some(good), Subject::Nothing),
        EventKind::Imported { rules, replaced } => {
            let n = plural(*rules as i64, "rule");
            let text = if *replaced {
                format!("Rules restored from a backup: {n}")
            } else {
                format!("{n} added from a backup")
            };
            (text, Rules, None, Subject::Nothing)
        }
        EventKind::NetworkChanged { name, metered, rules } => {
            let kind = if *metered { "a metered" } else { "an unmetered" };
            let name = name.as_deref().map_or(String::new(), |n| format!(" {n}"));
            let n = plural(*rules as i64, "network rule");
            (
                format!("Now on {kind} network{name}: {n} in effect"),
                All,
                metered.then_some(warn),
                Subject::Nothing,
            )
        }
    };
    Line { text, group, mark, subject }
}

/// "Today", "Yesterday" or the date.
fn day_label(day: chrono::NaiveDate, today: chrono::NaiveDate) -> String {
    match (today - day).num_days() {
        0 => "Today".into(),
        1 => "Yesterday".into(),
        _ => day.format("%A, %-d %B %Y").to_string(),
    }
}

impl NwlApp {
    pub(super) fn events_tab(&mut self, ui: &mut Ui) {
        ui.horizontal_wrapped(|ui| {
            segmented(
                ui,
                &mut self.event_filter,
                &[
                    (EventFilter::All, "All", 0),
                    (EventFilter::Attention, "Needs attention", 0),
                    (EventFilter::Apps, "Apps", 0),
                    (EventFilter::Rules, "Rules", 0),
                ],
            );
            let w = ui.available_width().min(360.0);
            search(ui, &mut self.event_search, "Search events…", w, &mut self.focus_search);
        });
        ui.add_space(6.0);
        let (events, apps, rules) = {
            let d = lock(&self.data);
            let apps: std::collections::HashSet<AppId> = d.apps().iter().map(|a| a.app.clone()).collect();
            let rules: std::collections::HashSet<u64> = d.rules.iter().map(|r| r.id).collect();
            (d.events.clone(), apps, rules)
        };
        if events.is_empty() {
            empty(ui, "Nothing has happened yet", "New apps, rule changes and problems are listed here.");
            return;
        }
        let needle = self.event_search.trim().to_lowercase();
        let lines: Vec<(i64, Line)> = events
            .iter()
            .map(|e| (e.time, describe(&e.kind)))
            .filter(|(_, l)| match self.event_filter {
                EventFilter::All => true,
                EventFilter::Attention => l.mark.is_some_and(|(symbol, _)| symbol == "⚠"),
                group => l.group == group,
            })
            .filter(|(_, l)| needle.is_empty() || l.text.to_lowercase().contains(&needle))
            .collect();
        if lines.is_empty() {
            empty(ui, "No events here", "Nothing matches this filter.");
            return;
        }
        let today = chrono::Local::now().date_naive();
        let mut day = None;
        let mut show = None;
        egui::ScrollArea::vertical().id_salt("events").auto_shrink([false, false]).show(ui, |ui| {
            for (time, line) in lines {
                let on = chrono::DateTime::from_timestamp_millis(time)
                    .map(|t| t.with_timezone(&chrono::Local).date_naive());
                if let Some(on) = on.filter(|on| day != Some(*on)) {
                    ui.add_space(if day.is_some() { 12.0 } else { 0.0 });
                    ui.label(RichText::new(day_label(on, today)).strong());
                    ui.separator();
                    day = Some(on);
                }
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        // Only where there is still something to show.
                        let there = match &line.subject {
                            Subject::App(id) => apps.contains(id),
                            Subject::Rule(id) => rules.contains(id),
                            Subject::Nothing => false,
                        };
                        if there && ui.small_button("Show").clicked() {
                            show = Some(line.subject);
                        }
                        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            ui.label(RichText::new(local_time(time)).monospace().small().weak());
                            let (symbol, color) = line.mark.unwrap_or(("•", crate::theme::current().weak));
                            ui.add_sized(
                                [16.0, 18.0],
                                egui::Label::new(RichText::new(symbol).color(ink(color))),
                            );
                            ui.add(egui::Label::new(line.text).wrap());
                        });
                    });
                });
            }
        });
        match show {
            Some(Subject::App(id)) => self.show_app(id),
            Some(Subject::Rule(id)) => self.show_rule(id),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_read_naturally() {
        let day = |d| chrono::NaiveDate::from_ymd_opt(2026, 3, d).unwrap();
        assert_eq!(day_label(day(9), day(9)), "Today");
        assert_eq!(day_label(day(8), day(9)), "Yesterday");
        assert_eq!(day_label(day(2), day(9)), "Monday, 2 March 2026");
    }

    #[test]
    fn events_say_what_they_are_about() {
        let line =
            describe(&EventKind::QuotaExhausted { rule: 3, name: "Cap steam".into(), slowed_to: None });
        assert_eq!(line.text, "\u{201c}Cap steam\u{201d}: quota used up, blocked until it starts over");
        assert!(matches!(line.subject, Subject::Rule(3)) && line.mark.is_some());
    }
}
