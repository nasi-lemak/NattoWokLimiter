//! The Usage tab: how much, by which app, over the last hour to the last
//! year; and CSV export.

use super::*;
use crate::status;

/// The time looked at. Up to a week as a curve, longer as daily bars.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Span {
    Hour,
    Day,
    Week,
    Month,
    Quarter,
    Year,
}

impl Span {
    const ALL: [Span; 6] = [Span::Hour, Span::Day, Span::Week, Span::Month, Span::Quarter, Span::Year];

    fn label(self) -> &'static str {
        match self {
            Span::Hour => "1 hour",
            Span::Day => "24 hours",
            Span::Week => "7 days",
            Span::Month => "30 days",
            Span::Quarter => "90 days",
            Span::Year => "1 year",
        }
    }

    fn short(self) -> &'static str {
        match self {
            Span::Hour => "1 h",
            Span::Day => "24 h",
            Span::Week => "7 d",
            Span::Month => "30 d",
            Span::Quarter => "90 d",
            Span::Year => "1 y",
        }
    }

    /// The traffic history that shows it, for the short ones.
    pub(super) fn range(self) -> Option<Range> {
        match self {
            Span::Hour => Some(Range::Hour),
            Span::Day => Some(Range::Day),
            Span::Week => Some(Range::Week),
            _ => None,
        }
    }

    pub(super) fn days(self) -> usize {
        match self {
            Span::Hour | Span::Day => 1,
            Span::Week => 7,
            Span::Month => 30,
            Span::Quarter => 90,
            Span::Year => 365,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum UsageCol {
    Name,
    Down,
    Up,
    Total,
}

/// One app's traffic over the time looked at.
struct AppTotal {
    app: AppId,
    name: String,
    down: u64,
    up: u64,
}

fn sort_totals(rows: &mut [AppTotal], sort: Sort<UsageCol>) {
    let (col, desc) = sort.unwrap_or((UsageCol::Total, true));
    rows.sort_by(|a, b| {
        let order = match col {
            UsageCol::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
            UsageCol::Down => a.down.cmp(&b.down),
            UsageCol::Up => a.up.cmp(&b.up),
            UsageCol::Total => (a.down + a.up).cmp(&(b.down + b.up)),
        };
        if desc {
            order.reverse()
        } else {
            order
        }
    });
}

/// Apps by traffic, with each one's share; returns the app clicked.
fn totals_table(
    ui: &mut Ui,
    rows: &[AppTotal],
    grand: u64,
    icons: &std::collections::HashMap<AppId, String>,
    sort: &mut Sort<UsageCol>,
) -> Option<AppId> {
    let w = ui.available_width();
    let (split, share) = (w >= 520.0, w >= 680.0);
    let mut pick = None;
    let twins = twins(rows.iter().map(|r| r.name.as_str()));
    // Plain text, so a click anywhere on a row selects that app.
    ui.style_mut().interaction.selectable_labels = false;
    let mut t = TableBuilder::new(ui)
        .id_salt(("usage-apps", split, share))
        .striped(true)
        .vscroll(false)
        // Not a stop for Tab: the name in it is.
        .sense(egui::Sense::CLICK)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::remainder().at_least(140.0).clip(true));
    if split {
        t = t.columns(Column::exact(100.0), 2);
    }
    t = t.column(Column::exact(100.0));
    if share {
        t = t.column(Column::exact(160.0));
    }
    t.header(24.0, |mut h| {
        for (shown, title, col) in [
            (true, "APPLICATION", UsageCol::Name),
            (split, "DOWNLOADED", UsageCol::Down),
            (split, "UPLOADED", UsageCol::Up),
            (true, "TOTAL", UsageCol::Total),
        ] {
            if shown {
                h.col(|ui| {
                    sort_header(ui, title, col, sort, col != UsageCol::Name);
                });
            }
        }
        if share {
            h.col(|ui| column_title(ui, "SHARE"));
        }
    })
    .body(|mut body| {
        for r in rows.iter().take(200) {
            body.row(36.0, |mut row| {
                row.col(|ui| {
                    let below = twins.contains(&r.name).then_some(r.app.0.as_str());
                    if app_cell(ui, &r.name, &r.app.0, below, icons, true) {
                        pick = Some(r.app.clone());
                    }
                });
                if split {
                    row.col(|ui| number(ui, format_bytes(r.down)));
                    row.col(|ui| number(ui, format_bytes(r.up)));
                }
                row.col(|ui| number(ui, RichText::new(format_bytes(r.down + r.up)).strong()));
                if share {
                    row.col(|ui| {
                        ui.add_space(8.0);
                        let share = (r.down + r.up) as f32 / grand.max(1) as f32;
                        quota_bar(ui, 90.0, share, col_accent());
                        ui.weak(match share * 100.0 {
                            p if p < 1.0 => "<1%".to_string(),
                            p => format!("{p:.0}%"),
                        });
                    });
                }
                if row.response().on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                    pick = Some(r.app.clone());
                }
            });
        }
    });
    pick
}

/// What the graph and the table show.
struct UsageView {
    graph: Graph,
    rows: Vec<AppTotal>,
}

enum Graph {
    /// Points of `step` seconds.
    Curve(Vec<nwl_core::history::Point>, i64),
    /// `(day, download, upload)`, oldest first.
    Days(Vec<(chrono::NaiveDate, u64, u64)>),
}

impl UsageView {
    /// `None` while it is still being fetched.
    fn of(d: &crate::data::Data, span: Span, app: Option<&AppId>) -> Option<Self> {
        if let Some(range) = span.range() {
            let h = d.history.as_ref().filter(|h| h.range == range)?;
            let row = |a: &nwl_core::api::UsageEntry| AppTotal {
                app: a.app.clone(),
                name: a.name.clone(),
                down: a.down,
                up: a.up,
            };
            let rows = h.apps.iter().map(row).collect();
            return Some(UsageView { graph: Graph::Curve(h.points.clone(), h.step_secs), rows });
        }
        if d.usage_got < span.days() {
            return None;
        }
        let today = chrono::Local::now().date_naive();
        let first = today - chrono::Days::new(span.days() as u64 - 1);
        // One slot per calendar day, including days without traffic.
        let mut days: Vec<(chrono::NaiveDate, u64, u64)> =
            first.iter_days().take(span.days()).map(|day| (day, 0, 0)).collect();
        let mut totals: std::collections::HashMap<&AppId, AppTotal> = Default::default();
        for day in &d.usage {
            let Ok(date) = day.day.parse::<chrono::NaiveDate>() else { continue };
            let Ok(slot) = usize::try_from((date - first).num_days()) else { continue };
            let Some(slot) = days.get_mut(slot) else { continue };
            for a in &day.apps {
                let t = totals.entry(&a.app).or_insert_with(|| AppTotal {
                    app: a.app.clone(),
                    name: a.name.clone(),
                    down: 0,
                    up: 0,
                });
                t.down += a.down;
                t.up += a.up;
                if app.is_none_or(|app| *app == a.app) {
                    slot.1 += a.down;
                    slot.2 += a.up;
                }
            }
        }
        Some(UsageView { graph: Graph::Days(days), rows: totals.into_values().collect() })
    }

    /// When the first traffic in it was, if that is well after its start:
    /// before the service was installed isn't the same as no traffic.
    fn since(&self) -> Option<(usize, String)> {
        match &self.graph {
            Graph::Curve(points, step) => {
                let at = points.iter().position(|p| p.down + p.up > 0).filter(|at| *at > 1)?;
                let t = chrono::DateTime::from_timestamp(points[at].t, 0)?.with_timezone(&chrono::Local);
                let format = if *step < 3600 { "%a %H:%M" } else { "%a %-d %b, %H:%M" };
                Some((at, t.format(format).to_string()))
            }
            Graph::Days(days) => {
                let at = days.iter().position(|d| d.1 + d.2 > 0).filter(|at| *at > 0)?;
                Some((at, days[at].0.format("%-d %b %Y").to_string()))
            }
        }
    }

    fn sums(&self) -> (u64, u64) {
        match &self.graph {
            Graph::Curve(points, _) => points.iter().fold((0, 0), |(d, u), p| (d + p.down, u + p.up)),
            Graph::Days(days) => days.iter().fold((0, 0), |(d, u), day| (d + day.1, u + day.2)),
        }
    }
}

/// Grid lines at local clock times (or midnights) that suit `span` seconds.
fn time_grid(span: i64) -> impl Fn(egui_plot::GridInput) -> Vec<egui_plot::GridMark> {
    let step = match span {
        s if s <= 3600 => 600,
        s if s <= 86_400 => 4 * 3600,
        _ => 86_400,
    };
    move |input| {
        let (low, high) = (input.bounds.0 as i64, input.bounds.1 as i64);
        let zone = |t: i64| {
            use chrono::Offset;
            let t = chrono::DateTime::from_timestamp(t, 0).unwrap_or_default();
            i64::from(t.with_timezone(&chrono::Local).offset().fix().local_minus_utc())
        };
        let mut t = low + (step - (low + zone(low)).rem_euclid(step)) % step;
        let mut marks = Vec::new();
        while t <= high && marks.len() < 40 {
            marks.push(egui_plot::GridMark { value: t as f64, step_size: step as f64 });
            t += step;
        }
        marks
    }
}

fn local(t: i64, format: &str) -> String {
    let t = chrono::DateTime::from_timestamp(t, 0).unwrap_or_default();
    t.with_timezone(&chrono::Local).format(format).to_string()
}

/// `first`: where the line starts, just before anything was recorded.
fn curve(ui: &mut Ui, points: &[nwl_core::history::Point], step: i64, first: usize) {
    let line = |pick: fn(&nwl_core::history::Point) -> u64| -> Vec<[f64; 2]> {
        points[first..].iter().map(|p| [p.t as f64, pick(p) as f64]).collect()
    };
    let span = points.last().zip(points.first()).map_or(3600, |(b, a)| b.t - a.t);
    let at = points.to_vec();
    let (start, end) = (points.first().map_or(0, |p| p.t), points.last().map_or(0, |p| p.t));
    graph("usage-curve", 190.0)
        .include_x(start as f64)
        .include_x(end as f64)
        .y_grid_spacer(nice_grid(4.0))
        .y_axis_min_width(56.0)
        .y_axis_formatter(|m, _| if m.value <= 0.0 { "0".into() } else { short_bytes(m.value as u64) })
        .x_grid_spacer(time_grid(span))
        .x_axis_formatter(move |m, _| local(m.value as i64, if span > 86_400 { "%a %-d" } else { "%H:%M" }))
        .label_formatter(move |h| {
            let x = hover_x(h);
            let p = at[first..].iter().min_by_key(|p| (p.t - x as i64).abs())?;
            if (p.t - x as i64).abs() > step {
                return None;
            }
            let format = if step < 3600 { "%H:%M" } else { "%a %-d %b, %H:%M" };
            Some(format!(
                "{} · {}\n↓ {}\n↑ {}",
                local(p.t, format),
                step_label(step),
                format_bytes(p.down),
                format_bytes(p.up)
            ))
        })
        .show(ui, |p| {
            p.line(download_line(line(|p| p.down)));
            p.line(upload_line(line(|p| p.up)));
        });
}

fn day_bars(ui: &mut Ui, days: &[(chrono::NaiveDate, u64, u64)]) {
    let bars = |pick: fn(&(chrono::NaiveDate, u64, u64)) -> u64| -> Vec<Bar> {
        days.iter().enumerate().map(|(i, d)| Bar::new(i as f64, pick(d) as f64).width(0.75)).collect()
    };
    let down = BarChart::new("Download", bars(|d| d.1)).color(col_down()).allow_hover(false);
    let up = BarChart::new("Upload", bars(|d| d.2)).color(col_up()).allow_hover(false).stack_on(&[&down]);
    let (labels, hover) = (days.to_vec(), days.to_vec());
    let every = (days.len() / 7).max(1);
    graph("usage-days", 190.0)
        .y_grid_spacer(nice_grid(4.0))
        .y_axis_min_width(56.0)
        .y_axis_formatter(|m, _| if m.value <= 0.0 { "0".into() } else { short_bytes(m.value as u64) })
        .x_grid_spacer(move |_| {
            // Counted back from today.
            let marks = (0..labels.len()).rev().step_by(every);
            marks.map(|i| egui_plot::GridMark { value: i as f64, step_size: every as f64 }).collect()
        })
        .x_axis_formatter({
            let days = days.to_vec();
            move |m, _| {
                let day = days.get(m.value.round().max(0.0) as usize);
                day.map(|d| d.0.format("%-d %b").to_string()).unwrap_or_default()
            }
        })
        .label_formatter(move |h| {
            let (day, down, up) = hover.get(hover_x(h).round().max(0.0) as usize)?;
            Some(format!(
                "{}\n↓ {}\n↑ {}",
                day.format("%a %-d %b %Y"),
                format_bytes(*down),
                format_bytes(*up)
            ))
        })
        .show(ui, |p| {
            p.bar_chart(down);
            p.bar_chart(up);
        });
}

impl NwlApp {
    /// Opens the Usage tab on one app, or on all traffic.
    pub(super) fn show_history(&mut self, app: Option<AppId>) {
        self.usage_app = app;
        self.tab = Tab::Usage;
    }

    /// Keeps the poller fetching exactly what is on screen, and nothing
    /// while the Usage tab is closed.
    pub(super) fn sync_history_query(&mut self) {
        let range = self.span.range().filter(|_| self.tab == Tab::Usage);
        let wanted = range.map(|range| (range, self.usage_app.clone()));
        if self.asked_history != wanted {
            self.asked_history = wanted.clone();
            let _ = self.poller.send(Request::History(wanted));
        }
        let days = if self.tab == Tab::Usage && range.is_none() { self.span.days() } else { 0 };
        if self.asked_days != days {
            self.asked_days = days;
            let _ = self.poller.send(Request::Usage(days));
        }
    }

    pub(super) fn usage_tab(&mut self, ui: &mut Ui) {
        let icons = self.icon_uris.clone();
        ui.horizontal_wrapped(|ui| {
            let narrow = ui.available_width() < 480.0;
            segmented(
                ui,
                &mut self.span,
                &Span::ALL.map(|s| (s, if narrow { s.short() } else { s.label() }, 0)),
            );
            let hint = if cfg!(target_arch = "wasm32") {
                "Download this as a spreadsheet (CSV)"
            } else {
                "Save this as a spreadsheet (CSV) in your Downloads folder"
            };
            if ui.button("Export…").on_hover_text(hint).clicked() {
                self.export_history(ui.ctx());
            }
        });
        self.sync_history_query();
        // The app looked at, and the way back.
        if let Some(app) = self.usage_app.clone() {
            let d = lock(&self.data);
            let live = d.apps().iter().find(|a| a.app == app);
            let name = live.map_or(app.display_name().to_string(), |a| a.name.clone());
            let quota = live.and_then(|a| status::app_status(&d, a).quota);
            let there = live.is_some();
            drop(d);
            ui.horizontal_wrapped(|ui| {
                if ui.button("← All apps").clicked() {
                    self.usage_app = None;
                }
                app_cell(ui, &name, &app.0, None, &icons, false);
                if there && link(ui, "Limits, rules and connections").clicked() {
                    self.show_app(app.clone());
                }
            });
            if let Some(q) = quota {
                quota_line(ui, &q);
            }
        }
        ui.add_space(4.0);
        let view = UsageView::of(&lock(&self.data), self.span, self.usage_app.as_ref());
        let Some(mut view) = view else {
            ui.add_space(30.0);
            ui.vertical_centered(|ui| ui.spinner());
            return;
        };
        let (down, up) = view.sums();
        let since = view.since();
        if down + up == 0 {
            let hint = "What each app downloads and uploads is counted while the service runs.";
            empty(ui, "Nothing in this time", hint);
        } else {
            // The figures are the legend too.
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!("↓ {} downloaded", format_bytes(down)))
                        .color(ink(col_down()))
                        .strong(),
                );
                ui.label(
                    RichText::new(format!("↑ {} uploaded", format_bytes(up))).color(ink(col_up())).strong(),
                );
                ui.weak(match &view.graph {
                    Graph::Curve(_, step) => {
                        format!("· data per {}", step_label(*step).trim_start_matches("1 "))
                    }
                    Graph::Days(_) => "· data per day".into(),
                });
                if let Some((_, since)) = &since {
                    ui.weak(format!("· nothing recorded before {since}"));
                }
            });
            match &view.graph {
                Graph::Curve(points, step) => curve(ui, points, *step, since.map_or(0, |s| s.0 - 1)),
                Graph::Days(days) => day_bars(ui, days),
            }
            skip_dragged(ui.ctx());
        }
        if self.usage_app.is_some() || view.rows.is_empty() {
            return;
        }
        ui.add_space(8.0);
        let grand = view.rows.iter().map(|r| r.down + r.up).sum();
        let needle = self.usage_filter.trim().to_lowercase();
        let width = ui.available_width().min(360.0);
        search(ui, &mut self.usage_filter, "Search applications…", width, &mut self.focus_search);
        view.rows.retain(|r| {
            needle.is_empty()
                || r.name.to_lowercase().contains(&needle)
                || r.app.0.to_lowercase().contains(&needle)
        });
        if view.rows.is_empty() {
            ui.weak("No application matches.");
            return;
        }
        sort_totals(&mut view.rows, self.usage_sort);
        if let Some(app) = totals_table(ui, &view.rows, grand, &icons, &mut self.usage_sort) {
            self.usage_app = Some(app);
        }
    }

    /// Saves the current history view as CSV in the Downloads folder (in the
    /// browser: downloads it).
    pub(super) fn export_history(&self, ctx: &egui::Context) {
        let mut path = match self.span.range() {
            Some(range) => {
                let range = serde_json::to_value(range).ok().and_then(|v| v.as_str().map(String::from));
                format!("/api/history.csv?range={}", range.unwrap_or_default())
            }
            None => format!("/api/usage.csv?days={}", self.span.days()),
        };
        let mut name = format!("nattowok-usage-{}", self.span.label().replace(' ', "-"));
        if let Some(app) = &self.usage_app {
            path += &format!("&app={}", crate::client::encode(&app.0));
            name += &format!(
                "-{}",
                app.display_name().replace(|c: char| !c.is_ascii_alphanumeric() && c != '-', "_")
            );
        }
        #[cfg(target_arch = "wasm32")]
        {
            // The daemon names the file and marks it as a download.
            let _ = name;
            ctx.open_url(egui::OpenUrl::same_tab(format!("{}{path}", self.client.base())));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = ctx;
            let result = self.client.get_text(&path).and_then(|csv| {
                let dir = downloads_dir();
                let file = dir.join(format!("{name}.csv"));
                std::fs::write(&file, csv).map_err(|e| format!("saving {}: {e}", file.display()))?;
                Ok(file)
            });
            lock(&self.data).toast = Some(match result {
                Ok(file) => (format!("Saved {}", file.display()), true, Instant::now()),
                Err(e) => (e, false, Instant::now()),
            });
        }
    }
}
