//! The History and Usage tabs, and CSV export.

use super::*;

/// One app's traffic over a period.
struct AppTotal {
    app: AppId,
    name: String,
    down: u64,
    up: u64,
}

/// Apps by traffic, with each one's share; returns the app clicked.
fn totals_table(
    ui: &mut Ui,
    id: &str,
    rows: &[AppTotal],
    icons: &std::collections::HashMap<AppId, String>,
) -> Option<AppId> {
    let grand = rows.iter().map(|r| r.down + r.up).sum::<u64>().max(1);
    let w = ui.available_width();
    let (split, share) = (w >= 560.0, w >= 760.0);
    let mut pick = None;
    // Plain text, so a click anywhere on a row selects that app.
    ui.style_mut().interaction.selectable_labels = false;
    let mut t = TableBuilder::new(ui)
        .id_salt((id, split, share))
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
        t = t.column(Column::exact(170.0));
    }
    t.header(24.0, |mut h| {
        let titles = [
            (true, "APPLICATION"),
            (split, "DOWNLOAD"),
            (split, "UPLOAD"),
            (true, "TOTAL"),
            (share, "SHARE"),
        ];
        for (_, title) in titles.into_iter().filter(|(shown, _)| *shown) {
            h.col(|ui| column_title(ui, title));
        }
    })
    .body(|mut body| {
        for r in rows.iter().take(200) {
            body.row(44.0, |mut row| {
                row.col(|ui| {
                    if app_cell(ui, &r.name, &r.app.0, &r.app.0, false, None, icons, true) {
                        pick = Some(r.app.clone());
                    }
                });
                if split {
                    row.col(|ui| {
                        ui.monospace(format_bytes(r.down));
                    });
                    row.col(|ui| {
                        ui.monospace(format_bytes(r.up));
                    });
                }
                row.col(|ui| {
                    ui.label(RichText::new(format_bytes(r.down + r.up)).monospace().strong());
                });
                if share {
                    row.col(|ui| {
                        let share = (r.down + r.up) as f32 / grand as f32;
                        quota_bar(ui, 110.0, share, col_accent());
                        ui.weak(match share * 100.0 {
                            p if p < 1.0 => "<1%".to_string(),
                            p => format!("{p:.0}%"),
                        });
                    });
                }
                if row.response().clicked() {
                    pick = Some(r.app.clone());
                }
            });
        }
    });
    pick
}

impl NwlApp {
    /// Opens the History tab on one app, or on all traffic.
    pub(super) fn show_history(&mut self, app: Option<AppId>) {
        self.history_app = app;
        self.tab = Tab::History;
    }

    pub(super) fn usage_tab(&mut self, ui: &mut Ui) {
        let icons = self.icon_uris.clone();
        let ranges = [(7, "7 days", 0), (30, "30 days", 0), (90, "90 days", 0), (365, "1 year", 0)];
        if segmented(ui, &mut self.usage_days, &ranges) {
            let _ = self.poller.send(Request::Usage(self.usage_days));
        }
        ui.add_space(4.0);
        let d = lock(&self.data);
        let usage = d.usage.clone();
        drop(d);
        if usage.is_empty() {
            empty(ui, "No usage recorded yet", "Each app's daily traffic adds up here.");
            return;
        }
        // One slot per calendar day, oldest first, including days without traffic.
        let n = self.usage_days;
        let by_day: std::collections::HashMap<&str, &nwl_core::api::UsageDay> =
            usage.iter().map(|u| (u.day.as_str(), u)).collect();
        let today = chrono::Local::now().date_naive();
        let days: Vec<(String, u64, u64)> = (0..n)
            .rev()
            .map(|back| {
                let day = (today - chrono::Days::new(back as u64)).format("%Y-%m-%d").to_string();
                let (down, up) = by_day
                    .get(day.as_str())
                    .map_or((0, 0), |u| u.apps.iter().fold((0, 0), |(d, up), a| (d + a.down, up + a.up)));
                (day, down, up)
            })
            .collect();
        let labels: Vec<String> = days.iter().map(|d| d.0.clone()).collect();
        let down_bars: Vec<Bar> =
            days.iter().enumerate().map(|(i, d)| Bar::new(i as f64, d.1 as f64).width(0.7)).collect();
        let up_bars: Vec<Bar> =
            days.iter().enumerate().map(|(i, d)| Bar::new(i as f64, d.2 as f64).width(0.7)).collect();
        let down = BarChart::new("Download", down_bars).color(col_down());
        let up = BarChart::new("Upload", up_bars).color(col_up()).stack_on(&[&down]);
        graph("usage", 190.0)
            .y_grid_spacer(nice_grid(5.0))
            .y_axis_min_width(56.0)
            .y_axis_formatter(|m, _| if m.value <= 0.0 { "0".into() } else { short_bytes(m.value as u64) })
            .x_axis_formatter(move |m, _| labels.get(m.value.round() as usize).cloned().unwrap_or_default())
            .show(ui, |p| {
                p.bar_chart(down);
                p.bar_chart(up);
            });
        skip_dragged(ui.ctx());

        let mut totals: std::collections::HashMap<String, (String, u64, u64)> = Default::default();
        for day in &usage {
            for a in &day.apps {
                let e = totals.entry(a.app.0.clone()).or_insert((a.name.clone(), 0, 0));
                e.1 += a.down;
                e.2 += a.up;
            }
        }
        let mut rows: Vec<AppTotal> = totals
            .into_iter()
            .map(|(app, (name, down, up))| AppTotal { app: AppId(app), name, down, up })
            .collect();
        rows.sort_by_key(|r| std::cmp::Reverse(r.down + r.up));
        let (down, up) = rows.iter().fold((0, 0), |(d, u), r| (d + r.down, u + r.up));
        ui.horizontal_wrapped(|ui| {
            ui.strong("Total:");
            ui.label(RichText::new(format!("↓ {}", format_bytes(down))).color(ink(col_down())));
            ui.label(RichText::new(format!("↑ {}", format_bytes(up))).color(ink(col_up())));
            ui.weak("· click an app to see its history");
        });
        if let Some(app) = totals_table(ui, "usage-table", &rows, &icons) {
            self.show_history(Some(app));
        }
    }

    /// Keeps the poller fetching exactly the history view on screen, and
    /// nothing while the History tab is closed.
    pub(super) fn sync_history_query(&mut self) {
        let wanted = (self.tab == Tab::History).then(|| (self.history_range, self.history_app.clone()));
        if self.asked_history != wanted {
            self.asked_history = wanted.clone();
            let _ = self.poller.send(Request::History(wanted));
        }
    }

    pub(super) fn history_tab(&mut self, ui: &mut Ui) {
        let icons = self.icon_uris.clone();
        let (view, apps): (Option<nwl_core::api::HistoryView>, Vec<(AppId, String)>) = {
            let d = lock(&self.data);
            let mut apps: Vec<(AppId, String)> =
                d.apps().iter().map(|a| (a.app.clone(), a.name.clone())).collect();
            for a in d.history.iter().flat_map(|h| &h.apps) {
                if !apps.iter().any(|(id, _)| *id == a.app) {
                    apps.push((a.app.clone(), a.name.clone()));
                }
            }
            apps.sort_by_key(|(_, n)| n.to_lowercase());
            (d.history.clone(), apps)
        };
        ui.horizontal_wrapped(|ui| {
            let ranges = Range::ALL.map(|range| {
                let short = match range {
                    Range::Hour => "1 hour",
                    Range::Day => "24 hours",
                    Range::Week => "7 days",
                    Range::Month => "30 days",
                    Range::Quarter => "90 days",
                };
                (range, short, 0)
            });
            segmented(ui, &mut self.history_range, &ranges);
            let selected =
                self.history_app.as_ref().map_or("All traffic".to_string(), |a| a.display_name().to_string());
            egui::ComboBox::from_id_salt("history-app").selected_text(selected).width(180.0).show_ui(
                ui,
                |ui| {
                    ui.selectable_value(&mut self.history_app, None, "All traffic");
                    for (id, name) in &apps {
                        ui.selectable_value(&mut self.history_app, Some(id.clone()), name)
                            .on_hover_text(&id.0);
                    }
                },
            );
            if self.history_app.is_some() && icon_button(ui, "×", "Back to all traffic").clicked() {
                self.history_app = None;
            }
            if ui
                .button("Export CSV")
                .on_hover_text(if cfg!(target_arch = "wasm32") {
                    "Download this range as CSV"
                } else {
                    "Save this range as CSV in your Downloads folder"
                })
                .clicked()
            {
                self.export_history(ui.ctx());
            }
        });
        self.sync_history_query();
        let Some(view) = view.filter(|v| v.range == self.history_range) else {
            ui.add_space(30.0);
            ui.vertical_centered(|ui| ui.spinner());
            return;
        };
        let (up, down) = view.points.iter().fold((0, 0), |(u, d), p| (u + p.up, d + p.down));
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.strong(format!("{}:", self.history_range.label()));
            ui.label(RichText::new(format!("↓ {}", format_bytes(down))).color(ink(col_down())));
            ui.label(RichText::new(format!("↑ {}", format_bytes(up))).color(ink(col_up())));
            ui.weak(format!("· one point per {}", step_label(view.step_secs)));
        });
        let step = view.step_secs;
        let to_points = |pick: fn(&nwl_core::history::Point) -> u64| -> Vec<[f64; 2]> {
            view.points.iter().map(|p| [p.t as f64, pick(p) as f64]).collect()
        };
        graph("history", 220.0)
            .y_grid_spacer(nice_grid(5.0))
            .y_axis_min_width(56.0)
            .y_axis_formatter(|m, _| if m.value <= 0.0 { "0".into() } else { short_bytes(m.value as u64) })
            .x_axis_formatter(move |m, _| local_time_label(m.value as i64, step))
            .label_formatter(move |h| match h {
                egui_plot::HoverPosition::NearDataPoint { plot_name, position, .. } => Some(format!(
                    "{}\n{plot_name}: {}",
                    local_time_label(position.x as i64, step.min(3600)),
                    format_bytes(position.y as u64)
                )),
                _ => None,
            })
            .show(ui, |p| {
                p.line(Line::new("Download", to_points(|p| p.down)).color(col_down()).fill(0.0).width(1.6));
                p.line(Line::new("Upload", to_points(|p| p.up)).color(col_up()).fill(0.0).width(1.6));
            });
        skip_dragged(ui.ctx());
        if self.history_app.is_some() || view.apps.is_empty() {
            return;
        }
        ui.add_space(6.0);
        ui.weak("Click an app to see its own history.");
        let rows: Vec<AppTotal> = view
            .apps
            .iter()
            .map(|a| AppTotal { app: a.app.clone(), name: a.name.clone(), down: a.down, up: a.up })
            .collect();
        if let Some(app) = totals_table(ui, "history-apps", &rows, &icons) {
            self.history_app = Some(app);
        }
    }

    /// Saves the current history view as CSV in the Downloads folder (in the
    /// browser: downloads it).
    pub(super) fn export_history(&self, ctx: &egui::Context) {
        let range = serde_json::to_value(self.history_range)
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_default();
        let mut path = format!("/api/history.csv?range={range}");
        let mut name = format!("nattowok-history-{range}");
        if let Some(app) = &self.history_app {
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
