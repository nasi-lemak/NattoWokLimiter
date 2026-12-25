//! Connection and remote-host tables, and actions on a connection.

use super::*;

/// Remote hosts of one app this session, most traffic first: a bar shows
/// each one's share of the busiest.
pub(super) fn remotes_list(ui: &mut Ui, remotes: &[nwl_core::api::RemoteView]) {
    if remotes.is_empty() {
        ui.weak("No traffic to remote hosts yet.");
        return;
    }
    let max = remotes.iter().map(|r| r.up + r.down).max().unwrap_or(1).max(1);
    let p = crate::theme::current();
    for r in remotes {
        let detail = with_location(r.ip.to_string(), &r.location);
        let protos: Vec<String> = r.protocols.iter().map(|p| p.to_string()).collect();
        let ports: Vec<String> = r.ports.iter().map(u16::to_string).collect();
        let hover = format!(
            "{}\n{} {}\n{}",
            location_text(&r.location),
            protos.join("/"),
            ports.join(", "),
            plural(r.open_connections as i64, "open connection")
        );
        let row = ui.horizontal(|ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                column(ui, 92.0, |ui| {
                    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                    let amount =
                        |text: String, color| RichText::new(text).small().monospace().color(ink(color));
                    ui.label(amount(format!("↓ {}", format_bytes(r.down)), col_down()));
                    ui.label(amount(format!("↑ {}", format_bytes(r.up)), col_up()));
                });
                column(ui, ui.available_width(), |ui| {
                    let (title, below) = match r.domain.as_ref().or(r.host.as_ref()) {
                        Some(h) => (h.clone(), detail),
                        None => (r.ip.to_string(), location_text(&r.location)),
                    };
                    ui.add(egui::Label::new(RichText::new(title).strong()).truncate());
                    if !below.is_empty() {
                        ui.add(egui::Label::new(RichText::new(below).small().weak()).truncate());
                    }
                    ui.add_space(2.0);
                    quota_bar(ui, ui.available_width(), (r.up + r.down) as f32 / max as f32, p.accent);
                });
            });
        });
        row.response.on_hover_text(hover.trim());
        ui.add_space(4.0);
    }
}

/// What the user chose from a connection's menu.
pub(super) enum ConnAction {
    Close(ConnView),
    /// Block the remote address, for the connection's app or (`false`) all apps.
    BlockHost(ConnView, bool),
    /// Show the rule that decides for it.
    ShowRule(u64),
    /// Show its app's details.
    ShowApp(AppId),
}

impl NwlApp {
    pub(super) fn conn_action(&mut self, action: ConnAction) {
        match action {
            ConnAction::ShowRule(id) => self.show_rule(id),
            ConnAction::ShowApp(app) => self.show_app(app),
            ConnAction::Close(c) => {
                let what =
                    c.remote_host.clone().or(c.conn.key.remote.map(|r| r.to_string())).unwrap_or_default();
                let body = serde_json::to_value(&c.conn.key).ok();
                let done = format!("Closed the connection to {what}. The app may open it again");
                self.act("POST", "/api/connections/close", body, &done);
            }
            ConnAction::BlockHost(c, just_app) => {
                let Some(remote) = c.conn.key.remote else { return };
                let ip = remote.ip();
                // By domain when the app looked one up: it keeps working as
                // the domain's addresses change. Else by address.
                let (host, mut matcher) = match &c.domain {
                    Some(d) => (d.clone(), json!({"domains": [d]})),
                    None => {
                        let net = if ip.is_ipv4() { format!("{ip}/32") } else { format!("{ip}/128") };
                        (c.remote_host.clone().unwrap_or_else(|| ip.to_string()), json!({"remote": [net]}))
                    }
                };
                let app_name = c.name.clone().unwrap_or_else(|| "this app".into());
                let name = match (&c.app, just_app) {
                    (Some(app), true) => {
                        matcher["app"] = json!(nwl_core::rules::glob_escape(&app.0));
                        format!("Block {host} for {app_name}")
                    }
                    _ => format!("Block {host}"),
                };
                let rule = json!({"name": name, "match": matcher, "action": {"type": "block"}});
                // First, so that no earlier allow rule lets it through.
                self.act("POST", "/api/rules?index=0", Some(rule), &format!("Added: {name}"));
            }
        }
    }
}

/// What the rules do with a connection; rules shown to the user are links.
fn policy(ui: &mut Ui, c: &ConnView) -> Option<ConnAction> {
    // Built-in rules (an app on hold, a used-up quota's slowdown) have no
    // place in the Rules tab.
    let shown = |id: &u64| *id < nwl_core::rules::RESERVED_RULE_IDS;
    let (text, color, rule) = if c.blocked {
        match c.access_rule {
            Some(id) if !shown(&id) => ("on hold".to_string(), col_accent(), None),
            rule => ("blocked".to_string(), col_bad(), rule),
        }
    } else if !c.limits.is_empty() {
        match c.limits.iter().find(|id| shown(id)) {
            Some(id) => ("limited".to_string(), col_down(), Some(*id)),
            None => ("slowed: quota used up".to_string(), col_accent(), None),
        }
    } else {
        ("allowed".to_string(), crate::theme::current().weak, Some(c.access_rule.filter(shown)?))
    };
    let color = ink(color);
    match rule {
        Some(id) => {
            let link = link(ui, RichText::new(text).color(color));
            link.on_hover_text(format!("By rule #{id}: show it"))
                .clicked()
                .then_some(ConnAction::ShowRule(id))
        }
        None => {
            ui.colored_label(color, text);
            None
        }
    }
}

/// "⋯" with what can be done with a connection. Closing and blocking are
/// offered to an administrator (`admin`) only.
fn conn_menu(ui: &mut Ui, c: &ConnView, admin: bool) -> Option<ConnAction> {
    let remote = c.conn.key.remote?;
    let host = c.domain.clone().or(c.remote_host.clone()).unwrap_or_else(|| remote.ip().to_string());
    // Keyed by the connection, not the row: rows re-sort every second, and
    // an open menu must stay with its connection.
    let menu = ui.push_id(&c.conn.key, |ui| {
        let menu = ui.menu_button("⋯", |ui| {
            let mut action = None;
            let mut item = |ui: &mut Ui, label: String, chosen: ConnAction| {
                if ui.button(label).clicked() {
                    action = Some(chosen);
                    ui.close();
                }
            };
            ui.label(RichText::new(&host).strong());
            ui.separator();
            if admin {
                item(ui, "Close this connection".into(), ConnAction::Close(c.clone()));
                if c.app.is_some() {
                    let app = c.name.as_deref().unwrap_or("this app");
                    item(ui, format!("Block {host} for {app}"), ConnAction::BlockHost(c.clone(), true));
                }
                item(ui, format!("Block {host} for all apps"), ConnAction::BlockHost(c.clone(), false));
                ui.separator();
            }
            if let Some(app) = &c.app {
                item(ui, "Show the app".into(), ConnAction::ShowApp(app.clone()));
            }
            if ui.button("Copy the address").clicked() {
                ui.ctx().copy_text(remote.to_string());
                ui.close();
            }
            action
        });
        named(menu.response, &format!("More for {host}")).on_hover_text("More");
        menu.inner.flatten()
    });
    menu.inner
}

/// The host a connection goes to and, below it, its address and location.
fn conn_host(ui: &mut Ui, c: &ConnView, extra: &str) {
    let remote = c.conn.key.remote.map_or("*".into(), |r| r.to_string());
    let remote = with_location(remote, &c.location);
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        // The domain the app looked up, else the reverse-DNS name.
        match c.domain.as_ref().or(c.remote_host.as_ref()) {
            Some(h) => {
                let hover = match (&c.domain, &c.remote_host) {
                    (Some(d), Some(r)) if d != r => format!("{d}\nreverse DNS: {r}"),
                    _ => h.clone(),
                };
                ui.add(egui::Label::new(RichText::new(h).strong()).truncate()).on_hover_text(hover);
                let below = RichText::new(format!("{extra}{remote}")).monospace().small().weak();
                ui.add(egui::Label::new(below).truncate()).on_hover_text(location_text(&c.location));
            }
            None => {
                ui.add(egui::Label::new(RichText::new(remote).monospace()).truncate());
                if !extra.is_empty() {
                    ui.add(
                        egui::Label::new(RichText::new(extra.trim_end_matches(" · ")).small().weak())
                            .truncate(),
                    );
                }
            }
        }
    });
}

/// Connections as two-line rows, for where a table has no room.
pub(super) fn conn_list(ui: &mut Ui, conns: &[ConnView], with_app: bool, admin: bool) -> Option<ConnAction> {
    let mut action = None;
    for c in conns {
        ui.horizontal(|ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                action = conn_menu(ui, c, admin).or(action.take());
                column(ui, 106.0, |ui| {
                    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                    let speed =
                        |text: String, color| RichText::new(text).small().monospace().color(ink(color));
                    ui.label(speed(format!("↓ {}", rate(c.rate_down)), col_down()));
                    ui.label(speed(format!("↑ {}", rate(c.rate_up)), col_up()));
                });
                let app = if with_app { c.name.as_deref().unwrap_or("unknown") } else { "" };
                let extra = match app {
                    "" => format!("{} · ", c.conn.key.protocol),
                    app => format!("{app} · {} · ", c.conn.key.protocol),
                };
                column(ui, ui.available_width(), |ui| {
                    conn_host(ui, c, &extra);
                    action = policy(ui, c).or(action.take());
                });
            });
        });
        ui.add_space(4.0);
    }
    action
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ConnCol {
    App,
    Remote,
    Down,
    Up,
    Rtt,
}

fn sort_conns(conns: &mut [ConnView], sort: Sort<ConnCol>) {
    let Some((col, desc)) = sort else { return };
    let host = |c: &ConnView| {
        c.domain
            .clone()
            .or(c.remote_host.clone())
            .or(c.conn.key.remote.map(|r| r.to_string()))
            .unwrap_or_default()
            .to_lowercase()
    };
    conns.sort_by(|a, b| {
        let order = match col {
            ConnCol::App => {
                let name = |c: &ConnView| c.name.clone().unwrap_or_default().to_lowercase();
                name(a).cmp(&name(b))
            }
            ConnCol::Remote => host(a).cmp(&host(b)),
            ConnCol::Down => a.rate_down.cmp(&b.rate_down),
            ConnCol::Up => a.rate_up.cmp(&b.rate_up),
            ConnCol::Rtt => a.conn.rtt_us.cmp(&b.conn.rtt_us),
        };
        if desc {
            order.reverse()
        } else {
            order
        }
    });
}

/// The connections table; returns what was chosen from a row.
fn conn_table(ui: &mut Ui, conns: &[ConnView], admin: bool, sort: &mut Sort<ConnCol>) -> Option<ConnAction> {
    let mut action = None;
    let wide = ui.available_width() >= 1080.0;
    let mut t = TableBuilder::new(ui)
        .id_salt(("conns", wide))
        .striped(true)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::exact(130.0).clip(true))
        .column(Column::exact(48.0));
    if wide {
        t = t.column(Column::exact(175.0).clip(true));
    }
    t = t.column(Column::remainder().at_least(180.0).clip(true));
    if wide {
        t = t.column(Column::exact(90.0));
    }
    t.columns(Column::exact(95.0), 2)
        .column(Column::exact(70.0))
        .column(Column::exact(120.0).clip(true))
        .column(Column::exact(40.0))
        .header(26.0, |mut h| {
            h.col(|ui| {
                sort_header(ui, "APP", ConnCol::App, sort, false);
            });
            h.col(|ui| column_title(ui, "TYPE"));
            if wide {
                h.col(|ui| column_title(ui, "LOCAL"));
            }
            h.col(|ui| {
                sort_header(ui, "REMOTE", ConnCol::Remote, sort, false);
            });
            if wide {
                h.col(|ui| column_title(ui, "STATE"));
            }
            for (title, col) in
                [("DOWNLOAD", ConnCol::Down), ("UPLOAD", ConnCol::Up), ("DELAY", ConnCol::Rtt)]
            {
                h.col(|ui| {
                    sort_header(ui, title, col, sort, true);
                });
            }
            h.col(|ui| column_title(ui, "STATUS"));
            h.col(|_| {});
        })
        .body(|body| {
            // Only the visible rows are laid out: there can be a thousand.
            body.rows(38.0, conns.len(), |mut row| {
                let c = &conns[row.index()];
                row.col(|ui| {
                    let name = c.name.as_deref().unwrap_or("unknown");
                    match &c.app {
                        Some(app) => {
                            let link = egui::Label::new(name)
                                .selectable(false)
                                .truncate()
                                .sense(egui::Sense::click());
                            let link = ui.add(link);
                            link.widget_info(|| {
                                egui::WidgetInfo::labeled(egui::WidgetType::Link, true, name)
                            });
                            if link.on_hover_text("Show the app").clicked() {
                                action = Some(ConnAction::ShowApp(app.clone()));
                            }
                        }
                        None => {
                            ui.label(name);
                        }
                    }
                });
                row.col(|ui| {
                    ui.label(RichText::new(c.conn.key.protocol.to_string()).small());
                });
                if wide {
                    row.col(|ui| {
                        ui.monospace(c.conn.key.local.to_string());
                    });
                }
                row.col(|ui| {
                    // Centered like the one-line cells.
                    column(ui, ui.available_width(), |ui| conn_host(ui, c, ""));
                });
                if wide {
                    row.col(|ui| {
                        ui.label(c.conn.state.map(|s| format!("{s:?}").to_lowercase()).unwrap_or_default());
                    });
                }
                row.col(|ui| {
                    number(ui, RichText::new(rate(c.rate_down)).color(ink(col_down())));
                });
                row.col(|ui| {
                    number(ui, RichText::new(rate(c.rate_up)).color(ink(col_up())));
                });
                row.col(|ui| {
                    let delay =
                        c.conn.rtt_us.map_or("–".into(), |r| format!("{:.0} ms", r as f64 / 1000.0));
                    number(ui, delay);
                });
                row.col(|ui| action = policy(ui, c).or(action.take()));
                row.col(|ui| action = conn_menu(ui, c, admin).or(action.take()));
            });
        });
    action
}

impl NwlApp {
    pub(super) fn connections_tab(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            let w = ui.available_width() - 150.0;
            let hint = "Search by app, host, address, port…";
            search(ui, &mut self.conn_filter, hint, w, &mut self.focus_search);
            checkbox(ui, &mut self.show_listening, "Show listening")
                .on_hover_text("Also show programs waiting for others to connect to them");
        });
        ui.add_space(4.0);
        const MOST: usize = 1000;
        let d = lock(&self.data);
        let f = self.conn_filter.trim().to_lowercase();
        let any = d.connections.iter().any(|c| c.conn.key.remote.is_some());
        let mut conns: Vec<ConnView> = d
            .connections
            .iter()
            .filter(|c| self.show_listening || c.conn.key.remote.is_some())
            .filter(|c| {
                f.is_empty()
                    || [
                        c.name.clone().unwrap_or_default(),
                        c.app.as_ref().map(|a| a.0.clone()).unwrap_or_default(),
                        c.conn.key.local.to_string(),
                        c.conn.key.remote.map(|r| r.to_string()).unwrap_or_default(),
                        c.remote_host.clone().unwrap_or_default(),
                        c.domain.clone().unwrap_or_default(),
                        c.conn.key.protocol.to_string(),
                    ]
                    .iter()
                    .any(|v| v.to_lowercase().contains(&f))
            })
            .cloned()
            .collect();
        let admin = d.is_admin();
        drop(d);
        if self.freeze_conns {
            let place: std::collections::HashMap<_, _> =
                self.conn_order.iter().enumerate().map(|(i, k)| (k, i)).collect();
            conns.sort_by_key(|c| place.get(&c.conn.key).copied().unwrap_or(usize::MAX));
        } else {
            sort_conns(&mut conns, self.conn_sort);
        }
        self.conn_order = conns.iter().map(|c| c.conn.key.clone()).collect();
        if conns.is_empty() {
            if any && !f.is_empty() {
                empty(
                    ui,
                    "No connection matches",
                    "Try part of an app's name, a host, an address or a port.",
                );
            } else {
                empty(ui, "No connections right now", "They appear here as apps open them.");
            }
            return;
        }
        if conns.len() > MOST {
            ui.weak(format!("Showing {MOST} of {}: search to narrow them down.", conns.len()));
            conns.truncate(MOST);
        }
        let mut sort = self.conn_sort;
        let shown = ui.scope(|ui| {
            if ui.available_width() < 860.0 {
                let scroll = egui::ScrollArea::vertical().id_salt("conn-list").auto_shrink([false, false]);
                scroll.show(ui, |ui| conn_list(ui, &conns, true, admin)).inner
            } else {
                conn_table(ui, &conns, admin, &mut sort)
            }
        });
        self.freeze_conns = ui.rect_contains_pointer(shown.response.rect) || ui.ctx().any_popup_open();
        if sort != self.conn_sort {
            self.conn_sort = sort;
            self.freeze_conns = false;
        }
        if let Some(action) = shown.inner {
            self.conn_action(action);
        }
    }
}
