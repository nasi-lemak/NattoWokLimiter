//! The window driven as a user would: clicks by the names a screen reader
//! says, and keys. The daemon is a channel that records what was asked of it.

use super::*;
use crate::data::Data;
use eframe::egui::{accesskit, Key, Vec2};
use egui_kittest::kittest::{NodeT, Queryable};
use egui_kittest::Harness;
use nwl_core::api::{Role, SessionInfo};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};

struct Window {
    harness: Harness<'static, NwlApp>,
    asked: Receiver<Request>,
}

fn app(name: &str, down: u64, total: u64) -> Value {
    json!({"app": format!("/usr/bin/{name}"), "name": name, "pids": [10], "connections": 1,
           "rate_up": 0, "rate_down": down, "total_up": 0, "total_down": total,
           "rules": [], "block_rule": null, "limit_rule": null, "blocked": false})
}

fn sample() -> Data {
    let overview = json!({
        "mono_ms": 1, "last_event": 0,
        "system": {"rate_up": 5, "rate_down": 3_000_000, "total_up": 10, "total_down": 20},
        "apps": [app("steam", 2_000_000, 10), app("firefox", 1_000_000, 900), app("curl", 0, 50)],
        "quotas": [],
        "status": {"monitor": "m", "enforcer": "e", "enforcing": true, "warnings": [], "error": null},
    });
    let mut d = Data::default();
    d.connected = true;
    d.overview = Some(serde_json::from_value(overview).expect("the overview's JSON"));
    d.settings = Some(serde_json::from_str("{}").unwrap());
    d.session = Some(SessionInfo { role: Role::Admin, user: "root".into(), uid: Some(0) });
    d
}

/// Like `sample`, with rules, connections and hosts.
fn busy() -> Data {
    let mut d = sample();
    d.rules = vec![
        rule(json!({"id": 1, "name": "Block ads everywhere", "action": {"type": "block"}})),
        rule(json!({"id": 2, "name": "", "match": {"app": "/usr/bin/steam"},
                    "action": {"type": "limit", "download": "2MB/s", "upload": "500kB/s"}})),
    ];
    d.overview.as_mut().unwrap().apps[0].rules = vec![2];
    let key =
        json!({"protocol": "tcp", "local": "192.168.1.23:40000", "remote": "203.0.113.7:443", "cookie": 1});
    let conn = json!({"key": key, "state": "established",
        "app": "/usr/bin/steam", "name": "steam", "remote_host": "a-rather-long-name.cdn.example.com",
        "rate_up": 1000, "rate_down": 2_000_000, "blocked": false, "access_rule": null, "limits": [2]});
    d.connections = vec![serde_json::from_value(conn).expect("the connection's JSON")];
    d.remotes_app = Some(AppId("/usr/bin/steam".into()));
    d.remotes = vec![serde_json::from_value(
        json!({"ip": "203.0.113.7", "host": "a-rather-long-name.cdn.example.com",
        "up": 1, "down": 2, "protocols": ["tcp"], "ports": [443], "open_connections": 1, "idle_secs": 0}),
    )
    .expect("the host's JSON")];
    d
}

fn window(size: [f32; 2], data: Data) -> Window {
    let data: Shared = Arc::new(Mutex::new(data));
    let (tx, asked) = channel();
    let app = NwlApp::with_tray(Client::new("http://127.0.0.1:1"), data, tx, None, false);
    let mut harness = Harness::builder()
        .with_size(Vec2::from(size))
        .build_ui_state(|ui, app: &mut NwlApp| app.show(ui), app);
    harness.run_steps(3);
    Window { harness, asked }
}

impl Window {
    /// Clicks the control with this name (not a plain text that reads the same).
    fn click(&mut self, name: &str) {
        let label = |n: &egui_kittest::Node<'_>| n.accesskit_node().role() == accesskit::Role::Label;
        let node = self.harness.get_all_by_label(name).find(|n| !label(n));
        node.unwrap_or_else(|| panic!("no control named {name}")).click();
        self.harness.run_steps(3);
    }

    fn press(&mut self, key: Key) {
        self.harness.key_press(key);
        self.harness.run_steps(3);
    }

    fn type_text(&mut self, text: &str) {
        self.harness.event(egui::Event::Text(text.into()));
        self.harness.run_steps(3);
    }

    fn shows(&self, name: &str) -> bool {
        self.harness.query_all_by_label_contains(name).next().is_some()
    }

    fn state(&mut self) -> &mut NwlApp {
        self.harness.state_mut()
    }

    /// The API calls made since last asked.
    fn calls(&self) -> Vec<Call> {
        self.asked.try_iter().filter_map(|r| if let Request::Call(c) = r { Some(c) } else { None }).collect()
    }
}

fn rule(json: Value) -> Rule {
    serde_json::from_value(json).unwrap()
}

#[test]
fn an_apps_details_open_beside_the_list_and_close_with_esc() {
    let mut w = window([1180.0, 820.0], sample());
    w.click("firefox");
    assert!(w.shows("Talks to") && w.shows("Open connections"));
    assert!(w.shows("steam"), "the list stays");
    w.press(Key::Escape);
    assert!(!w.shows("Talks to"));
}

#[test]
fn in_a_narrow_window_the_details_replace_the_list() {
    let mut w = window([420.0, 800.0], sample());
    w.click("firefox");
    assert!(w.shows("Talks to") && !w.shows("steam"));
    w.click("← All applications");
    assert!(w.shows("steam") && !w.shows("Talks to"));
}

#[test]
fn keys_open_tabs_search_and_the_rule_form() {
    let mut w = window([1180.0, 820.0], sample());
    w.press(Key::Num3);
    assert!(w.state().tab == Tab::Rules);
    w.press(Key::Num1);
    w.type_text("/");
    w.type_text("fire");
    assert_eq!(w.state().app_filter, "fire", "the slash itself isn't typed");
    assert!(w.shows("firefox") && !w.shows("steam"));
    // Typing isn't navigating.
    w.press(Key::Num3);
    assert!(w.state().tab == Tab::Apps);
    w.press(Key::Escape);
    w.press(Key::N);
    assert!(w.state().form.is_some() && w.state().tab == Tab::Rules);
    // Behind a dialog, keys don't switch tabs.
    w.press(Key::Num2);
    assert!(w.state().tab == Tab::Rules);
    w.press(Key::Escape);
    assert!(w.state().form.is_none());
}

#[test]
fn sorting_by_a_column() {
    let mut w = window([1180.0, 820.0], sample());
    let order =
        |w: &mut Window| w.state().app_order.iter().map(|a| a.display_name().to_string()).collect::<Vec<_>>();
    assert_eq!(order(&mut w), ["steam", "firefox", "curl"]);
    w.click("SESSION");
    assert_eq!(order(&mut w), ["firefox", "curl", "steam"]);
    w.click("SESSION ▼");
    assert_eq!(order(&mut w), ["steam", "curl", "firefox"]);
    w.click("SESSION ▲");
    assert_eq!(order(&mut w), ["steam", "firefox", "curl"], "the daemon's order again");
}

#[test]
fn limiting_an_app_from_its_details() {
    let mut w = window([1180.0, 820.0], sample());
    w.click("steam");
    w.click("Limit speed…");
    w.type_text("2MB/s");
    w.press(Key::Enter);
    let calls = w.calls();
    assert_eq!(calls.len(), 1);
    let body = calls[0].body.as_ref().unwrap();
    assert_eq!(body["action"]["download"], 2_000_000);
    assert_eq!(body["match"]["app"], "/usr/bin/steam");
    assert!(w.state().limit.is_none(), "the dialog closed");
}

#[test]
fn a_mistake_in_a_dialog_is_explained_and_keeps_it_open() {
    let mut w = window([1180.0, 820.0], sample());
    w.click("steam");
    w.click("Cap data…");
    w.click("Slow it down to");
    w.click("20GB");
    w.click("Apply");
    assert!(w.shows("Enter the speed to slow down to."));
    assert!(w.calls().is_empty());
    w.click("500kB/s");
    w.click("Apply");
    let body = w.calls()[0].body.clone().unwrap();
    assert_eq!(
        (body["action"]["limit"].as_u64(), body["action"]["then_limit"].as_u64()),
        (Some(20_000_000_000), Some(500_000))
    );
}

#[test]
fn capping_again_edits_the_existing_quota() {
    let mut d = sample();
    d.rules = vec![rule(
        json!({"id": 4, "name": "Cap steam", "match": {"app": "/usr/bin/steam", "remote_ports": [443]},
        "action": {"type": "quota", "limit": "5GB", "period": "day"}}),
    )];
    d.overview.as_mut().unwrap().apps[0].rules = vec![4];
    let mut w = window([1180.0, 820.0], d);
    w.click("steam");
    w.click("Cap data…");
    w.click("20GB");
    w.click("Apply");
    let call = w.calls().remove(0);
    assert_eq!((call.method, call.path.as_str()), ("PUT", "/api/rules/4"));
    let body = call.body.unwrap();
    assert_eq!(body["match"]["remote_ports"][0], "443", "conditions the dialog doesn't show are kept");
    assert_eq!(body["action"]["period"], "day");
}

#[test]
fn an_edited_rule_form_isnt_lost_to_a_stray_click() {
    let mut w = window([1180.0, 820.0], sample());
    w.press(Key::N);
    let click_outside = |w: &mut Window| {
        w.harness.drag_at(egui::pos2(5.0, 5.0));
        w.harness.drop_at(egui::pos2(5.0, 5.0));
        w.harness.run_steps(3);
    };
    w.state().form.as_mut().unwrap().name = "half done".into();
    w.harness.run_steps(2);
    click_outside(&mut w);
    assert!(w.state().form.is_some());
    w.click("Cancel");
    assert!(w.state().form.is_none());
    w.press(Key::N);
    click_outside(&mut w);
    assert!(w.state().form.is_none(), "nothing typed, nothing lost");
}

#[test]
fn problems_are_shown_above_the_tabs_and_lead_to_the_rule() {
    let mut d = sample();
    d.rules = vec![rule(json!({"id": 7, "name": "Block ads", "action": {"type": "block"}}))];
    d.status = Some(
        serde_json::from_value(json!({"version": "0", "uptime_secs": 1, "enforcement": {
            "monitor": "m", "enforcer": "e", "enforcing": true, "warnings": ["Something to know"],
            "error": null, "gaps": [{"rule": 7, "reason": "no per-app download limits here"}]}}))
        .expect("the status JSON"),
    );
    let mut w = window([1180.0, 820.0], d);
    assert!(w.shows("1 rule can't be fully applied"));
    w.click("Hide this notice");
    assert!(!w.shows("Something to know"));
    w.click("Show");
    assert!(w.state().tab == Tab::Rules);
    assert!(w.shows("Not enforced: no per-app download limits here"));
}

#[test]
fn a_viewer_gets_no_controls_that_would_be_refused() {
    let mut d = sample();
    d.session = Some(SessionInfo { role: Role::Viewer, user: "bo".into(), uid: Some(1002) });
    let mut w = window([1180.0, 820.0], d);
    assert!(!w.shows("Getting started") && w.shows("bo · watching only"));
    w.press(Key::Num3);
    assert!(!w.shows("New rule"));
    w.press(Key::N);
    assert!(w.state().form.is_none());
    w.click("Settings");
    assert!(w.shows("Appearance") && !w.shows("Ask before new apps"));
}

#[test]
fn getting_started_can_turn_on_asking_and_goes_away() {
    let mut w = window([1180.0, 820.0], sample());
    w.click("Ask me before a new app uses the network");
    let call = w.calls().remove(0);
    assert_eq!(
        (call.path.as_str(), call.body.unwrap()["ask_new_apps"].as_bool()),
        ("/api/settings", Some(true))
    );
    w.click("Got it");
    assert!(!w.shows("Getting started"));
}

#[test]
fn a_new_app_can_be_answered_later() {
    let mut d = sample();
    let prompts = json!([{"app": "/usr/bin/curl", "name": "curl", "since": 5000},
                         {"app": "/usr/bin/firefox", "name": "firefox", "since": 6000}]);
    d.overview.as_mut().unwrap().prompts = serde_json::from_value(prompts).unwrap();
    let mut w = window([1180.0, 820.0], d);
    assert!(w.shows("A new app wants to go online") && w.shows("1 more waiting"));
    w.click("Later");
    assert!(!w.shows("A new app wants to go online"));
    assert!(w.shows("2 new apps are on hold until you answer."));
    // One that comes later is asked about.
    let new = serde_json::from_value(json!({"app": "/usr/bin/wget", "name": "wget", "since": 7000}));
    lock(&w.state().data).overview.as_mut().unwrap().prompts.push(new.unwrap());
    w.harness.run_steps(3);
    assert!(w.shows("A new app wants to go online"));
    w.click("Answer");
    assert!(w.shows("2 more waiting"));
    assert!(!w.shows("on hold until you answer."));
}

/// While the answer is on its way, frames keep being drawn (a spinner turns)
/// and must not ask again: every request starts the fetching over.
#[test]
fn views_are_asked_for_once() {
    let mut w = window([1180.0, 820.0], sample());
    w.click("History");
    w.harness.run_steps(20);
    let asked: Vec<_> = w.asked.try_iter().filter(|r| matches!(r, Request::History(Some(_)))).collect();
    assert_eq!(asked.len(), 1);
    w.click("7 days");
    w.harness.run_steps(20);
    let asked: Vec<_> = w.asked.try_iter().filter(|r| matches!(r, Request::History(_))).collect();
    assert!(matches!(asked[..], [Request::History(Some((Range::Week, None)))]));
    w.click("Applications");
    w.click("firefox");
    w.harness.run_steps(20);
    let asked: Vec<_> = w.asked.try_iter().collect();
    let remotes = asked.iter().filter(|r| matches!(r, Request::Remotes(Some(_)))).count();
    let closed = asked.iter().filter(|r| matches!(r, Request::History(None))).count();
    assert_eq!((remotes, closed), (1, 1));
}

/// Nothing is laid out past the window's edge, or squeezed to a sliver.
#[test]
fn everything_fits_the_window() {
    for width in [380.0, 700.0, 900.0, 1180.0] {
        for tab in [Tab::Apps, Tab::Connections, Tab::Rules, Tab::Usage, Tab::Events] {
            for details in [false, true] {
                let mut w = window([width, 820.0], busy());
                w.state().tab = tab;
                w.state().expanded = details.then(|| AppId("/usr/bin/steam".into()));
                w.harness.run_steps(3);
                for node in w.harness.root().children_recursive() {
                    let name =
                        node.accesskit_node().label().or(node.accesskit_node().value()).unwrap_or_default();
                    // The tab strip scrolls sideways.
                    let strip = ["Applications", "Connections", "Rules", "History", "Usage", "Events"];
                    if name.is_empty() || strip.iter().any(|t| name.trim_end_matches(char::is_numeric) == *t)
                    {
                        continue;
                    }
                    let rect = node.rect();
                    let role = node.accesskit_node().role();
                    let at = format!(
                        "{width} wide, tab {}, details {details}: {role:?} {name:?} at {rect:?}",
                        tab as u8
                    );
                    assert!(rect.left() >= 0.0 && rect.right() <= width, "{at}");
                    if role == accesskit::Role::Label && name.chars().count() > 8 {
                        assert!(rect.width() >= 30.0, "{at}");
                    }
                }
            }
        }
    }
}

#[test]
fn tab_moves_through_controls_with_an_outline() {
    let mut w = window([1180.0, 820.0], sample());
    assert!(!w.state().keyboard);
    // Every control in turn, by its name, until the first comes round again.
    let mut names = Vec::new();
    for _ in 0..200 {
        w.press(Key::Tab);
        let focused = w.harness.ctx.memory(|m| m.focused()).expect("something has the focus");
        assert!(w.harness.ctx.read_response(focused).is_some(), "it can be outlined");
        let node = w.harness.root().children_recursive().find(|n| n.accesskit_node().is_focused());
        let name = node.and_then(|n| n.accesskit_node().label()).unwrap_or_default();
        assert!(!name.is_empty(), "a stop without a name after {names:?}");
        if names.first() == Some(&name) {
            break;
        }
        names.push(name);
    }
    assert!(w.state().keyboard);
    for expected in ["Settings", "Applications", "steam", "More for curl", "About"] {
        assert!(names.iter().any(|n| n == expected), "{expected} can't be reached: {names:?}");
    }
    // The table's cells aren't stops.
    assert!(names.len() < 60, "{names:?}");
    // The details of an app are on the way too.
    let mut w = window([1180.0, 820.0], sample());
    w.state().expanded = Some(AppId("/usr/bin/firefox".into()));
    w.harness.run_steps(3);
    let mut reached = false;
    for _ in 0..60 {
        w.press(Key::Tab);
        let node = w.harness.root().children_recursive().find(|n| n.accesskit_node().is_focused());
        let name = node.and_then(|n| n.accesskit_node().label()).unwrap_or_default();
        let at = w.harness.ctx.memory(|m| m.focused()).and_then(|id| w.harness.ctx.read_response(id));
        let at = at.map(|r| (r.rect, r.sense));
        assert!(!name.is_empty(), "a stop without a name at {at:?}, details reached: {reached}");
        reached |= name.starts_with("Cap data");
    }
    assert!(reached);
    // Enter opens the app the focus is on.
    let mut w = window([1180.0, 820.0], sample());
    for _ in 0..=names.iter().position(|n| n == "firefox").expect("firefox can be reached") {
        w.press(Key::Tab);
    }
    w.press(Key::Enter);
    assert!(w.state().expanded == Some(AppId("/usr/bin/firefox".into())));
    // The mouse takes the outline away.
    w.click("Rules");
    assert!(!w.state().keyboard);
}

/// Every button, box and link says what it is, in every tab and at every
/// size, so a screen reader has something to read.
#[test]
fn every_control_has_a_name() {
    use accesskit::Role as Kind;
    for size in [[1180.0, 820.0], [700.0, 600.0], [380.0, 700.0]] {
        for (tab, form) in [
            (Tab::Apps, false),
            (Tab::Connections, false),
            (Tab::Rules, false),
            (Tab::Rules, true),
            (Tab::History, false),
            (Tab::Usage, false),
            (Tab::Events, false),
        ] {
            let mut w = window(size, busy());
            w.state().tab = tab;
            w.state().expanded = Some(AppId("/usr/bin/steam".into()));
            if form {
                w.state().open_form(RuleForm { more: true, ..RuleForm::default() });
            }
            w.harness.run_steps(3);
            let mut unnamed = Vec::new();
            for node in w.harness.root().children_recursive() {
                let node = node.accesskit_node();
                let control = matches!(
                    node.role(),
                    Kind::Button | Kind::CheckBox | Kind::Link | Kind::RadioButton | Kind::TextInput
                );
                if control && node.label().is_none_or(|l| l.trim().is_empty() || l == "⋯") {
                    unnamed.push(format!("{:?} at {:?}", node.role(), node.raw_bounds()));
                }
            }
            assert!(unnamed.is_empty(), "{size:?}, tab {}: {unnamed:?}", tab as u8);
        }
    }
}
