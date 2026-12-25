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
    w.click("DATA");
    assert_eq!(order(&mut w), ["firefox", "curl", "steam"]);
    w.click("DATA ▼");
    assert_eq!(order(&mut w), ["steam", "curl", "firefox"]);
    w.click("DATA ▲");
    assert_eq!(order(&mut w), ["steam", "firefox", "curl"], "the daemon's order again");
}

#[test]
fn limiting_an_app_from_its_details() {
    let mut w = window([1180.0, 820.0], sample());
    w.click("steam");
    w.click("Limit…");
    w.type_text("2");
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
    w.click("Quota…");
    w.type_text("0");
    assert!(w.shows("Type an amount above 0."), "zero isn't taken for unlimited");
    w.click("Set quota");
    assert!(w.calls().is_empty() && w.state().quota.is_some());
    w.click("20 GB");
    assert!(w.shows("steam may use 20 GB a month"), "said in words before it is saved");
    w.click("Set quota");
    let body = w.calls()[0].body.clone().unwrap();
    assert_eq!(body["action"]["limit"].as_u64(), Some(20_000_000_000));
    assert_eq!(body["match"]["app"], "/usr/bin/steam");
}

#[test]
fn a_second_quota_edits_the_existing_quota() {
    let mut d = sample();
    d.rules = vec![rule(json!({"id": 4, "name": "Cap steam", "match": {"app": "/usr/bin/steam"},
        "action": {"type": "quota", "limit": "5GB", "period": "day"}}))];
    d.overview.as_mut().unwrap().apps[0].rules = vec![4];
    let mut w = window([1180.0, 820.0], d);
    w.click("steam");
    w.click("Quota…");
    w.click("20 GB");
    w.click("Save");
    let call = w.calls().remove(0);
    assert_eq!((call.method, call.path.as_str()), ("PUT", "/api/rules/4"));
    let body = call.body.unwrap();
    assert_eq!(body["name"], "Cap steam");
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
    // Esc closes it, and it can be opened again as it was.
    w.press(Key::Escape);
    assert!(w.state().form.is_none());
    w.click("Go back to it");
    assert_eq!(w.state().form.as_ref().unwrap().name, "half done");
    w.click("Cancel");
    assert!(w.state().form.is_none());
    w.click("Dismiss");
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
    d.overview.as_mut().unwrap().status = d.status.as_ref().unwrap().enforcement.clone();
    let mut w = window([1180.0, 820.0], d);
    assert!(w.shows("1 rule can't be fully applied"));
    w.click("Hide this notice");
    assert!(!w.shows("Something to know"));
    w.click("Show");
    assert!(w.state().tab == Tab::Rules);
    assert!(w.shows("no per-app download limits here"));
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
    w.click("Usage");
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
                    let strip = ["Applications", "Connections", "Rules", "Usage", "Events"];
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
    for expected in ["Settings", "Applications", "steam", "More for curl", "Help"] {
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
        reached |= name == "Quota…";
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

/// A rule list and an overview where `apps[0]` (steam) is under them.
fn under(rules: Value, edit: impl FnOnce(&mut AppView)) -> Data {
    let mut d = sample();
    d.rules = serde_json::from_value(rules).unwrap();
    let ids = d.rules.iter().map(|r| r.id).collect();
    let steam = &mut d.overview.as_mut().unwrap().apps[0];
    steam.rules = ids;
    edit(steam);
    d
}

fn status(enforcement: Value) -> nwl_core::api::Status {
    let mut e = json!({"monitor": "m", "enforcer": "e", "enforcing": true, "warnings": [], "error": null,
                       "applied_at": 1});
    e.as_object_mut().unwrap().extend(enforcement.as_object().unwrap().clone());
    serde_json::from_value(json!({"version": "0", "uptime_secs": 1, "enforcement": e})).unwrap()
}

/// An app under a rule for several apps can't be freed by deleting that rule
/// for all of them in passing.
#[test]
fn a_rule_shared_with_other_apps_isnt_removed_from_one_of_them() {
    let shared = json!([{"id": 3, "name": "Everything in bin", "match": {"app": "/usr/bin/*"},
                         "action": {"type": "block"}}]);
    let d = under(shared, |a| {
        a.blocked = true;
        a.blocked_by = Some(3);
    });
    let mut w = window([1180.0, 820.0], d);
    assert!(!w.harness.query_all_by_label("Unblock").any(|_| true));
    w.click("Why?");
    assert!(w.calls().is_empty());
    assert!(w.shows("Everything in bin") && w.shows("other apps"), "says whose rule it is");
}

#[test]
fn blocking_for_a_while_needs_no_right_click() {
    let mut w = window([1180.0, 820.0], sample());
    w.click("steam");
    w.click("Block");
    let call = w.calls().remove(0);
    assert_eq!(call.path, "/api/rules?index=0", "before a rule that allows it");
    assert!(call.body.unwrap().get("expires_at").is_none());
    let mut w = window([1180.0, 820.0], sample());
    w.click("Block steam for a while");
    w.click("For 1 hour");
    let call = w.calls().remove(0);
    let ends = call.body.unwrap()["expires_at"].as_i64().unwrap() - chrono::Utc::now().timestamp();
    assert!((3590..=3600).contains(&ends), "{ends}");
}

/// Changing the speed of a limit that ends tonight doesn't make it last.
#[test]
fn a_temporary_limit_keeps_its_end_when_edited() {
    let ends = chrono::Utc::now().timestamp() + 7200;
    let rules = json!([{"id": 5, "name": "Tonight", "match": {"app": "/usr/bin/steam"}, "expires_at": ends,
                        "action": {"type": "limit", "download": 1_000_000}}]);
    let mut w = window([1180.0, 820.0], under(rules, |a| a.limit_rule = Some(5)));
    w.click("steam");
    w.click("Limit…");
    w.click("5 MB/s");
    w.click("Save");
    let call = w.calls().remove(0);
    let body = call.body.unwrap();
    assert_eq!((call.method, call.path.as_str()), ("PUT", "/api/rules/5"));
    assert_eq!((body["expires_at"].as_i64(), body["name"].as_str()), (Some(ends), Some("Tonight")));
    assert_eq!(body["action"]["download"], 5_000_000);
}

/// Nothing may look enforced while it isn't.
#[test]
fn what_isnt_in_force_says_so() {
    let limit = json!([{"id": 5, "match": {"app": "/usr/bin/steam"},
                        "action": {"type": "limit", "download": 1_000_000}}]);
    for (enforcement, pill, notice, toast) in [
        (json!({"paused": true}), "Rules paused", "Rules are paused", "all rules are paused"),
        (json!({"enforcing": false}), "Watching only", "Watching only: nothing", "aren't enforced"),
        (
            json!({"error": "nft: no", "failing_since": 1, "policy_version": "2", "applied_version": "1"}),
            "Rules not applied",
            "aren't in force",
            "refused",
        ),
    ] {
        let mut d = under(limit.clone(), |a| a.limit_rule = Some(5));
        d.status = Some(status(enforcement.clone()));
        d.overview.as_mut().unwrap().status = d.status.as_ref().unwrap().enforcement.clone();
        d.toast = Some(("Limited steam".into(), true, Instant::now()));
        d.toast_rule = Some(5);
        let mut w = window([1180.0, 820.0], d);
        assert!(w.shows(pill), "{enforcement}");
        assert!(w.shows(notice), "{enforcement}");
        assert_eq!(w.shows("Resume rules"), pill == "Rules paused");
        assert!(w.shows(toast), "{enforcement}: the toast");
        // The list doesn't claim it either.
        assert!(w.harness.query_all_by_label("Limited").next().is_none(), "{enforcement}: the status");
        w.press(Key::Num3);
        assert!(w.shows(pill));
    }
    let mut d = under(limit, |a| a.limit_rule = Some(5));
    d.status = Some(status(json!({"policy_version": "1", "applied_version": "1"})));
    d.overview.as_mut().unwrap().status = d.status.as_ref().unwrap().enforcement.clone();
    let w = window([1180.0, 820.0], d);
    assert!(w.shows("Rules active") && w.harness.query_all_by_label("Limited").next().is_some());
}

#[test]
fn the_demo_says_that_nothing_is_real() {
    let mut d = sample();
    d.status = Some(status(json!({"monitor": "simulated"})));
    let mut w = window([1180.0, 820.0], d);
    assert!(w.shows("made up") && w.shows("Demo · Rules active"));
    w.click("Hide this notice");
    assert!(!w.shows("made up") && w.shows("Demo · Rules active"), "the badge stays");
}

#[test]
fn filters_show_the_restricted_apps() {
    let rules = json!([{"id": 5, "match": {"app": "/usr/bin/steam"}, "action": {"type": "block"}}]);
    let d = under(rules, |a| {
        a.blocked = true;
        a.block_rule = Some(5);
        a.blocked_by = Some(5);
    });
    let mut w = window([1180.0, 820.0], d);
    w.state().app_kind = AppFilter::Restricted;
    w.harness.run_steps(3);
    assert!(w.shows("steam") && !w.shows("firefox"));
    w.state().app_kind = AppFilter::Active;
    w.harness.run_steps(3);
    assert!(w.shows("firefox") && !w.shows("curl"));
}

/// A rule about everything is chosen, never the result of an empty box.
#[test]
fn a_new_rule_needs_an_app_or_every_app() {
    let mut w = window([1180.0, 820.0], sample());
    w.press(Key::N);
    assert!(w.shows("Choose an app, or"));
    w.click("Add rule");
    assert!(w.calls().is_empty());
    w.click("Every app");
    assert!(w.shows("This cuts off every app"));
    w.click("An app");
    w.state().form.as_mut().unwrap().app = "/usr/bin/curl".into();
    w.harness.run_steps(3);
    assert!(w.shows("curl can't use the network."));
    w.click("Add rule");
    assert_eq!(w.calls()[0].body.as_ref().unwrap()["match"]["app"], "/usr/bin/curl");
}

/// The buttons that save are in reach however low the window is.
#[test]
fn dialogs_keep_their_buttons_in_a_low_window() {
    for (size, action) in [
        ([800.0, 420.0], FormAction::Quota),
        ([380.0, 480.0], FormAction::Limit),
        ([380.0, 480.0], FormAction::Block),
    ] {
        let mut w = window(size, busy());
        let form = RuleForm {
            more: true,
            action,
            when: When::Scheduled,
            ..RuleForm::for_app(&AppId("/usr/bin/steam".into()))
        };
        w.state().open_form(form);
        w.harness.run_steps(8);
        let add = w.harness.get_by_label("Add rule").rect();
        assert!(add.top() >= 0.0 && add.bottom() <= size[1], "{size:?} {action:?}: {add:?}");
    }
}

/// The tabs are where they were after switching between them.
#[test]
fn the_tabs_stay_in_place() {
    let mut w = window([1180.0, 820.0], sample());
    let at = |w: &Window| {
        let named = w.harness.query_all_by_label("Usage");
        named.map(|n| n.rect()).find(|r| r.height() > 0.0).unwrap()
    };
    let before = at(&w);
    for key in [Key::Num2, Key::Num3, Key::Num4, Key::Num5] {
        w.press(key);
        assert_eq!(at(&w), before);
    }
}

#[test]
fn usage_of_one_app_and_back() {
    let mut w = window([1180.0, 820.0], sample());
    w.click("Usage");
    w.click("30 days");
    let asked: Vec<_> = w.asked.try_iter().collect();
    assert!(asked.iter().any(|r| matches!(r, Request::Usage(30))));
    let today = chrono::Local::now().date_naive().to_string();
    {
        let mut d = lock(&w.state().data);
        d.usage = serde_json::from_value(json!([{"day": today, "apps": [
            {"app": "/usr/bin/steam", "name": "steam", "up": 0, "down": 5_000_000},
            {"app": "/usr/bin/curl", "name": "curl", "up": 1_000_000, "down": 0}]}]))
        .unwrap();
        d.usage_got = 30;
    }
    w.harness.run_steps(3);
    assert!(w.shows("5.00 MB downloaded") && w.shows("1.00 MB uploaded"));
    w.click("curl");
    assert!(w.shows("0 B downloaded") && w.shows("1.00 MB uploaded") && !w.shows("SHARE"));
    w.click("← All apps");
    assert!(w.shows("SHARE"));
}

/// Without the service there are no numbers that look like current ones.
#[test]
fn a_lost_service_shows_nothing_stale() {
    let mut d = busy();
    d.connected = false;
    d.error = Some("connection refused".into());
    let mut w = window([1180.0, 820.0], d);
    w.press(Key::Num3);
    assert!(w.shows("isn't answering") && w.shows("assume nothing is"));
    assert!(!w.shows("3.00 MB/s") && !w.shows("Block ads everywhere"));
    w.press(Key::N);
    assert!(w.state().form.is_none(), "nothing to save it to");
    // One missed answer doesn't take the window away.
    let mut d = busy();
    d.misses = 1;
    d.status = Some(status(json!({})));
    let w = window([1180.0, 820.0], d);
    assert!(w.shows("Reconnecting") && w.shows("steam"));
}

/// A name typed halfway would make a rule that never does anything.
#[test]
fn a_rule_for_an_unknown_app_says_so() {
    let mut w = window([1180.0, 820.0], sample());
    w.press(Key::N);
    w.type_text("fire");
    assert!(w.shows("No app seen so far matches this"));
    w.click("firefox");
    assert!(!w.shows("No app seen so far") && w.shows("firefox can't use the network."));
}

/// Apps that share a name are told apart, where the paths differ.
#[test]
fn apps_with_the_same_name_are_told_apart() {
    let mut d = sample();
    let apps = &mut d.overview.as_mut().unwrap().apps;
    for (app, version) in apps.iter_mut().zip(["v18", "v20"]) {
        app.name = "node".into();
        app.app = AppId(format!("/home/someone/.local/share/some/deeply/nested/folder/{version}/bin/node"));
    }
    let mut w = window([1180.0, 820.0], d);
    assert!(w.shows("/v18/bin/node") && w.shows("/v20/bin/node"));
    w.press(Key::N);
    assert!(w.shows("node (v18)") && w.shows("node (v20)"));
}

#[test]
fn a_double_click_is_one_change() {
    let mut w = window([1180.0, 820.0], sample());
    w.click("firefox");
    let block = |w: &mut Window| {
        let app = w.state();
        let a = lock(&app.data).apps()[1].clone();
        let row = AppRow::new(&lock(&app.data), &a);
        app.quick_action(&row.target, &crate::actions::QuickAction::Block);
    };
    // The list doesn't show the first one yet.
    block(&mut w);
    block(&mut w);
    assert_eq!(w.calls().len(), 1);
    // Something else right after isn't held back.
    w.state().set_paused(true);
    assert_eq!(w.calls().len(), 1);
}

/// Without it, other apps can't look up names: one click isn't enough.
#[test]
fn blocking_what_other_apps_need_asks_first() {
    let mut d = sample();
    let a = &mut d.overview.as_mut().unwrap().apps[1];
    (a.name, a.app) = ("systemd-resolved".into(), AppId("/usr/lib/systemd/systemd-resolved".into()));
    let mut w = window([1180.0, 820.0], d);
    let block = |w: &mut Window| {
        let app = w.state();
        let a = lock(&app.data).apps()[1].clone();
        let row = AppRow::new(&lock(&app.data), &a);
        app.quick_action(&row.target, &crate::actions::QuickAction::Block);
        w.harness.run_steps(3);
    };
    block(&mut w);
    assert!(w.shows("Block systemd-resolved?") && w.calls().is_empty());
    w.click("Don't block");
    assert!(!w.shows("Block systemd-resolved?") && w.calls().is_empty());
    block(&mut w);
    w.click("Block it anyway");
    assert_eq!(w.calls().len(), 1);
}

/// The check's answer, as the daemon gives it.
fn answer(edit: Value) -> nwl_core::api::SimulateResult {
    let mut v = json!({"verdict": "blocked by rule 1", "blocked": true, "in_force": true, "decided_by": 1,
        "limits": [], "quotas": [], "notes": [], "rules": [
            {"rule": 2, "name": "", "applies": true, "outcome": "limits: download 2 MB/s", "not_enforced": null},
            {"rule": 1, "name": "Block ads everywhere", "applies": true, "outcome": "decides: blocks",
             "not_enforced": null}]});
    v.as_object_mut().unwrap().extend(edit.as_object().unwrap().clone());
    serde_json::from_value(v).unwrap()
}

#[test]
fn a_check_says_what_happens_now() {
    let shown = |edit: Value| {
        let mut w = window([1180.0, 820.0], busy());
        w.press(Key::Num3);
        w.click("Check a connection…");
        lock(&w.state().data).simulation = Some(Ok(answer(edit)));
        w.harness.run_steps(3);
        w
    };
    let w = shown(json!({}));
    assert!(w.shows("Blocked by “Block ads everywhere”") && !w.shows("the cause is elsewhere"));
    // Not enforced: not called blocked.
    let w = shown(json!({"in_force": false}));
    assert!(w.shows("Not blocked now") && !w.shows("🚫 Blocked"));
    let mut w = shown(json!({"blocked": false, "decided_by": null, "limits": [2]}));
    assert!(w.shows("Allowed: no rule blocks it, slowed down by") && w.shows("the cause is elsewhere"));
    // The cursor is in the first field, and the old answer goes with a new question.
    w.type_text("fire");
    assert!(!w.shows("Allowed: no rule blocks it"));
}

#[test]
fn search_takes_the_cursor_at_once_and_enter_opens_the_only_match() {
    let mut w = window([1180.0, 820.0], sample());
    w.state().app_filter = "steam".into();
    // The slash and what follows, all in one frame.
    w.harness.event(egui::Event::Key {
        key: Key::Slash,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: Default::default(),
    });
    for text in ["/", "f", "i"] {
        w.harness.event(egui::Event::Text(text.into()));
    }
    w.harness.run_steps(2);
    w.type_text("re");
    assert_eq!(w.state().app_filter, "fire", "typed over what was there");
    w.press(Key::Enter);
    assert!(w.shows("Talks to"));
}

/// A limit with a quota beside it: each figure with its own rule.
#[test]
fn a_quota_isnt_shown_as_part_of_a_limit() {
    let rules = json!([
        {"id": 1, "match": {"app": "/usr/bin/steam"}, "action": {"type": "limit", "download": "2MB/s"}},
        {"id": 2, "match": {"app": "/usr/bin/steam"}, "action": {"type": "quota", "limit": "5GB", "period": "day"}}]);
    let mut d = under(rules, |a| a.rules = vec![1, 2]);
    let quota = json!({"rule": 2, "name": "", "limit": 5_000_000_000u64, "used": 1_000_000_000u64,
        "period": "day", "period_key": "2026-01-01", "exhausted": false});
    d.overview.as_mut().unwrap().quotas = vec![serde_json::from_value(quota).unwrap()];
    let mut w = window([1180.0, 820.0], d);
    w.click("steam");
    let figures = w.harness.query_all_by_label_contains("1.00 GB of 5 GB today").count();
    assert_eq!(figures, 1, "with the quota's rule only");
    assert!(w.shows("Quota…"));
}

/// Windows' answer to `GET /api/capabilities`, as far as the driver matters.
fn on_windows(driver: Value) -> Data {
    let mut d = sample();
    let needs = "needs the optional packet driver (WinDivert), which isn't running";
    let cap = |id: &str| json!({"id": id, "name": id, "support": "no", "detail": needs});
    let caps = json!({"monitor": "m", "enforcer": "e", "monitoring": [],
                      "enforcement": [cap("limit_download"), cap("limit_global")], "packet_driver": driver});
    d.capabilities = Some(Ok(serde_json::from_value(caps).unwrap()));
    d
}

#[test]
fn the_packet_driver_is_explained_and_installed_from_settings() {
    static RUNS: Mutex<Vec<bool>> = Mutex::new(Vec::new());
    let mut w = window([1180.0, 1400.0], on_windows(json!({"state": "not_installed", "can_install": true})));
    w.state().driver.tool = Some(|install| {
        RUNS.lock().unwrap().push(install);
        Ok(true)
    });
    w.click("Settings");
    assert!(w.shows("Not installed") && w.shows("Download limits") && w.shows("asks for permission once"));
    w.click("Install the packet driver");
    for _ in 0..100 {
        std::thread::sleep(Duration::from_millis(10));
        w.harness.run_steps(2);
        if w.shows("Packet driver installed") {
            break;
        }
    }
    assert!(w.shows("Packet driver installed") && w.shows("very first packets may get through"));
    assert_eq!(*RUNS.lock().unwrap(), [true]);
    assert!(w.asked.try_iter().any(|r| matches!(r, Request::Capabilities)), "the new state is asked for");
    let now = on_windows(json!({"state": "running", "can_install": true,
        "other": {"path": "C:\\other\\WinDivert64.sys", "version": "2.2", "fit": "shared"}}));
    let holds = nwl_core::api::Capability::new("ask_first_packet", nwl_core::api::Support::Yes, "", "");
    let mut caps = now.capabilities.unwrap().unwrap();
    caps.enforcement.push(holds);
    lock(&w.state().data).capabilities = Some(Ok(caps));
    w.harness.run_steps(3);
    assert!(w.shows("Installed and in use") && w.shows("Another program brought WinDivert 2.2"));
    assert!(!w.shows("very first packets"));
    assert!(w.shows("Remove the packet driver") && !w.shows("Only these need it"));
}

#[test]
fn without_the_desktop_app_settings_say_where_to_install_the_driver() {
    let mut w = window([1180.0, 1400.0], on_windows(json!({"state": "not_installed", "can_install": true})));
    w.click("Settings");
    assert!(w.shows("nwld --install-driver") && !w.shows("Downloads WinDivert"));
    // Elsewhere than on Windows there is nothing to say.
    let mut w = window([1180.0, 1400.0], sample());
    w.click("Settings");
    assert!(!w.shows("Packet driver"));
}

#[test]
fn a_limit_that_needs_the_driver_leads_to_it() {
    let mut w = window([1180.0, 820.0], on_windows(json!({"state": "not_installed", "can_install": true})));
    w.press(Key::N);
    w.click("Limit speed");
    if !w.shows("Doesn't work on this computer") {
        w.click("Limit downloads to");
    }
    w.click("About the packet driver…");
    assert!(w.shows("Packet driver (optional)") && w.shows("Only these need it"));
}
