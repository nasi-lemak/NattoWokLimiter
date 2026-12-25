//! Background polling of the daemon, so the UI never waits on the network.
//! The UI reads [`Data`] and sends [`Request`]s. On the desktop the poller is
//! a thread; in the browser it is a task on the page's event loop.

use crate::client::Client;
use nwl_core::api::{AppView, ConnView, Event, HistoryView, Overview, RemoteView, Status, UsageDay};
use nwl_core::history::Range;
use nwl_core::model::AppId;
use nwl_core::rules::Rule;
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;
use web_time::Instant;

pub const HISTORY: usize = 120;
pub const SPARK: usize = 60;
/// Polls in a row without an answer before the service counts as gone.
const MISSES: u32 = 3;

#[derive(Default)]
pub struct Data {
    /// Which events become desktop notifications.
    pub notify: crate::notify::Settings,
    /// Only events after this id are notified: the history that existed when
    /// the app connected is not replayed. `None` until the first poll.
    notify_after: Option<u64>,
    /// The last error from the notification service, if any.
    pub notify_error: Option<String>,
    /// The service answers. One or two missed answers don't end it: see
    /// `misses`.
    pub connected: bool,
    pub error: Option<String>,
    /// Polls without an answer since the last good one.
    pub misses: u32,
    pub status: Option<Status>,
    pub overview: Option<Overview>,
    /// System-wide `(up, down)` samples, oldest first.
    pub system: VecDeque<(u64, u64)>,
    pub app_history: HashMap<AppId, VecDeque<(u64, u64)>>,
    pub rules: Vec<Rule>,
    pub connections: Vec<ConnView>,
    /// Newest first.
    pub events: Vec<Event>,
    pub usage: Vec<UsageDay>,
    pub usage_days: usize,
    /// How many days `usage` covers: 0 until it is there.
    pub usage_got: usize,
    /// Remote hosts of the app whose details are open.
    pub remotes: Vec<RemoteView>,
    pub remotes_app: Option<AppId>,
    /// The history view the History tab shows, and what it asked for.
    pub history: Option<HistoryView>,
    pub history_query: Option<(Range, Option<AppId>)>,
    /// Result of the last action, shown as a toast.
    pub toast: Option<(String, bool, Instant)>,
    /// The rule that action added or changed: if it turns out not to be in
    /// force, the toast says so.
    pub toast_rule: Option<u64>,
    /// Outcome of the last rule-form submission, for the form to pick up.
    pub rule_form_result: Option<Result<(), String>>,
    /// The daemon's settings (ask about new apps).
    pub settings: Option<nwl_core::api::DaemonSettings>,
    /// The "Undo" for the toast shown at that instant.
    pub toast_undo: Option<(Instant, Call)>,
    /// The last change asked for and when, so that a double click is one.
    pub last_change: Option<(String, Instant)>,
    /// App icons fetched from the daemon: `(uri, bytes)` for egui's image
    /// loaders; `None` if fetching failed (not retried).
    pub icons: HashMap<AppId, Option<Icon>>,
    /// A file dropped on the window: its name and text (read asynchronously
    /// in the browser).
    pub dropped_file: Option<(String, Result<String, String>)>,
    /// What the rule form's change would do (the last "Preview").
    pub preview: Option<Result<nwl_core::api::Preview, String>>,
    /// The answer to the last "Test a connection".
    pub simulation: Option<Result<nwl_core::api::SimulateResult, String>>,
    /// Who is signed in; `None` until known.
    pub session: Option<nwl_core::api::SessionInfo>,
    /// What the backends can do (fetched when the window opens).
    pub capabilities: Option<Result<nwl_core::api::Capabilities, String>>,
    last_mono: u64,
    last_event: u64,
    primed: bool,
}

impl Data {
    /// The signed-in role. While it isn't known, admin: controls stay as
    /// they were, and the daemon checks every call anyway.
    pub fn role(&self) -> nwl_core::api::Role {
        self.session.as_ref().map_or(nwl_core::api::Role::Admin, |s| s.role)
    }

    pub fn is_admin(&self) -> bool {
        self.role() == nwl_core::api::Role::Admin
    }

    /// Whether this session may change `rule`: an admin any, a member only
    /// its own, a viewer none.
    pub fn may_change(&self, rule: &Rule) -> bool {
        use nwl_core::api::Role;
        match self.role() {
            Role::Admin => true,
            Role::Member => rule.owner.is_some() && rule.owner == self.session.as_ref().and_then(|s| s.uid),
            Role::Viewer => false,
        }
    }

    /// Whether this session may add rules (admins, and members for their own
    /// traffic).
    pub fn may_add_rules(&self) -> bool {
        self.role() >= nwl_core::api::Role::Member
    }

    /// Empty state with the user's saved notification settings.
    pub fn new() -> Self {
        Self { notify: crate::notify::Settings::load(), ..Self::default() }
    }

    pub fn apps(&self) -> &[AppView] {
        self.overview.as_ref().map_or(&[], |o| &o.apps)
    }

    /// Whether this change was just asked for already: a double click, or a
    /// second one before the list showed the first.
    pub fn repeated(&mut self, call: &Call) -> bool {
        let this = format!("{} {} {}", call.method, call.path, call.body.clone().unwrap_or_default());
        let again = |(last, at): &(String, Instant)| *last == this && at.elapsed() < Duration::from_secs(1);
        if self.last_change.as_ref().is_some_and(again) {
            return true;
        }
        self.last_change = Some((this, Instant::now()));
        false
    }

    /// Shows a short message that something was done.
    pub fn say(&mut self, text: &str) {
        self.toast = Some((text.into(), true, Instant::now()));
        self.toast_rule = None;
    }

    /// Why this computer can't (fully) do something, by capability id;
    /// `None` when it can, or isn't known yet.
    pub fn cannot(&self, capability: &str) -> Option<String> {
        let Some(Ok(c)) = &self.capabilities else { return None };
        let cap = c.enforcement.iter().find(|c| c.id == capability)?;
        (cap.support == nwl_core::api::Support::No).then(|| cap.detail.clone())
    }

    /// Whether this fully works here, as far as is known.
    pub fn can(&self, capability: &str) -> bool {
        let Some(Ok(c)) = &self.capabilities else { return false };
        c.enforcement.iter().any(|c| c.id == capability && c.support == nwl_core::api::Support::Yes)
    }

    pub fn rule(&self, id: Option<u64>) -> Option<&Rule> {
        id.and_then(|id| self.rules.iter().find(|r| r.id == id))
    }

    fn push(history: &mut VecDeque<(u64, u64)>, sample: (u64, u64), cap: usize) {
        history.push_back(sample);
        while history.len() > cap {
            history.pop_front();
        }
    }
}

/// What the UI wants refreshed besides the overview.
pub enum Request {
    Usage(usize),
    /// Track the remote hosts of this app (or stop).
    Remotes(Option<AppId>),
    /// Fetch (and keep refreshing) this history view, or stop.
    History(Option<(Range, Option<AppId>)>),
    /// Run an API call, then refresh.
    Call(Call),
    /// Try a connection against the rules.
    Simulate(nwl_core::api::SimulateRequest),
    /// Fetch the capability matrix.
    Capabilities,
    /// What a rule change (`RuleChange` JSON) would do, without making it.
    Preview(Value),
    /// Remove several rules at once, with what to say when it worked.
    RemoveRules(Vec<u64>, String),
}

/// An API call made for the user, with what to say when it worked.
#[derive(Clone)]
pub struct Call {
    pub method: &'static str,
    pub path: String,
    pub body: Option<Value>,
    pub done: String,
    /// The rule form waits for this call's outcome (errors show in the form).
    pub rule_form: bool,
    /// What reverses this call, offered as "Undo" once it worked.
    pub undo: Option<Box<Call>>,
    /// Changes many rules: "Undo" puts all of them back as they were.
    pub bulk: bool,
}

impl Call {
    pub fn new(
        method: &'static str,
        path: impl Into<String>,
        body: Option<Value>,
        done: impl Into<String>,
    ) -> Self {
        Self { method, path: path.into(), body, done: done.into(), rule_form: false, undo: None, bulk: false }
    }
}

pub type Shared = Arc<Mutex<Data>>;

/// An app icon: an image URI for egui's loaders, and the file's bytes.
pub type Icon = (String, Arc<[u8]>);

pub fn lock(data: &Shared) -> std::sync::MutexGuard<'_, Data> {
    // Locking twice would hang the window: in tests, say so instead.
    #[cfg(test)]
    for tries in 0.. {
        if !matches!(data.try_lock(), Err(std::sync::TryLockError::WouldBlock)) {
            break;
        }
        assert!(tries < 500, "the data is already locked");
        std::thread::sleep(Duration::from_millis(10));
    }
    data.lock().unwrap_or_else(|p| p.into_inner())
}

/// Carries out a notification button: the app's rules as they are now
/// decide the request, so a second click never stacks a duplicate rule.
#[cfg(not(target_arch = "wasm32"))]
fn run_action(client: &Client, data: &Shared, app: AppId, name: String, action: crate::actions::QuickAction) {
    let target = {
        let d = lock(data);
        let listed = d.apps().iter().find(|a| a.app == app).map(|a| crate::status::target(&d, a));
        listed.unwrap_or(crate::actions::Target { app, name, block: None, limit: None })
    };
    let Some(r) = crate::actions::request(&target, &action) else { return };
    pollster::block_on(run_call(client, data, Call::new(r.method, r.path, r.body, r.done)));
}

/// The rule a call is about, by its path.
fn rule_of(path: &str) -> Option<u64> {
    path.strip_prefix("/api/rules/")?.split(['/', '?']).next()?.parse().ok()
}

/// What reverses `call`, as things are before it runs. (Added rules get
/// their id with the answer: see `run_call`.)
fn undo_of(d: &Data, call: &Call) -> Option<Call> {
    let named = |r: &Rule| if r.name.is_empty() { format!("rule #{}", r.id) } else { r.name.clone() };
    if let Some(id) = rule_of(&call.path) {
        let index = d.rules.iter().position(|r| r.id == id)?;
        let rule = &d.rules[index];
        let body = serde_json::to_value(rule).ok();
        let back = format!("Restored {}", named(rule));
        return match call.method {
            "DELETE" => Some(Call::new("POST", format!("/api/rules?index={index}"), body, back)),
            "PUT" => Some(Call::new("PUT", format!("/api/rules/{id}"), body, back)),
            "POST" if call.path.ends_with("/move") => {
                let at = Some(serde_json::json!({ "index": index }));
                Some(Call::new("POST", call.path.clone(), at, format!("Moved {} back", named(rule))))
            }
            _ => None,
        };
    }
    match (call.method, call.path.as_str()) {
        ("PUT", "/api/settings") => {
            let before = serde_json::to_value(d.settings.as_ref()?).ok();
            Some(Call::new("PUT", "/api/settings", before, "Settings are as they were"))
        }
        ("PUT", "/api/network") => {
            let before = d.overview.as_ref()?.network.overridden;
            let body = Some(serde_json::json!({ "metered": before }));
            Some(Call::new("PUT", "/api/network", body, "The network is treated as it was"))
        }
        _ => None,
    }
}

async fn run_call(client: &Client, data: &Shared, call: Call) {
    let mut undo = call.undo.map(|u| *u).or_else(|| {
        let call = Call { undo: None, body: None, ..Call::new(call.method, call.path.clone(), None, "") };
        undo_of(&lock(data), &call)
    });
    if call.bulk {
        // All rules as they are, to go back to.
        let before = client.get::<Value>("/api/export").await.ok();
        undo = before.map(|b| Call {
            bulk: true,
            ..Call::new("POST", "/api/import?mode=replace", Some(b), "Your rules are as they were")
        });
    }
    let result = client.call(call.method, &call.path, call.body).await;
    let mut d = lock(data);
    let now = Instant::now();
    match &result {
        Ok(answer) => {
            let adds = call.method == "POST" && call.path.split('?').next() == Some("/api/rules");
            let id = if adds { answer.get("id").and_then(Value::as_u64) } else { rule_of(&call.path) };
            if let (true, Some(id)) = (adds, id) {
                let done = "Undone: the rule is gone again";
                undo = Some(Call::new("DELETE", format!("/api/rules/{id}"), None, done));
            }
            d.toast = Some((call.done, true, now));
            d.toast_rule = id.filter(|_| call.method != "DELETE");
            d.toast_undo = undo.map(|undo| (now, undo));
        }
        Err(e) if !call.rule_form => {
            d.toast = Some((e.clone(), false, now));
            d.toast_rule = None;
        }
        Err(_) => {}
    }
    if call.rule_form {
        d.rule_form_result = Some(result.map(|_| ()));
    }
}

/// Removes rules as one change, with one "Undo" for all of them.
async fn remove_rules(client: &Client, data: &Shared, ids: &[u64], done: String) {
    let before = match client.get::<nwl_core::api::Backup>("/api/export").await {
        Ok(b) => b,
        Err(e) => {
            lock(data).toast = Some((e, false, Instant::now()));
            return;
        }
    };
    let mut after = before;
    after.rules.retain(|r| !ids.contains(&r.id));
    let body = serde_json::to_value(after).ok();
    let call = Call { bulk: true, ..Call::new("POST", "/api/import?mode=replace", body, done) };
    run_call(client, data, call).await;
}

/// Applies a request; whether to poll right away is up to the caller.
async fn handle(client: &Client, data: &Shared, request: Request, timers: &mut Timers) {
    match request {
        Request::Usage(days) => {
            lock(data).usage_days = days;
            timers.usage_due = Instant::now();
            fetch_view(client, data, timers).await;
        }
        Request::Remotes(app) => {
            {
                let mut d = lock(data);
                d.remotes.clear();
                d.remotes_app = app;
            }
            fetch_view(client, data, timers).await;
        }
        Request::History(query) => {
            {
                let mut d = lock(data);
                d.history = None;
                d.history_query = query;
            }
            timers.history_due = Instant::now();
            fetch_view(client, data, timers).await;
        }
        Request::Call(call) => run_call(client, data, call).await,
        Request::Simulate(req) => {
            let body = serde_json::to_value(&req).ok();
            let result = client.call("POST", "/api/simulate", body).await.and_then(|v| {
                serde_json::from_value(v).map_err(|e| format!("unexpected answer from the daemon: {e}"))
            });
            lock(data).simulation = Some(result);
        }
        Request::Preview(change) => {
            let result = client.call("POST", "/api/preview", Some(change)).await.and_then(|v| {
                serde_json::from_value(v).map_err(|e| format!("unexpected answer from the daemon: {e}"))
            });
            lock(data).preview = Some(result);
        }
        Request::RemoveRules(ids, done) => remove_rules(client, data, &ids, done).await,
        Request::Capabilities => {
            let result = client.get("/api/capabilities").await;
            lock(data).capabilities = Some(result);
        }
    }
}

/// When the slower views are next refreshed.
struct Timers {
    usage_due: Instant,
    history_due: Instant,
}

impl Timers {
    fn new() -> Self {
        Self { usage_due: Instant::now(), history_due: Instant::now() }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub fn spawn_poller(
    client: Client,
    data: Shared,
    repaint: impl Fn() + Send + 'static,
) -> mpsc::Sender<Request> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("poller".into())
        .spawn(move || {
            let mut timers = Timers::new();
            loop {
                // The native client blocks, so these futures complete in one poll.
                pollster::block_on(poll(&client, &data, &mut timers));
                repaint();
                match rx.recv_timeout(Duration::from_secs(1)) {
                    Ok(request) => {
                        pollster::block_on(handle(&client, &data, request, &mut timers));
                        repaint();
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => return,
                }
            }
        })
        .expect("spawn poller thread");
    tx
}

#[cfg(target_arch = "wasm32")]
pub fn spawn_poller(client: Client, data: Shared, repaint: impl Fn() + 'static) -> mpsc::Sender<Request> {
    let (tx, rx) = mpsc::channel();
    wasm_bindgen_futures::spawn_local(async move {
        let mut timers = Timers::new();
        loop {
            poll(&client, &data, &mut timers).await;
            repaint();
            // Wait for the next second, or less if the UI asks for something.
            let next = Instant::now() + Duration::from_secs(1);
            while Instant::now() < next {
                match rx.try_recv() {
                    Ok(request) => {
                        handle(&client, &data, request, &mut timers).await;
                        repaint();
                        break;
                    }
                    Err(mpsc::TryRecvError::Empty) => crate::client::sleep(50).await,
                    Err(mpsc::TryRecvError::Disconnected) => return,
                }
            }
        }
    });
    tx
}

/// Fetches what only the open view shows: an app's hosts, history, usage.
async fn fetch_view(client: &Client, data: &Shared, timers: &mut Timers) {
    let remotes_app = lock(data).remotes_app.clone();
    if let Some(app) = &remotes_app {
        let path = format!("/api/remotes?limit=20&app={}", crate::client::encode(&app.0));
        let remotes: Option<Vec<RemoteView>> = client.get(&path).await.ok();
        let mut d = lock(data);
        // Ignore a response for an app that is no longer selected.
        if let Some(r) = remotes.filter(|_| d.remotes_app == remotes_app) {
            d.remotes = r;
        }
    }
    // These change slowly (minute buckets): refresh every 10 s.
    let history_query = lock(data).history_query.clone();
    if let Some((range, app)) = history_query.as_ref().filter(|_| Instant::now() >= timers.history_due) {
        let range =
            serde_json::to_value(range).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default();
        let mut path = format!("/api/history?range={range}");
        if let Some(a) = app {
            path += &format!("&app={}", crate::client::encode(&a.0));
        }
        if let Ok(h) = client.get::<HistoryView>(&path).await {
            timers.history_due = Instant::now() + Duration::from_secs(10);
            let mut d = lock(data);
            if d.history_query == history_query {
                d.history = Some(h);
            }
        }
    }
    if lock(data).usage_days > 0 && Instant::now() >= timers.usage_due {
        let days = lock(data).usage_days.max(7);
        if let Ok(u) = client.get::<Vec<UsageDay>>(&format!("/api/usage?days={days}")).await {
            timers.usage_due = Instant::now() + Duration::from_secs(10);
            let mut d = lock(data);
            d.usage = u;
            d.usage_got = days;
        }
    }
}

async fn poll(client: &Client, data: &Shared, timers: &mut Timers) {
    let overview: Overview = match client.get("/api/overview").await {
        Ok(o) => o,
        Err(e) => {
            let mut d = lock(data);
            d.misses += 1;
            // One missed answer (a busy moment, a restart) isn't worth
            // replacing the whole window over.
            if d.misses >= MISSES || crate::client::needs_sign_in(&e) {
                d.connected = false;
            }
            d.error = Some(e);
            return;
        }
    };
    let primed = lock(data).primed;
    // History endpoints are only needed once, to fill the graphs on start.
    let initial = if primed {
        None
    } else {
        let system: Vec<(u64, u64)> = client.get("/api/system/history").await.unwrap_or_default();
        let apps: Vec<AppView> = client.get("/api/apps").await.unwrap_or_default();
        Some((system, apps))
    };
    // Who is signed in: asked once (a new sign-in starts a new session).
    let session: Option<nwl_core::api::SessionInfo> =
        if !primed || lock(data).session.is_none() { client.get("/api/session").await.ok() } else { None };
    let status: Option<Status> = client.get("/api/status").await.ok();
    // What works on this computer, to warn before a rule that can't: once.
    if lock(data).capabilities.is_none() {
        let result = client.get("/api/capabilities").await;
        lock(data).capabilities = Some(result);
    }
    let settings: Option<nwl_core::api::DaemonSettings> = client.get("/api/settings").await.ok();
    let rules: Option<Vec<Rule>> = client.get("/api/rules").await.ok();
    let connections: Option<Vec<ConnView>> = client.get("/api/connections").await.ok();
    let last_event = lock(data).last_event;
    let events: Option<Vec<Event>> = if overview.last_event > last_event {
        client.get(&format!("/api/events?after={last_event}")).await.ok()
    } else {
        None
    };
    fetch_view(client, data, timers).await;

    let (notifications, missing) = {
        let mut d = lock(data);
        d.connected = true;
        d.misses = 0;
        d.error = None;
        if session.is_some() {
            d.session = session;
        }
        if let Some((system, apps)) = initial {
            d.system = system.into_iter().rev().take(HISTORY).rev().collect();
            for a in apps {
                let h: VecDeque<_> = a.history.iter().copied().rev().take(SPARK).rev().collect();
                d.app_history.insert(a.app, h);
            }
            d.primed = true;
        } else if overview.mono_ms != d.last_mono {
            let sample = (overview.system.rate_up, overview.system.rate_down);
            Data::push(&mut d.system, sample, HISTORY);
            for a in &overview.apps {
                let h = d.app_history.entry(a.app.clone()).or_default();
                Data::push(h, (a.rate_up, a.rate_down), SPARK);
            }
        }
        d.last_mono = overview.mono_ms;
        let live: std::collections::HashSet<&AppId> = overview.apps.iter().map(|a| &a.app).collect();
        d.app_history.retain(|k, _| live.contains(k));
        let notify_after = *d.notify_after.get_or_insert(overview.last_event);
        let mut notifications = Vec::new();
        // Up to date even if there were none (ids don't start from zero).
        if events.is_some() {
            d.last_event = d.last_event.max(overview.last_event);
        }
        for e in events.unwrap_or_default() {
            if e.id > notify_after && d.notify.wants(&e.kind) {
                if let Some((title, body)) = crate::notify::text(&e.kind) {
                    notifications.push((title, body, crate::notify::buttons(&e.kind)));
                }
            }
            d.last_event = d.last_event.max(e.id);
            d.events.insert(0, e);
        }
        d.events.truncate(500);
        if let Some(s) = status {
            d.status = Some(s);
        }
        if settings.is_some() {
            d.settings = settings;
        }
        if let Some(r) = rules {
            d.rules = r;
        }
        if let Some(c) = connections {
            d.connections = c;
        }
        // Apps whose icon to fetch, a few per tick.
        let missing: Vec<AppId> = overview
            .apps
            .iter()
            .filter(|a| a.icon && !d.icons.contains_key(&a.app))
            .map(|a| a.app.clone())
            .take(4)
            .collect();
        d.overview = Some(overview);
        (notifications, missing)
    };
    // Shown outside the lock: talking to the notification service can take
    // a moment and the UI must not wait for it.
    #[cfg(not(target_arch = "wasm32"))]
    for (title, body, buttons) in notifications {
        let result = match buttons {
            Some((app, name, buttons)) => {
                let (client, data) = (client.clone(), data.clone());
                crate::notify::show_with_buttons(&title, &body, buttons, move |action| {
                    run_action(&client, &data, app, name, action)
                })
            }
            None => crate::notify::show(&title, &body),
        };
        lock(data).notify_error = result.err();
    }
    // The browser shows no notifications (the setting is off there).
    #[cfg(target_arch = "wasm32")]
    drop(notifications);
    // Icons of apps that have one, a few per tick.
    for app in missing {
        let icon =
            client.get_bytes(&format!("/api/icon?app={}", crate::client::encode(&app.0))).await.ok().map(
                |(bytes, kind)| {
                    let ext = if kind.contains("svg") { "svg" } else { "png" };
                    let uri = format!("bytes://nwl-icon/{}.{ext}", crate::client::encode(&app.0));
                    (uri, Arc::from(bytes))
                },
            );
        lock(data).icons.insert(app, icon);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nwl_core::api::{Role, SessionInfo};

    #[test]
    fn controls_follow_the_signed_in_role() {
        let rule = |owner: Option<u32>| -> Rule {
            let mut r: Rule = serde_json::from_str(r#"{"action":{"type":"block"}}"#).unwrap();
            r.owner = owner;
            r
        };
        let (admins, mine, someone_elses) = (rule(None), rule(Some(1000)), rule(Some(1001)));
        let mut d = Data::default();
        assert!(d.is_admin() && d.may_change(&admins), "unknown: as before (the daemon checks)");

        d.session = Some(SessionInfo { role: Role::Member, user: "ana".into(), uid: Some(1000) });
        assert!(!d.is_admin() && d.may_add_rules());
        assert!(d.may_change(&mine));
        assert!(!d.may_change(&admins) && !d.may_change(&someone_elses));

        d.session = Some(SessionInfo { role: Role::Viewer, user: "bo".into(), uid: Some(1002) });
        assert!(!d.may_add_rules() && !d.may_change(&mine) && !d.may_change(&admins));

        d.session = Some(SessionInfo { role: Role::Admin, user: "root".into(), uid: Some(0) });
        assert!(d.may_change(&mine) && d.may_change(&someone_elses) && d.may_change(&admins));
    }

    #[test]
    fn changes_can_be_undone() {
        let rules = serde_json::json!([{"id": 1, "action": {"type": "allow"}},
            {"id": 2, "name": "Limit steam", "action": {"type": "limit", "download": 5}, "expires_at": 9}]);
        let d = Data { rules: serde_json::from_value(rules).unwrap(), ..Data::default() };
        let undo = |method, path: &str| undo_of(&d, &Call::new(method, path, None, ""));
        let u = undo("DELETE", "/api/rules/2").unwrap();
        assert_eq!((u.method, u.path.as_str()), ("POST", "/api/rules?index=1"), "back at its place");
        let u = undo("PUT", "/api/rules/2").unwrap();
        assert_eq!((u.method, u.path.as_str()), ("PUT", "/api/rules/2"));
        assert_eq!(u.body.unwrap()["expires_at"], 9, "as it was, with its end");
        let u = undo("POST", "/api/rules/2/move").unwrap();
        assert_eq!(u.body.unwrap()["index"], 1);
        assert!(undo("POST", "/api/connections/close").is_none(), "a closed connection stays closed");
        assert!(undo("DELETE", "/api/rules/7").is_none());
    }
}
