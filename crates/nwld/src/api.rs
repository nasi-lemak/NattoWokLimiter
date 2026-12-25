//! HTTP API and the embedded web dashboard (the desktop app compiled to
//! WebAssembly; see `build.rs`).
//!
//! The API controls a firewall, so:
//! * it only listens on loopback;
//! * every `/api` request needs a session (see `auth`): a bearer token for the
//!   CLI and desktop app, a cookie for the browser. Reading needs the viewer
//!   role, changing anything the admin role;
//! * the `Host` header must name a loopback host (defeats DNS rebinding);
//! * state-changing requests must carry an `X-NWL-Client` header, which a
//!   cross-origin page cannot add without a CORS preflight we never approve,
//!   and cross-site requests are refused outright (defeats CSRF);
//! * responses carry a Content Security Policy, `nosniff`, no framing and no
//!   caching of API data.

use crate::auth::{self, Sessions};
use crate::engine::Engine;
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use nwl_core::api::Role;
use nwl_core::model::ConnKey;
use nwl_core::rules::{Rule, RuleError};
use serde::Deserialize;
use serde_json::json;
use std::convert::Infallible;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Instant;
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::{Stream, StreamExt};

/// The web dashboard's files, gzip-compressed (from `build.rs`).
mod web {
    include!(concat!(env!("OUT_DIR"), "/web.rs"));
}
pub const CLIENT_HEADER: &str = "x-nwl-client";

/// Messages from the API to the engine thread.
#[derive(Debug)]
pub enum Wake {
    /// Rules changed: re-apply enforcement now instead of at the next tick.
    Reapply,
    /// Close a connection (the monitor lives on the engine thread); the
    /// outcome goes back on the channel.
    Close(ConnKey, mpsc::Sender<Result<(), String>>),
    Shutdown,
}

/// Wakes the engine thread. Re-apply requests are coalesced: at most one
/// is queued however fast rules change.
#[derive(Clone)]
pub struct Waker {
    tx: mpsc::Sender<Wake>,
    reapply_queued: Arc<std::sync::atomic::AtomicBool>,
}

impl Waker {
    pub fn new(tx: mpsc::Sender<Wake>) -> Self {
        Self { tx, reapply_queued: Default::default() }
    }

    /// The flag the engine thread clears when it takes a re-apply request.
    pub fn reapply_flag(&self) -> Arc<std::sync::atomic::AtomicBool> {
        self.reapply_queued.clone()
    }

    pub fn reapply(&self) {
        if !self.reapply_queued.swap(true, std::sync::atomic::Ordering::SeqCst) {
            let _ = self.tx.send(Wake::Reapply);
        }
    }

    pub fn send(&self, wake: Wake) -> Result<(), mpsc::SendError<Wake>> {
        self.tx.send(wake)
    }
}

#[derive(Clone)]
pub struct AppState {
    pub engine: Arc<Mutex<Engine>>,
    pub updates: broadcast::Sender<Arc<str>>,
    pub wake: Waker,
    pub started: Instant,
    /// Flips to `true` on shutdown so long-lived streams end and graceful
    /// shutdown can complete.
    pub shutdown: tokio::sync::watch::Receiver<bool>,
    pub sessions: Arc<Sessions>,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/boot.js", get(|| async { ([(header::CONTENT_TYPE, "text/javascript")], BOOT) }))
        .route("/login", get(login))
        .route("/api/health", get(health))
        .route("/api/session", get(whoami).delete(logout))
        .route("/nattowok.js", get(|| async { gzipped("text/javascript", web::JS) }))
        .route("/nattowok_bg.wasm", get(|| async { gzipped("application/wasm", web::WASM) }))
        .route("/favicon.png", get(|| async { ([(header::CONTENT_TYPE, "image/png")], FAVICON) }))
        .route("/api/status", get(status))
        .route("/api/overview", get(overview))
        .route("/api/apps", get(apps))
        .route("/api/connections", get(connections))
        .route("/api/connections/close", post(close_connection))
        .route("/api/system/history", get(system_history))
        .route("/api/rules", get(list_rules).post(add_rule))
        .route("/api/rules/:id", put(replace_rule).delete(remove_rule))
        .route("/api/rules/:id/move", post(move_rule))
        .route("/api/rules/:id/confirm", post(confirm_rule))
        .route("/api/pause", post(pause))
        .route("/api/network", get(network).put(set_network))
        .route("/api/icon", get(icon))
        .route("/api/settings", get(settings).put(set_settings))
        .route("/api/prompts", get(prompts))
        .route("/api/prompts/answer", post(answer))
        .route("/api/export", get(export))
        .route("/api/import", post(import))
        .route("/api/quotas", get(quotas))
        .route("/api/capabilities", get(capabilities))
        .route("/api/simulate", post(simulate))
        .route("/api/preview", post(preview))
        .route("/api/events", get(events))
        .route("/api/usage", get(usage))
        .route("/api/remotes", get(remotes))
        .route("/api/history", get(history))
        .route("/api/history.csv", get(history_csv))
        .route("/api/usage.csv", get(usage_csv))
        .route("/api/stream", get(stream))
        .layer(middleware::from_fn_with_state(state.clone(), guard))
        .layer(middleware::from_fn(headers))
        .layer(axum::extract::DefaultBodyLimit::max(1 << 20))
        .with_state(state)
}

fn is_loopback_host(host: &str) -> bool {
    let name = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host.rsplit_once(':').map_or(host, |(h, _)| h)
    };
    matches!(name, "localhost" | "127.0.0.1" | "::1")
}

/// Paths anyone on this computer may load: the dashboard's own files, the
/// login exchange and a liveness check.
fn is_public(path: &str) -> bool {
    matches!(
        path,
        "/" | "/boot.js" | "/nattowok.js" | "/nattowok_bg.wasm" | "/favicon.png" | "/login" | "/api/health"
    )
}

/// The role a request needs.
fn required_role(method: &Method, path: &str) -> Role {
    let safe = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
    // Signing yourself out and trying a connection against the rules (it
    // changes nothing) are allowed to every session.
    if safe || path == "/api/session" || path == "/api/simulate" || path == "/api/preview" {
        Role::Viewer
    } else if path == "/api/rules" || path.starts_with("/api/rules/") {
        // Members manage their own rules; each handler checks which.
        Role::Member
    } else {
        Role::Admin
    }
}

async fn guard(State(s): State<AppState>, mut req: Request, next: Next) -> Response {
    let host = req.headers().get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("");
    if !is_loopback_host(host) {
        return error(StatusCode::FORBIDDEN, "requests must address localhost");
    }
    // Browsers say where a request comes from; other sites never get in.
    let site = req.headers().get("sec-fetch-site").and_then(|v| v.to_str().ok()).unwrap_or("");
    if site == "cross-site" && req.uri().path() != "/" {
        return error(StatusCode::FORBIDDEN, "cross-site requests are not allowed");
    }
    let safe = matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if !safe && !req.headers().contains_key(CLIENT_HEADER) {
        return error(StatusCode::FORBIDDEN, "missing X-NWL-Client header");
    }
    let path = req.uri().path().to_string();
    if is_public(&path) {
        return next.run(req).await;
    }
    let Some(session) = auth::token_from(req.headers()).and_then(|t| s.sessions.check(t)) else {
        return error(StatusCode::UNAUTHORIZED, SIGN_IN);
    };
    if session.role < required_role(req.method(), &path) {
        return error(
            StatusCode::FORBIDDEN,
            match session.role {
                Role::Member => "this account can change only its own blocks, limits and quotas",
                _ => "this account can watch but not change anything",
            },
        );
    }
    req.extensions_mut().insert(session);
    next.run(req).await
}

/// What clients show when they need a session.
pub const SIGN_IN: &str =
    "sign in required: open the dashboard from the NattoWok Limiter app or run `nwl dashboard`";

/// Security headers on every response.
async fn headers(req: Request, next: Next) -> Response {
    let api = req.uri().path().starts_with("/api/");
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, header::HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, header::HeaderValue::from_static("DENY"));
    h.insert(header::REFERRER_POLICY, header::HeaderValue::from_static("no-referrer"));
    h.insert("cross-origin-resource-policy", header::HeaderValue::from_static("same-origin"));
    if !h.contains_key(header::CONTENT_SECURITY_POLICY) {
        h.insert(header::CONTENT_SECURITY_POLICY, header::HeaderValue::from_static(CSP));
    }
    if api && !h.contains_key(header::CACHE_CONTROL) {
        h.insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    }
    resp
}

/// The dashboard runs its own module and WebAssembly and talks only to
/// this daemon.
const CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; \
                   img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; base-uri 'none'; \
                   form-action 'none'; frame-ancestors 'none'";

/// Icons are untrusted files (SVG can hold script): shown as images only.
const ICON_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; sandbox";

async fn health(State(s): State<AppState>) -> Response {
    Json(json!({ "ok": true, "version": env!("CARGO_PKG_VERSION"), "uptime_s": s.started.elapsed().as_secs() }))
        .into_response()
}

/// The caller's session (`GET /api/session`).
async fn whoami(axum::Extension(session): axum::Extension<auth::Session>) -> Response {
    Json(nwl_core::api::SessionInfo { role: session.role, user: session.user, uid: session.uid })
        .into_response()
}

/// Signs this session out (`DELETE /api/session`).
async fn logout(State(s): State<AppState>, req: Request) -> Response {
    if let Some(token) = auth::token_from(req.headers()) {
        s.sessions.revoke(token);
    }
    let mut resp = Json(json!({ "ok": true })).into_response();
    if let Ok(v) = format!("{}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0", auth::COOKIE).parse() {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    resp
}

#[derive(Deserialize)]
struct LoginQuery {
    #[serde(default)]
    code: String,
}

/// Exchanges a one-time code (from the `login` channel) for a session cookie.
async fn login(State(s): State<AppState>, Query(q): Query<LoginQuery>) -> Response {
    let Some(token) = s.sessions.redeem(&q.code) else {
        return (StatusCode::UNAUTHORIZED, Html(LOGIN_EXPIRED)).into_response();
    };
    let cookie = format!("{}={token}; Path=/; HttpOnly; SameSite=Strict", auth::COOKIE);
    let mut resp = (StatusCode::SEE_OTHER, [(header::LOCATION, "/")]).into_response();
    if let Ok(v) = cookie.parse() {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    resp.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    resp
}

const LOGIN_EXPIRED: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>NattoWok Limiter</title></head>
<body style="font: 15px system-ui, sans-serif; max-width: 40em; margin: 3em auto; line-height: 1.5">
<h1>This sign-in link has expired</h1>
<p>Sign-in links work once, for a minute. Open the dashboard again from the NattoWok Limiter app
(<b>Open in browser</b>), or run <code>nwl dashboard</code>.</p>
</body></html>
"#;

const FAVICON: &[u8] = include_bytes!("../../../packaging/icons/nattowok-limiter-64.png");

/// The page that runs the dashboard: a canvas and the module that starts the
/// app in it.
const INDEX: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NattoWok Limiter</title>
<link rel="icon" href="/favicon.png">
<style>
  html, body { margin: 0; height: 100%; overflow: hidden; background: #1b1b1b; }
  canvas { display: block; width: 100%; height: 100%; }
  #status { position: absolute; inset: 0; display: grid; place-items: center;
            color: #aaa; font: 15px system-ui, sans-serif; pointer-events: none; }
</style>
</head>
<body>
<canvas id="nattowok"></canvas>
<div id="status">Loading NattoWok Limiter…</div>
<script type="module" src="/boot.js"></script>
</body>
</html>
"#;

/// Starts the dashboard (a file, so the CSP needs no inline script).
const BOOT: &str = r#"import init from "/nattowok.js";
init({ module_or_path: "/nattowok_bg.wasm" }).then(() => document.getElementById("status").remove())
  .catch(e => { document.getElementById("status").textContent = "The dashboard failed to load: " + e; });
"#;

/// Shown when nwld was built without the dashboard.
const NOT_BUILT: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>NattoWok Limiter</title>
<link rel="icon" href="/favicon.png"></head>
<body style="font: 15px system-ui, sans-serif; max-width: 40em; margin: 3em auto; line-height: 1.5">
<h1>NattoWok Limiter</h1>
<p>nwld is running, but this build does not include the web dashboard. Use the desktop app
(<code>nattowok-limiter</code>) or the CLI (<code>nwl</code>), or rebuild nwld with the dashboard:</p>
<pre>rustup target add wasm32-unknown-unknown
cargo xtask web
cargo build --release</pre>
</body></html>
"#;

async fn index() -> Html<&'static str> {
    Html(if web::BUILT { INDEX } else { NOT_BUILT })
}

/// A file stored gzip-compressed; every browser accepts that encoding.
fn gzipped(content_type: &'static str, body: &'static [u8]) -> Response {
    if body.is_empty() {
        return error(StatusCode::NOT_FOUND, "the web dashboard is not built into this nwld");
    }
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CONTENT_ENCODING, "gzip"),
            // Revalidate: a new nwld may bring a new dashboard.
            (header::CACHE_CONTROL, "no-cache"),
        ],
        body,
    )
        .into_response()
}

fn error(code: StatusCode, message: &str) -> Response {
    (code, Json(json!({ "error": message }))).into_response()
}

fn rule_error(e: RuleError) -> Response {
    let code = match e {
        RuleError::NotFound(_) => StatusCode::NOT_FOUND,
        RuleError::Invalid { .. } => StatusCode::UNPROCESSABLE_ENTITY,
    };
    error(code, &e.to_string())
}

impl AppState {
    fn engine(&self) -> std::sync::MutexGuard<'_, Engine> {
        self.engine.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn reapply(&self) {
        self.wake.reapply();
    }
}

async fn status(State(s): State<AppState>) -> impl IntoResponse {
    // One lock: a second `s.engine()` in the same expression would deadlock.
    let engine = s.engine();
    let mut enforcement = engine.status.clone();
    enforcement.policy_version = engine.policy_version();
    Json(nwl_core::api::Status {
        version: env!("CARGO_PKG_VERSION").to_string(),
        uptime_secs: s.started.elapsed().as_secs(),
        enforcement,
        geoip: engine.geo_sources(),
    })
}

async fn overview(State(s): State<AppState>) -> impl IntoResponse {
    Json(s.engine().overview())
}

async fn apps(State(s): State<AppState>) -> impl IntoResponse {
    Json(s.engine().apps())
}

#[derive(Deserialize)]
struct ConnQuery {
    app: Option<String>,
}

async fn connections(State(s): State<AppState>, Query(q): Query<ConnQuery>) -> impl IntoResponse {
    Json(s.engine().connections(q.app.as_deref()))
}

async fn system_history(State(s): State<AppState>) -> impl IntoResponse {
    Json(s.engine().system_history())
}

async fn list_rules(State(s): State<AppState>) -> impl IntoResponse {
    Json(s.engine().rules.rules.clone())
}

#[derive(Deserialize)]
struct AddQuery {
    /// Insert at this position instead of at the end (e.g. to undo a delete).
    index: Option<usize>,
    /// Undo the change after this many seconds unless confirmed.
    confirm: Option<u64>,
}

#[derive(Deserialize)]
struct ConfirmQuery {
    /// Undo the change after this many seconds unless confirmed.
    confirm: Option<u64>,
}

/// The confirmation window asked for, or the reason it can't be used.
fn confirm_window(secs: Option<u64>) -> Result<Option<u64>, String> {
    let range = nwl_core::rules::CONFIRM_SECS;
    match secs {
        Some(s) if !range.contains(&s) => {
            Err(format!("confirm: {} to {} seconds", range.start(), range.end()))
        }
        other => Ok(other),
    }
}

async fn simulate(State(s): State<AppState>, Json(req): Json<nwl_core::api::SimulateRequest>) -> Response {
    if req.app.trim().is_empty() || req.app.len() > 4096 {
        return error(StatusCode::BAD_REQUEST, "`app` is the program's path or name");
    }
    Json(s.engine().simulate(&req)).into_response()
}

/// What a rule change would do to the connections open now; nothing is
/// changed. Anyone signed in may ask; a member's change is previewed as it
/// would be made (their uid, their rules only).
async fn preview(
    State(s): State<AppState>,
    axum::Extension(caller): axum::Extension<auth::Session>,
    Json(change): Json<nwl_core::api::RuleChange>,
) -> Response {
    use nwl_core::api::RuleChange;
    let engine = s.engine();
    let change = if caller.role >= Role::Admin {
        change
    } else {
        let checked = |id, rule| checked(&engine, &caller, id, rule);
        let result = match change {
            RuleChange::Add { rule, index } => checked(None, Some(rule))
                .map(|r| RuleChange::Add { rule: r.expect("a rule was given"), index }),
            RuleChange::Replace { id, rule } => checked(Some(id), Some(rule))
                .map(|r| RuleChange::Replace { id, rule: r.expect("a rule was given") }),
            RuleChange::Remove { id } => checked(Some(id), None).map(|_| RuleChange::Remove { id }),
            RuleChange::Move { id, index } => checked(Some(id), None).map(|_| RuleChange::Move { id, index }),
            RuleChange::All { .. } => Err("only administrators can replace every rule".into()),
        };
        match result {
            Ok(change) => change,
            Err(refused) => return error(StatusCode::FORBIDDEN, &refused),
        }
    };
    match engine.preview(change) {
        Ok(p) => Json(p).into_response(),
        Err(e) => rule_error(e),
    }
}

async fn capabilities(State(s): State<AppState>) -> Response {
    Json(s.engine().capabilities.clone()).into_response()
}

/// For a member, whether they may do this with rule `id` (`None`: add one),
/// and the rule as it will be stored (a refusal says why); for an administrator, the rule as sent
/// (a new one owned by nobody).
fn checked(
    engine: &crate::engine::Engine,
    caller: &auth::Session,
    id: Option<nwl_core::rules::RuleId>,
    rule: Option<Rule>,
) -> Result<Option<Rule>, String> {
    if caller.role >= Role::Admin {
        return Ok(rule.map(|mut r| {
            if id.is_none() {
                r.owner = None;
            }
            r
        }));
    }
    let Some(uid) = caller.uid else {
        return Err("this account can watch but not change anything".into());
    };
    engine.member_rule(uid, id, rule)
}

async fn add_rule(
    State(s): State<AppState>,
    axum::Extension(caller): axum::Extension<auth::Session>,
    Query(q): Query<AddQuery>,
    Json(rule): Json<Rule>,
) -> Response {
    let confirm = match confirm_window(q.confirm) {
        Ok(c) => c,
        Err(reason) => return (StatusCode::BAD_REQUEST, reason).into_response(),
    };
    let result = {
        let mut engine = s.engine();
        let rule = match checked(&engine, &caller, None, Some(rule)) {
            Ok(rule) => rule.expect("a rule was given"),
            Err(refused) => return error(StatusCode::FORBIDDEN, &refused),
        };
        engine
            .add_rule(rule)
            .and_then(|id| match q.index {
                Some(index) => engine.move_rule(id, index).map(|()| id),
                None => Ok(id),
            })
            .and_then(|id| match confirm {
                Some(secs) => engine.require_confirmation(id, secs, None).map(|()| id),
                None => Ok(id),
            })
    };
    match result {
        Ok(id) => {
            s.reapply();
            let rule = s.engine().rules.get(id).cloned();
            (StatusCode::CREATED, Json(rule)).into_response()
        }
        Err(e) => rule_error(e),
    }
}

async fn replace_rule(
    State(s): State<AppState>,
    axum::Extension(caller): axum::Extension<auth::Session>,
    Path(id): Path<u64>,
    Query(q): Query<ConfirmQuery>,
    Json(rule): Json<Rule>,
) -> Response {
    let confirm = match confirm_window(q.confirm) {
        Ok(c) => c,
        Err(reason) => return (StatusCode::BAD_REQUEST, reason).into_response(),
    };
    let result = {
        let mut engine = s.engine();
        let rule = match checked(&engine, &caller, Some(id), Some(rule)) {
            Ok(rule) => rule.expect("a rule was given"),
            Err(refused) => return error(StatusCode::FORBIDDEN, &refused),
        };
        let before = engine.rules.get(id).cloned();
        engine.replace_rule(id, rule).and_then(|()| match confirm {
            Some(secs) => engine.require_confirmation(id, secs, before),
            None => Ok(()),
        })
    };
    match result {
        Ok(()) => {
            s.reapply();
            Json(s.engine().rules.get(id).cloned()).into_response()
        }
        Err(e) => rule_error(e),
    }
}

async fn confirm_rule(
    State(s): State<AppState>,
    axum::Extension(caller): axum::Extension<auth::Session>,
    Path(id): Path<u64>,
) -> Response {
    let result = {
        let mut engine = s.engine();
        if let Err(refused) = checked(&engine, &caller, Some(id), None) {
            return error(StatusCode::FORBIDDEN, &refused);
        }
        engine.confirm_rule(id)
    };
    match result {
        Ok(_) => Json(s.engine().rules.get(id).cloned()).into_response(),
        Err(e) => rule_error(e),
    }
}

async fn remove_rule(
    State(s): State<AppState>,
    axum::Extension(caller): axum::Extension<auth::Session>,
    Path(id): Path<u64>,
) -> Response {
    let result = {
        let mut engine = s.engine();
        if let Err(refused) = checked(&engine, &caller, Some(id), None) {
            return error(StatusCode::FORBIDDEN, &refused);
        }
        engine.remove_rule(id)
    };
    match result {
        Ok(rule) => {
            s.reapply();
            Json(rule).into_response()
        }
        Err(e) => rule_error(e),
    }
}

#[derive(Deserialize)]
struct PauseBody {
    paused: bool,
}

/// Pauses or resumes all rules.
async fn pause(State(s): State<AppState>, Json(body): Json<PauseBody>) -> Response {
    s.engine().set_paused(body.paused);
    s.reapply();
    Json(s.engine().status.clone()).into_response()
}

async fn settings(State(s): State<AppState>) -> impl IntoResponse {
    Json(s.engine().settings())
}

async fn set_settings(
    State(s): State<AppState>,
    axum::Extension(caller): axum::Extension<auth::Session>,
    Json(settings): Json<nwl_core::api::DaemonSettings>,
) -> Response {
    let bad_group = |g: &String| {
        g.is_empty() || g.len() > 64 || !g.chars().all(|c| c.is_alphanumeric() || "-_.$".contains(c))
    };
    if settings.admin_groups.len() > 32 || settings.admin_groups.iter().any(bad_group) {
        return error(StatusCode::UNPROCESSABLE_ENTITY, "admin groups must be up to 32 plain group names");
    }
    let before = s.engine().settings();
    let access_changed = before.admin_groups != settings.admin_groups
        || before.local_viewers != settings.local_viewers
        || before.local_members != settings.local_members;
    let result = s.engine().set_settings(settings);
    match result {
        Ok(()) => {
            if access_changed {
                // Everyone else signs in again and gets the role the new
                // settings give them.
                s.sessions.retain(|session| session.user == caller.user);
                tracing::info!("{} changed who may use the API; other sessions signed out", caller.user);
            }
            s.reapply();
            Json(s.engine().settings()).into_response()
        }
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &format!("saving settings: {e:#}")),
    }
}

async fn prompts(State(s): State<AppState>) -> impl IntoResponse {
    Json(s.engine().prompts())
}

#[derive(Deserialize)]
struct AnswerBody {
    app: nwl_core::model::AppId,
    answer: nwl_core::api::Answer,
}

/// Allows or blocks an app that is waiting for an answer.
async fn answer(State(s): State<AppState>, Json(body): Json<AnswerBody>) -> Response {
    let result = s.engine().answer(&body.app, body.answer);
    match result {
        Ok(()) => {
            s.reapply();
            Json(s.engine().prompts()).into_response()
        }
        Err(e) => error(StatusCode::NOT_FOUND, &e),
    }
}

/// A backup file download.
async fn export(State(s): State<AppState>) -> Response {
    let backup = s.engine().export();
    let name = format!("nattowok-backup-{}.json", chrono::Local::now().format("%Y-%m-%d"));
    ([(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\""))], Json(backup))
        .into_response()
}

#[derive(Deserialize)]
struct ImportQuery {
    /// `merge` adds what's missing; otherwise the backup replaces everything.
    mode: Option<String>,
}

async fn import(
    State(s): State<AppState>,
    Query(q): Query<ImportQuery>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    // Checked here rather than by the extractor, for a message people understand.
    if body["format"] != nwl_core::api::BACKUP_FORMAT {
        return error(StatusCode::UNPROCESSABLE_ENTITY, "this is not a NattoWok Limiter backup");
    }
    let backup: nwl_core::api::Backup = match serde_json::from_value(body) {
        Ok(b) => b,
        Err(e) => return error(StatusCode::UNPROCESSABLE_ENTITY, &format!("the backup is damaged: {e}")),
    };
    let merge = q.mode.as_deref() == Some("merge");
    let result = s.engine().import(backup, merge);
    match result {
        Ok(r) => {
            s.reapply();
            Json(r).into_response()
        }
        Err(e) => error(StatusCode::UNPROCESSABLE_ENTITY, &e),
    }
}

/// Closes one connection; the app sees it reset.
async fn close_connection(State(s): State<AppState>, Json(key): Json<ConnKey>) -> Response {
    let (tx, rx) = mpsc::channel();
    if s.wake.send(Wake::Close(key, tx)).is_err() {
        return error(StatusCode::SERVICE_UNAVAILABLE, "nwld is shutting down");
    }
    let reply = tokio::task::spawn_blocking(move || rx.recv_timeout(std::time::Duration::from_secs(5))).await;
    match reply {
        Ok(Ok(Ok(()))) => Json(json!({ "closed": true })).into_response(),
        Ok(Ok(Err(e))) => error(StatusCode::CONFLICT, &e),
        _ => error(StatusCode::GATEWAY_TIMEOUT, "closing the connection timed out"),
    }
}

#[derive(Deserialize)]
struct IconQuery {
    app: String,
}

/// An app's icon (PNG or SVG), if the catalog found one. Only files the
/// catalog chose are ever served: the query is a lookup key, not a path.
async fn icon(State(s): State<AppState>, Query(q): Query<IconQuery>) -> Response {
    let Some(path) = s.engine().icon(&q.app) else {
        return error(StatusCode::NOT_FOUND, "no icon for this app");
    };
    let svg = path.extension().is_some_and(|e| e == "svg");
    // Regular files of icon size only (the catalog already checked where
    // the file is).
    let read = std::fs::metadata(&path).and_then(|m| {
        if m.is_file() && m.len() <= nwl_platform::appinfo::MAX_ICON_BYTES {
            std::fs::read(&path)
        } else {
            Err(std::io::Error::other("not an icon file"))
        }
    });
    match read {
        Ok(bytes) => (
            [
                (header::CONTENT_TYPE, if svg { "image/svg+xml" } else { "image/png" }),
                (header::CACHE_CONTROL, "private, max-age=3600"),
                (header::CONTENT_SECURITY_POLICY, ICON_CSP),
            ],
            bytes,
        )
            .into_response(),
        Err(e) => error(StatusCode::NOT_FOUND, &format!("reading the icon: {e}")),
    }
}

async fn network(State(s): State<AppState>) -> impl IntoResponse {
    Json(s.engine().network_view())
}

#[derive(Deserialize)]
struct NetworkBody {
    /// Treat the current network as metered (`true`), not (`false`), or as
    /// detected (`null`).
    metered: Option<bool>,
}

async fn set_network(State(s): State<AppState>, Json(body): Json<NetworkBody>) -> Response {
    let result = s.engine().set_metered(body.metered);
    if let Err(e) = result {
        return error(StatusCode::INTERNAL_SERVER_ERROR, &format!("saving the network setting: {e:#}"));
    }
    s.reapply();
    Json(s.engine().network_view()).into_response()
}

#[derive(Deserialize)]
struct MoveBody {
    index: usize,
}

async fn move_rule(
    State(s): State<AppState>,
    axum::Extension(caller): axum::Extension<auth::Session>,
    Path(id): Path<u64>,
    Json(body): Json<MoveBody>,
) -> Response {
    let result = {
        let mut engine = s.engine();
        if let Err(refused) = checked(&engine, &caller, Some(id), None) {
            return error(StatusCode::FORBIDDEN, &refused);
        }
        engine.move_rule(id, body.index)
    };
    match result {
        Ok(()) => {
            s.reapply();
            Json(s.engine().rules.rules.clone()).into_response()
        }
        Err(e) => rule_error(e),
    }
}

async fn quotas(State(s): State<AppState>) -> impl IntoResponse {
    Json(s.engine().quota_status())
}

#[derive(Deserialize)]
struct EventsQuery {
    #[serde(default)]
    after: u64,
}

async fn events(State(s): State<AppState>, Query(q): Query<EventsQuery>) -> impl IntoResponse {
    Json(s.engine().events_since(q.after))
}

#[derive(Deserialize)]
struct RemotesQuery {
    app: Option<String>,
    limit: Option<usize>,
}

async fn remotes(State(s): State<AppState>, Query(q): Query<RemotesQuery>) -> impl IntoResponse {
    Json(s.engine().remotes(q.app.as_deref(), q.limit.unwrap_or(50).clamp(1, 1000)))
}

#[derive(Deserialize)]
struct HistoryQuery {
    range: Option<String>,
    app: Option<String>,
}

impl HistoryQuery {
    /// The requested range (default: day), or `None` if it is not one.
    fn range(&self) -> Option<nwl_core::history::Range> {
        match &self.range {
            None => Some(nwl_core::history::Range::Day),
            Some(r) => nwl_core::history::Range::parse(r),
        }
    }
}

fn bad_range() -> Response {
    error(StatusCode::BAD_REQUEST, "range must be hour, day, week, month or quarter")
}

async fn history(State(s): State<AppState>, Query(q): Query<HistoryQuery>) -> Response {
    match q.range() {
        Some(range) => Json(s.engine().history(range, q.app.as_deref())).into_response(),
        None => bad_range(),
    }
}

/// A CSV file download.
fn csv(name: String, body: String) -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\"")),
        ],
        body,
    )
        .into_response()
}

async fn history_csv(State(s): State<AppState>, Query(q): Query<HistoryQuery>) -> Response {
    match q.range() {
        Some(range) => {
            let name = format!(
                "nattowok-history-{}.csv",
                serde_json::to_value(range).unwrap().as_str().unwrap_or("range")
            );
            csv(name, s.engine().history_csv(range, q.app.as_deref()))
        }
        None => bad_range(),
    }
}

async fn usage_csv(State(s): State<AppState>, Query(q): Query<UsageQuery>) -> Response {
    let days = q.days.unwrap_or(30).clamp(1, 400);
    csv(format!("nattowok-usage-{days}d.csv"), s.engine().usage_csv(days, q.app.as_deref()))
}

#[derive(Deserialize)]
struct UsageQuery {
    days: Option<usize>,
    /// Only this app (for the CSV).
    app: Option<String>,
}

async fn usage(State(s): State<AppState>, Query(q): Query<UsageQuery>) -> impl IntoResponse {
    Json(s.engine().usage(q.days.unwrap_or(30).clamp(1, 400)))
}

/// Server-sent events: one `overview` event per tick.
async fn stream(State(s): State<AppState>) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = s.updates.subscribe();
    let mut shutdown = s.shutdown.clone();
    let events = BroadcastStream::new(rx)
        .filter_map(|msg| msg.ok().map(|json| Ok(Event::default().event("overview").data(&*json))));
    let events = futures_util::StreamExt::take_until(events, async move {
        let _ = shutdown.wait_for(|stop| *stop).await;
    });
    Sse::new(events).keep_alive(KeepAlive::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;
    use axum::body::Body;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    /// The engine thread's end of the wake channel: taking a re-apply clears
    /// the coalescing flag, as `run_engine` does.
    struct EngineEnd {
        rx: mpsc::Receiver<Wake>,
        queued: Arc<std::sync::atomic::AtomicBool>,
    }

    impl EngineEnd {
        fn take(&self, msg: Result<Wake, ()>) -> Result<Wake, ()> {
            if matches!(msg, Ok(Wake::Reapply)) {
                self.queued.store(false, std::sync::atomic::Ordering::SeqCst);
            }
            msg
        }
        fn try_recv(&self) -> Result<Wake, ()> {
            self.take(self.rx.try_recv().map_err(|_| ()))
        }
        fn recv(&self) -> Result<Wake, ()> {
            self.take(self.rx.recv().map_err(|_| ()))
        }
    }

    fn app() -> (Router, EngineEnd) {
        let dir = std::env::temp_dir().join(format!(
            "nwld-api-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = Engine::new(Store::open(dir).unwrap(), 10).unwrap();
        let (wake, rx) = mpsc::channel();
        let wake = Waker::new(wake);
        let queued = wake.reapply_flag();
        let state = AppState {
            engine: Arc::new(Mutex::new(engine)),
            updates: broadcast::channel(4).0,
            wake,
            started: Instant::now(),
            shutdown: tokio::sync::watch::channel(false).1,
            sessions: Arc::new(Sessions::default()),
        };
        let admin = state.sessions.issue(Role::Admin, "test", None);
        TOKEN.with(|t| *t.borrow_mut() = admin);
        VIEWER.with(|t| *t.borrow_mut() = state.sessions.issue(Role::Viewer, "viewer", None));
        MEMBER.with(|t| *t.borrow_mut() = state.sessions.issue(Role::Member, "ann", Some(1000)));
        (router(state), EngineEnd { rx, queued })
    }

    thread_local! {
        /// The admin and viewer tokens of the last `app()` on this thread.
        static TOKEN: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
        static VIEWER: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
        static MEMBER: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
    }

    async fn call(
        app: &Router,
        method: &str,
        uri: &str,
        host: &str,
        client: bool,
        body: &str,
    ) -> (StatusCode, serde_json::Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("host", host)
            .header("content-type", "application/json");
        if client {
            req = req.header(CLIENT_HEADER, "test");
        }
        req = req.header("authorization", format!("Bearer {}", TOKEN.with(|t| t.borrow().clone())));
        let resp = app.clone().oneshot(req.body(Body::from(body.to_string())).unwrap()).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
    }

    #[test]
    fn loopback_hosts() {
        for ok in ["localhost", "localhost:7657", "127.0.0.1:1", "[::1]:7657", "[::1]"] {
            assert!(is_loopback_host(ok), "{ok}");
        }
        for bad in ["evil.com", "127.0.0.1.evil.com:80", "", "[::2]:1", "localhost.evil:1"] {
            assert!(!is_loopback_host(bad), "{bad}");
        }
    }

    #[tokio::test]
    async fn status_answers() {
        let (app, _wake) = app();
        let (code, status) = call(&app, "GET", "/api/status", "localhost", false, "").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(status["geoip"], json!([]), "no GeoIP database in tests");
    }

    #[tokio::test]
    async fn changes_can_wait_for_confirmation() {
        let (app, _wake) = app();
        let rule = r#"{"name":"risky","action":{"type":"block"}}"#;
        for bad in ["/api/rules?confirm=5", "/api/rules?confirm=7200"] {
            let (code, _) = call(&app, "POST", bad, "localhost", true, rule).await;
            assert_eq!(code, StatusCode::BAD_REQUEST, "{bad}");
        }
        let (code, added) = call(&app, "POST", "/api/rules?confirm=60", "localhost", true, rule).await;
        assert_eq!(code, StatusCode::CREATED);
        assert!(added["unconfirmed"]["revert_at"].is_i64() && added["unconfirmed"]["previous"].is_null());
        let id = added["id"].as_u64().unwrap();
        let edit = r#"{"name":"risky","action":{"type":"block","direction":"in"}}"#;
        let (_, edited) =
            call(&app, "PUT", &format!("/api/rules/{id}?confirm=60"), "localhost", true, edit).await;
        assert!(edited["unconfirmed"]["previous"].is_null(), "still undone by removing it");
        let (code, kept) =
            call(&app, "POST", &format!("/api/rules/{id}/confirm"), "localhost", true, "").await;
        assert_eq!(code, StatusCode::OK);
        assert!(kept["unconfirmed"].is_null());
        let (_, edited) =
            call(&app, "PUT", &format!("/api/rules/{id}?confirm=30"), "localhost", true, rule).await;
        assert_eq!(
            edited["unconfirmed"]["previous"]["action"]["direction"], "in",
            "back to the confirmed version"
        );
        let (code, _) = call(&app, "POST", "/api/rules/999/confirm", "localhost", true, "").await;
        assert_eq!(code, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn rules_can_be_inserted_at_a_position() {
        let (app, _wake) = app();
        for name in ["a", "b"] {
            let rule = format!(r#"{{"name":"{name}","action":{{"type":"allow"}}}}"#);
            call(&app, "POST", "/api/rules", "localhost", true, &rule).await;
        }
        let rule = r#"{"name":"restored","action":{"type":"allow"}}"#;
        let (code, _) = call(&app, "POST", "/api/rules?index=0", "localhost", true, rule).await;
        assert_eq!(code, StatusCode::CREATED);
        let (_, rules) = call(&app, "GET", "/api/rules", "localhost", false, "").await;
        let names: Vec<_> = rules.as_array().unwrap().iter().map(|r| r["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["restored", "a", "b"]);
    }

    #[tokio::test]
    async fn closing_goes_through_the_engine_thread() {
        let (app, wake) = app();
        // Stands in for the engine thread: closes one known connection.
        std::thread::spawn(move || {
            while let Ok(msg) = wake.recv() {
                if let Wake::Close(key, reply) = msg {
                    let ok = key.local.port() == 5000;
                    let _ =
                        reply.send(if ok { Ok(()) } else { Err("the connection is already closed".into()) });
                }
            }
        });
        let key = |port: u16| {
            format!(r#"{{"protocol":"tcp","local":"10.0.0.2:{port}","remote":"1.2.3.4:443","cookie":7}}"#)
        };
        let (code, _) = call(&app, "POST", "/api/connections/close", "localhost", false, &key(5000)).await;
        assert_eq!(code, StatusCode::FORBIDDEN, "needs the client header");
        let (code, body) = call(&app, "POST", "/api/connections/close", "localhost", true, &key(5000)).await;
        assert_eq!((code, body["closed"].clone()), (StatusCode::OK, json!(true)));
        let (code, body) = call(&app, "POST", "/api/connections/close", "localhost", true, &key(6000)).await;
        assert_eq!(
            (code, body["error"].as_str()),
            (StatusCode::CONFLICT, Some("the connection is already closed"))
        );
    }

    #[tokio::test]
    async fn network_override() {
        let (app, wake) = app();
        let (code, view) = call(&app, "GET", "/api/network", "localhost", false, "").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(view["metered"], false);
        let (code, _) = call(&app, "PUT", "/api/network", "localhost", false, r#"{"metered":true}"#).await;
        assert_eq!(code, StatusCode::FORBIDDEN, "changing it needs the client header");
        let (code, view) = call(&app, "PUT", "/api/network", "localhost", true, r#"{"metered":true}"#).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!((view["metered"].clone(), view["overridden"].clone()), (json!(true), json!(true)));
        assert!(matches!(wake.try_recv(), Ok(Wake::Reapply)), "rules are re-applied at once");
        let (_, view) = call(&app, "PUT", "/api/network", "localhost", true, r#"{"metered":null}"#).await;
        assert_eq!((view["metered"].clone(), view.get("overridden")), (json!(false), None));
    }

    #[tokio::test]
    async fn reapply_requests_are_coalesced_and_versions_reported() {
        let (app, wake) = app();
        let (_, before) = call(&app, "GET", "/api/status", "localhost", false, "").await;
        let rule = r#"{"match":{"remote":["10.0.0.0/8"]},"action":{"type":"block"}}"#;
        for _ in 0..20 {
            let (code, _) = call(&app, "POST", "/api/rules", "localhost", true, rule).await;
            assert_eq!(code, StatusCode::CREATED);
        }
        assert!(matches!(wake.try_recv(), Ok(Wake::Reapply)));
        assert!(wake.try_recv().is_err(), "twenty changes, one queued re-apply");
        let (_, after) = call(&app, "GET", "/api/status", "localhost", false, "").await;
        let version =
            |s: &serde_json::Value| s["enforcement"]["policy_version"].as_str().unwrap().to_string();
        assert_ne!(version(&before), version(&after), "the desired policy changed");
        assert_eq!(after["enforcement"]["applied_version"], "", "nothing installed yet");
    }

    #[tokio::test]
    async fn guards_and_rule_crud() {
        let (app, wake) = app();
        let (code, _) = call(&app, "GET", "/api/rules", "attacker.example", false, "").await;
        assert_eq!(code, StatusCode::FORBIDDEN);
        let rule = r#"{"name":"block curl","match":{"app":"curl"},"action":{"type":"block"}}"#;
        let (code, _) = call(&app, "POST", "/api/rules", "localhost:7657", false, rule).await;
        assert_eq!(code, StatusCode::FORBIDDEN, "CSRF header required");

        let (code, body) = call(&app, "POST", "/api/rules", "localhost:7657", true, rule).await;
        assert_eq!(code, StatusCode::CREATED);
        assert_eq!(body["id"], 1);
        assert!(matches!(wake.try_recv(), Ok(Wake::Reapply)));

        let bad = r#"{"action":{"type":"limit"}}"#;
        let (code, body) = call(&app, "POST", "/api/rules", "localhost", true, bad).await;
        assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(body["error"].as_str().unwrap().contains("limit"));

        let replaced =
            r#"{"name":"slow curl","match":{"app":"curl"},"action":{"type":"limit","upload":"1MB/s"}}"#;
        let (code, body) = call(&app, "PUT", "/api/rules/1", "localhost", true, replaced).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(body["action"]["upload"], 1_000_000);

        let (_, list) = call(&app, "GET", "/api/rules", "127.0.0.1", false, "").await;
        assert_eq!(list.as_array().unwrap().len(), 1);
        let (code, _) = call(&app, "DELETE", "/api/rules/1", "localhost", true, "").await;
        assert_eq!(code, StatusCode::OK);
        let (code, _) = call(&app, "DELETE", "/api/rules/1", "localhost", true, "").await;
        assert_eq!(code, StatusCode::NOT_FOUND);

        let (_, events) = call(&app, "GET", "/api/events", "localhost", false, "").await;
        assert_eq!(events.as_array().unwrap().len(), 3);

        let (code, _) = call(&app, "POST", "/api/pause", "localhost", false, r#"{"paused":true}"#).await;
        assert_eq!(code, StatusCode::FORBIDDEN, "pausing needs the CSRF header too");
        let (code, status) = call(&app, "POST", "/api/pause", "localhost", true, r#"{"paused":true}"#).await;
        assert_eq!((code, status["paused"].as_bool()), (StatusCode::OK, Some(true)));
        assert!(matches!(wake.try_recv(), Ok(Wake::Reapply)));
    }

    #[tokio::test]
    async fn responses_match_shared_api_types() {
        let (app, _) = app();
        let (_, status) = call(&app, "GET", "/api/status", "localhost", false, "").await;
        serde_json::from_value::<nwl_core::api::Status>(status).unwrap();
        let (_, overview) = call(&app, "GET", "/api/overview", "localhost", false, "").await;
        serde_json::from_value::<nwl_core::api::Overview>(overview).unwrap();
        let (_, history) = call(&app, "GET", "/api/history?range=week", "localhost", false, "").await;
        let history: nwl_core::api::HistoryView = serde_json::from_value(history).unwrap();
        assert_eq!((history.points.len(), history.step_secs), (168, 3600));
        let (code, _) = call(&app, "GET", "/api/history?range=decade", "localhost", false, "").await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        let (_, remotes) = call(&app, "GET", "/api/remotes?limit=5", "localhost", false, "").await;
        serde_json::from_value::<Vec<nwl_core::api::RemoteView>>(remotes).unwrap();
        let (_, conns) = call(&app, "GET", "/api/connections", "localhost", false, "").await;
        serde_json::from_value::<Vec<nwl_core::api::ConnView>>(conns).unwrap();
        let rule = r#"{"name":"r","match":{"app":"x"},"action":{"type":"block"}}"#;
        call(&app, "POST", "/api/rules", "localhost", true, rule).await;
        let (_, events) = call(&app, "GET", "/api/events", "localhost", false, "").await;
        let events: Vec<nwl_core::api::Event> = serde_json::from_value(events).unwrap();
        assert!(matches!(events[0].kind, nwl_core::api::EventKind::RuleAdded { rule: 1, .. }));
    }

    /// Sends a request with exactly these headers.
    async fn raw(app: &Router, method: &str, uri: &str, headers: &[(&str, &str)]) -> Response {
        let mut req = Request::builder().method(method).uri(uri).header("host", "localhost");
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        app.clone().oneshot(req.body(Body::from("{}")).unwrap()).await.unwrap()
    }

    /// Every API route: (method, path).
    const ROUTES: &[(&str, &str)] = &[
        ("GET", "/api/status"),
        ("GET", "/api/overview"),
        ("GET", "/api/apps"),
        ("GET", "/api/connections"),
        ("POST", "/api/connections/close"),
        ("GET", "/api/system/history"),
        ("GET", "/api/rules"),
        ("POST", "/api/rules"),
        ("PUT", "/api/rules/1"),
        ("DELETE", "/api/rules/1"),
        ("POST", "/api/rules/1/move"),
        ("POST", "/api/rules/1/confirm"),
        ("POST", "/api/pause"),
        ("GET", "/api/network"),
        ("PUT", "/api/network"),
        ("GET", "/api/icon?app=x"),
        ("GET", "/api/settings"),
        ("PUT", "/api/settings"),
        ("GET", "/api/prompts"),
        ("POST", "/api/prompts/answer"),
        ("GET", "/api/export"),
        ("POST", "/api/import"),
        ("GET", "/api/quotas"),
        ("GET", "/api/events"),
        ("GET", "/api/usage"),
        ("GET", "/api/remotes"),
        ("GET", "/api/history"),
        ("GET", "/api/history.csv"),
        ("GET", "/api/usage.csv"),
        ("GET", "/api/stream"),
        ("GET", "/api/session"),
        ("GET", "/api/capabilities"),
        ("POST", "/api/simulate"),
        ("POST", "/api/preview"),
    ];

    #[tokio::test]
    async fn every_api_route_needs_a_session() {
        let (app, _) = app();
        for (method, uri) in ROUTES {
            let resp =
                raw(&app, method, uri, &[(CLIENT_HEADER, "t"), ("content-type", "application/json")]).await;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{method} {uri} without a session");
            let resp = raw(
                &app,
                method,
                uri,
                &[(CLIENT_HEADER, "t"), ("content-type", "application/json"), ("authorization", "Bearer 00")],
            )
            .await;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{method} {uri} with a made-up token");
        }
        let health = raw(&app, "GET", "/api/health", &[]).await;
        assert_eq!(health.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn simulate_and_capabilities() {
        let (app, _) = app();
        let rule = r#"{"name":"no steam","match":{"app":"/opt/steam/steam"},"action":{"type":"block"}}"#;
        call(&app, "POST", "/api/rules", "localhost", true, rule).await;
        let req = r#"{"app":"/opt/steam/steam","remote":"1.2.3.4","port":443}"#;
        let (code, v) = call(&app, "POST", "/api/simulate", "localhost", true, req).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(v["blocked"], true);
        // This test's service only watches, and the answer says so.
        assert_eq!(v["in_force"], false);
        assert_eq!(v["verdict"], "allowed for now, this computer only watches. Otherwise: blocked by rule 1");
        let req = r#"{"app":"/usr/bin/curl","remote":"1.2.3.4"}"#;
        let (_, v) = call(&app, "POST", "/api/simulate", "localhost", true, req).await;
        assert_eq!(v["blocked"], false);
        assert_eq!(v["rules"][0]["outcome"], "doesn't apply: a different app");
        let (code, _) = call(&app, "POST", "/api/simulate", "localhost", true, r#"{"app":" "}"#).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        let (code, v) = call(&app, "GET", "/api/capabilities", "localhost", false, "").await;
        assert_eq!(code, StatusCode::OK);
        assert!(v["enforcement"].is_array());
    }

    #[tokio::test]
    async fn viewers_cannot_change_anything() {
        let (app, _) = app();
        let viewer = format!("Bearer {}", VIEWER.with(|t| t.borrow().clone()));
        for (method, uri) in ROUTES {
            let resp = raw(
                &app,
                method,
                uri,
                &[(CLIENT_HEADER, "t"), ("content-type", "application/json"), ("authorization", &viewer)],
            )
            .await;
            // Trying a connection against the rules changes nothing.
            if *method == "GET" || *uri == "/api/simulate" || *uri == "/api/preview" {
                assert_ne!(resp.status(), StatusCode::FORBIDDEN, "viewer {method} {uri}");
                assert_ne!(resp.status(), StatusCode::UNAUTHORIZED, "viewer {method} {uri}");
            } else {
                assert_eq!(resp.status(), StatusCode::FORBIDDEN, "viewer {method} {uri}");
            }
        }
        // Signing out is allowed.
        let resp =
            raw(&app, "DELETE", "/api/session", &[(CLIENT_HEADER, "t"), ("authorization", &viewer)]).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let resp = raw(&app, "GET", "/api/status", &[("authorization", &viewer)]).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "signed out");
    }

    /// Members add blocks, limits and quotas on their own traffic, and
    /// change only those.
    #[tokio::test]
    async fn members_manage_only_their_own_rules() {
        let (app, _) = app();
        let admin = TOKEN.with(|t| t.borrow().clone());
        let member = MEMBER.with(|t| t.borrow().clone());
        let sign_in = |token: &String| TOKEN.with(|t| *t.borrow_mut() = token.clone());
        let post = |body: &'static str| {
            let app = app.clone();
            async move { call(&app, "POST", "/api/rules?index=0", "localhost", true, body).await }
        };
        let (st, theirs) = post(r#"{"name":"cap","action":{"type":"limit","download":"1MB/s"}}"#).await;
        assert_eq!(st, StatusCode::CREATED);
        let theirs = theirs["id"].as_u64().unwrap();

        sign_in(&member);
        let (st, me) = call(&app, "GET", "/api/session", "localhost", false, "").await;
        assert_eq!(st, StatusCode::OK);
        let me: nwl_core::api::SessionInfo = serde_json::from_value(me).unwrap();
        assert_eq!(
            (me.role, me.uid),
            (Role::Member, Some(1000)),
            "the dashboard tells whose rules are whose"
        );
        let (st, mine) =
            post(r#"{"name":"no steam","match":{"app":"steam"},"action":{"type":"block"}}"#).await;
        assert_eq!(st, StatusCode::CREATED, "{mine}");
        assert_eq!((mine["owner"].as_u64(), mine["match"]["uid"].as_u64()), (Some(1000), Some(1000)));
        let id = mine["id"].as_u64().unwrap();
        for refused in [
            r#"{"action":{"type":"allow"}}"#,
            r#"{"match":{"uid":0},"action":{"type":"block"}}"#,
            r#"{"match":{"uid":0},"action":{"type":"limit","upload":"1KB/s"}}"#,
        ] {
            assert_eq!(post(refused).await.0, StatusCode::FORBIDDEN, "{refused}");
        }
        let block = r#"{"action":{"type":"block"}}"#;
        for (method, uri, body) in [
            ("PUT", format!("/api/rules/{theirs}"), block),
            ("DELETE", format!("/api/rules/{theirs}"), ""),
            ("POST", format!("/api/rules/{theirs}/move"), r#"{"index":0}"#),
            ("POST", format!("/api/rules/{theirs}/confirm"), ""),
            ("PUT", format!("/api/rules/{id}"), r#"{"match":{"uid":0},"action":{"type":"block"}}"#),
            ("PUT", "/api/settings".into(), "{}"),
            ("POST", "/api/pause".into(), r#"{"paused":true}"#),
            ("POST", "/api/import".into(), "{}"),
            ("POST", "/api/connections/close".into(), "{}"),
        ] {
            let (st, _) = call(&app, method, &uri, "localhost", true, body).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "member {method} {uri}");
        }
        // Previews are checked like the change itself.
        let preview = |body: &'static str| {
            let app = app.clone();
            async move { call(&app, "POST", "/api/preview", "localhost", true, body).await }
        };
        let (st, p) = preview(r#"{"op":"add","rule":{"action":{"type":"block"}}}"#).await;
        assert_eq!(st, StatusCode::OK, "{p}");
        assert!(p["connections"].is_number());
        let allow = r#"{"op":"add","rule":{"action":{"type":"allow"}}}"#;
        assert_eq!(preview(allow).await.0, StatusCode::FORBIDDEN);
        assert_eq!(preview(r#"{"op":"all","rules":[]}"#).await.0, StatusCode::FORBIDDEN);
        let body = format!(r#"{{"op":"remove","id":{theirs}}}"#);
        let (st, _) = call(&app, "POST", "/api/preview", "localhost", true, &body).await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        let limit = r#"{"name":"slow","action":{"type":"limit","download":"2MB/s"}}"#;
        let (st, changed) = call(&app, "PUT", &format!("/api/rules/{id}"), "localhost", true, limit).await;
        assert_eq!(st, StatusCode::OK, "{changed}");
        assert_eq!((changed["owner"].as_u64(), changed["match"]["uid"].as_u64()), (Some(1000), Some(1000)));
        let (st, _) =
            call(&app, "POST", &format!("/api/rules/{id}/move"), "localhost", true, r#"{"index":1}"#).await;
        assert_eq!(st, StatusCode::OK);
        for _ in 1..crate::engine::MAX_MEMBER_RULES {
            assert_eq!(post(block).await.0, StatusCode::CREATED);
        }
        assert_eq!(post(block).await.0, StatusCode::FORBIDDEN, "at most MAX_MEMBER_RULES each");

        // An administrator may change it; it stays the member's.
        sign_in(&admin);
        let (st, edited) = call(&app, "PUT", &format!("/api/rules/{id}"), "localhost", true, block).await;
        assert_eq!((st, edited["owner"].as_u64()), (StatusCode::OK, Some(1000)));
        // An administrator's new rule is never a member's, whatever it says.
        let (_, forged) = post(r#"{"owner":1000,"action":{"type":"block"}}"#).await;
        assert!(forged["owner"].is_null(), "{forged}");
        sign_in(&member);
        let (st, _) = call(&app, "DELETE", &format!("/api/rules/{id}"), "localhost", true, "").await;
        assert_eq!(st, StatusCode::OK);
    }

    #[tokio::test]
    async fn browser_login_and_cross_site() {
        let sessions = Arc::new(Sessions::default());
        let (app, _) = app();
        // A code from another Sessions instance is unknown here.
        let bad = sessions.issue_code(Role::Admin, "x", None);
        let resp = raw(&app, "GET", &format!("/login?code={bad}"), &[]).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(resp.headers().get(header::SET_COOKIE).is_none());

        // Cross-site requests are refused even with a valid session.
        let token = format!("Bearer {}", TOKEN.with(|t| t.borrow().clone()));
        let resp =
            raw(&app, "GET", "/api/status", &[("authorization", &token), ("sec-fetch-site", "cross-site")])
                .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let resp =
            raw(&app, "GET", "/api/status", &[("authorization", &token), ("sec-fetch-site", "same-origin")])
                .await;
        assert_eq!(resp.status(), StatusCode::OK);
        // Security headers.
        let h = resp.headers();
        assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(h[header::X_FRAME_OPTIONS], "DENY");
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
        assert!(h[header::CONTENT_SECURITY_POLICY].to_str().unwrap().contains("frame-ancestors 'none'"));
    }

    #[tokio::test]
    async fn login_code_sets_a_cookie() {
        let dir = std::env::temp_dir().join(format!("nwld-login-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = Engine::new(Store::open(dir).unwrap(), 10).unwrap();
        let state = AppState {
            engine: Arc::new(Mutex::new(engine)),
            updates: broadcast::channel(4).0,
            wake: Waker::new(mpsc::channel().0),
            started: Instant::now(),
            shutdown: tokio::sync::watch::channel(false).1,
            sessions: Arc::new(Sessions::default()),
        };
        let code = state.sessions.issue_code(Role::Viewer, "ann", None);
        let app = router(state);
        let resp = raw(&app, "GET", &format!("/login?code={code}"), &[]).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let cookie = resp.headers()[header::SET_COOKIE].to_str().unwrap().to_string();
        assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"), "{cookie}");
        let pair = cookie.split(';').next().unwrap().to_string();
        let resp = raw(&app, "GET", "/api/session", &[("cookie", &pair)]).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["role"], "viewer");
        assert_eq!(v["user"], "ann");
        // The code worked once.
        let again = raw(&app, "GET", &format!("/login?code={code}"), &[]).await;
        assert_eq!(again.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn serves_dashboard() {
        let (app, _) = app();
        let resp = app
            .clone()
            .oneshot(Request::builder().uri("/").header("host", "localhost").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let page = resp.into_body().collect().await.unwrap().to_bytes();
        let page = String::from_utf8_lossy(&page);
        let wasm = app
            .oneshot(
                Request::builder()
                    .uri("/nattowok_bg.wasm")
                    .header("host", "localhost")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        if super::web::BUILT {
            assert!(page.contains(r#"<canvas id="nattowok">"#));
            assert_eq!(wasm.status(), StatusCode::OK);
            assert_eq!(wasm.headers()[header::CONTENT_ENCODING], "gzip");
            assert_eq!(wasm.headers()[header::CONTENT_TYPE], "application/wasm");
        } else {
            assert!(page.contains("cargo xtask web"));
            assert_eq!(wasm.status(), StatusCode::NOT_FOUND);
        }
    }
}
