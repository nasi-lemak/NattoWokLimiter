//! HTTP API and the embedded web dashboard (the desktop app compiled to
//! WebAssembly; see `build.rs`).
//!
//! The API controls a firewall, so it only listens on loopback and defends
//! against browsers being used against it:
//! * the `Host` header must name a loopback host (defeats DNS rebinding);
//! * state-changing requests must carry an `X-NWL-Client` header, which a
//!   cross-origin page cannot add without a CORS preflight we never approve
//!   (defeats CSRF).

use crate::engine::Engine;
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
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

#[derive(Clone)]
pub struct AppState {
    pub engine: Arc<Mutex<Engine>>,
    pub updates: broadcast::Sender<Arc<str>>,
    pub wake: mpsc::Sender<Wake>,
    pub started: Instant,
    /// Flips to `true` on shutdown so long-lived streams end and graceful
    /// shutdown can complete.
    pub shutdown: tokio::sync::watch::Receiver<bool>,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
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
        .route("/api/pause", post(pause))
        .route("/api/network", get(network).put(set_network))
        .route("/api/icon", get(icon))
        .route("/api/settings", get(settings).put(set_settings))
        .route("/api/prompts", get(prompts))
        .route("/api/prompts/answer", post(answer))
        .route("/api/export", get(export))
        .route("/api/import", post(import))
        .route("/api/quotas", get(quotas))
        .route("/api/events", get(events))
        .route("/api/usage", get(usage))
        .route("/api/remotes", get(remotes))
        .route("/api/history", get(history))
        .route("/api/history.csv", get(history_csv))
        .route("/api/usage.csv", get(usage_csv))
        .route("/api/stream", get(stream))
        .layer(middleware::from_fn(guard))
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

async fn guard(req: Request, next: Next) -> Response {
    let host = req.headers().get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("");
    if !is_loopback_host(host) {
        return error(StatusCode::FORBIDDEN, "requests must address localhost");
    }
    let safe = matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if !safe && !req.headers().contains_key(CLIENT_HEADER) {
        return error(StatusCode::FORBIDDEN, "missing X-NWL-Client header");
    }
    next.run(req).await
}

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
<script type="module">
  import init from "/nattowok.js";
  init({ module_or_path: "/nattowok_bg.wasm" }).then(() => document.getElementById("status").remove())
        .catch(e => { document.getElementById("status").textContent = "The dashboard failed to load: " + e; });
</script>
</body>
</html>
"#;

/// Shown when nwld was built without the dashboard.
const NOT_BUILT: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>NattoWok Limiter</title>
<link rel="icon" href="/favicon.png"></head>
<body style="font: 15px system-ui, sans-serif; max-width: 40em; margin: 3em auto; line-height: 1.5">
<h1>NattoWok Limiter</h1>
<p>nwld is running, but this build does not include the web dashboard. Use the desktop app
(<code>nattowok</code>) or the CLI (<code>nwl</code>), or rebuild nwld with the dashboard:</p>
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
        let _ = self.wake.send(Wake::Reapply);
    }
}

async fn status(State(s): State<AppState>) -> impl IntoResponse {
    // One lock: a second `s.engine()` in the same expression would deadlock.
    let engine = s.engine();
    Json(nwl_core::api::Status {
        version: env!("CARGO_PKG_VERSION").to_string(),
        uptime_secs: s.started.elapsed().as_secs(),
        enforcement: engine.status.clone(),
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
}

async fn add_rule(State(s): State<AppState>, Query(q): Query<AddQuery>, Json(rule): Json<Rule>) -> Response {
    let result = {
        let mut engine = s.engine();
        engine.add_rule(rule).and_then(|id| match q.index {
            Some(index) => engine.move_rule(id, index).map(|()| id),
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

async fn replace_rule(State(s): State<AppState>, Path(id): Path<u64>, Json(rule): Json<Rule>) -> Response {
    let result = s.engine().replace_rule(id, rule);
    match result {
        Ok(()) => {
            s.reapply();
            Json(s.engine().rules.get(id).cloned()).into_response()
        }
        Err(e) => rule_error(e),
    }
}

async fn remove_rule(State(s): State<AppState>, Path(id): Path<u64>) -> Response {
    let result = s.engine().remove_rule(id);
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
    Json(settings): Json<nwl_core::api::DaemonSettings>,
) -> Response {
    let result = s.engine().set_settings(settings);
    match result {
        Ok(()) => {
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
    match std::fs::read(&path) {
        Ok(bytes) => (
            [
                (header::CONTENT_TYPE, if svg { "image/svg+xml" } else { "image/png" }),
                (header::CACHE_CONTROL, "max-age=3600"),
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

async fn move_rule(State(s): State<AppState>, Path(id): Path<u64>, Json(body): Json<MoveBody>) -> Response {
    let result = s.engine().move_rule(id, body.index);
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
    csv(format!("nattowok-usage-{days}d.csv"), s.engine().usage_csv(days))
}

#[derive(Deserialize)]
struct UsageQuery {
    days: Option<usize>,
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

    fn app() -> (Router, mpsc::Receiver<Wake>) {
        let dir = std::env::temp_dir().join(format!(
            "nwld-api-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = Engine::new(Store::open(dir).unwrap(), 10).unwrap();
        let (wake, rx) = mpsc::channel();
        let state = AppState {
            engine: Arc::new(Mutex::new(engine)),
            updates: broadcast::channel(4).0,
            wake,
            started: Instant::now(),
            shutdown: tokio::sync::watch::channel(false).1,
        };
        (router(state), rx)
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
