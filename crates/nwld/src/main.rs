//! `nwld`: the NattoWokLimiter daemon.

mod api;
mod auth;
mod engine;
mod geo;
mod identity;
#[cfg_attr(not(windows), allow(dead_code))]
mod logfile;
mod resolver;
mod store;
#[cfg(windows)]
mod winservice;

use anyhow::{bail, Context};
use api::{AppState, Wake};
use clap::Parser;
use engine::Engine;
use nwl_platform::network::NetworkProbe;
use nwl_platform::{Enforcer, EnforcerOptions, Monitor, NullEnforcer};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;

#[derive(Parser, Debug, Clone)]
#[command(version, long_version = nwl_core::LONG_VERSION, about = "NattoWokLimiter daemon: per-app network monitor, firewall and bandwidth limiter")]
struct Args {
    /// Address for the API and web dashboard (loopback only).
    #[arg(long, default_value = "127.0.0.1:7657")]
    listen: SocketAddr,
    /// Where rules, quotas and usage history are stored.
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Sampling interval in milliseconds.
    #[arg(long, default_value_t = 1000)]
    interval_ms: u64,
    /// Number of samples kept for live graphs.
    #[arg(long, default_value_t = 300)]
    history: usize,
    /// Use simulated applications and traffic instead of the real system.
    #[arg(long)]
    demo: bool,
    /// Observe only: never install firewall rules or limits.
    #[arg(long)]
    monitor_only: bool,
    /// Also count and police loopback (localhost) traffic.
    #[arg(long)]
    include_loopback: bool,
    /// Don't look up host names of remote addresses (reverse DNS).
    #[arg(long)]
    no_resolve: bool,
    /// Don't load the eBPF traffic counters (Linux); per-app bytes then
    /// cover TCP only.
    #[arg(long)]
    no_ebpf: bool,
    /// Folder with GeoIP databases (GeoLite2 or DB-IP Lite, country and ASN
    /// .mmdb files), besides <state>/geoip and the system's GeoIP folders.
    #[arg(long)]
    geoip: Option<PathBuf>,
    /// Recovery: remove every firewall rule, limit and cgroup NattoWok
    /// Limiter installed, then exit. Rules and settings are kept; the service
    /// must be stopped first.
    #[arg(long)]
    clear: bool,
    /// Run under the Windows service manager (set by --install-service).
    #[cfg(windows)]
    #[arg(long, hide = true)]
    service: bool,
    /// Install nwld as a Windows service that starts with Windows, and start it.
    #[cfg(windows)]
    #[arg(long)]
    install_service: bool,
    /// Stop and remove the Windows service.
    #[cfg(windows)]
    #[arg(long)]
    uninstall_service: bool,
}

/// The monitor, the enforcer, and a warning when enforcement had to be disabled.
type Backends = (Box<dyn Monitor>, Box<dyn Enforcer>, Option<String>);

fn backends(args: &Args) -> anyhow::Result<Backends> {
    if args.demo {
        let (monitor, enforcer) = nwl_platform::sim::simulated();
        return Ok((Box::new(monitor), Box::new(enforcer), None));
    }
    let opts = nwl_platform::MonitorOptions { ebpf: !args.no_ebpf, count_loopback: args.include_loopback };
    let monitor = nwl_platform::native_monitor(opts).context("starting the traffic monitor")?;
    if args.monitor_only {
        return Ok((monitor, Box::new(NullEnforcer), None));
    }
    let opts =
        EnforcerOptions { include_loopback: args.include_loopback, api_port: Some(args.listen.port()) };
    match nwl_platform::native_enforcer(opts) {
        Ok(enforcer) => Ok((monitor, enforcer, None)),
        Err(e) => {
            let warning = format!("enforcement unavailable, running in monitor-only mode: {e}");
            Ok((monitor, Box::new(NullEnforcer), Some(warning)))
        }
    }
}

/// The sampling loop. Runs on its own thread because backends block.
fn run_engine(
    engine: Arc<Mutex<Engine>>,
    mut monitor: Box<dyn Monitor>,
    mut enforcer: Box<dyn Enforcer>,
    updates: broadcast::Sender<Arc<str>>,
    wake: mpsc::Receiver<Wake>,
    reapply_queued: Arc<std::sync::atomic::AtomicBool>,
    interval: Duration,
) {
    let lock = || engine.lock().unwrap_or_else(|p| p.into_inner());
    // The policy is copied under the lock and installed without it, so the
    // API stays responsive while `nft` or PowerShell work. Only this thread
    // installs, so an older policy can never replace a newer one.
    let apply = |enforcer: &mut Box<dyn Enforcer>, monitor: &mut Box<dyn Monitor>| {
        let policy = lock().policy_snapshot();
        let result = enforcer.apply(&policy.policy()).map_err(|e| e.to_string());
        if let Err(e) = &result {
            tracing::error!("enforcement failed: {e}");
        }
        let mut eng = lock();
        eng.record_enforcement(&policy.version, result);
        let cut = eng.connections_to_cut();
        let overview = serde_json::to_string(&eng.overview());
        drop(eng);
        for key in cut {
            if let Err(e) = monitor.close(&key) {
                tracing::debug!("closing a blocked connection: {e}");
            }
        }
        if let Ok(json) = overview {
            let _ = updates.send(json.into());
        }
    };
    let mut last_save = Instant::now();
    'ticks: loop {
        let started = Instant::now();
        match monitor.snapshot() {
            Ok(snap) => {
                lock().ingest(snap, chrono::Local::now());
                apply(&mut enforcer, &mut monitor);
                if last_save.elapsed() > Duration::from_secs(10) {
                    // Serialized under the lock, written (and flushed to
                    // disk) after it is released, so API calls don't wait.
                    let (store, pending) = {
                        let mut engine = lock();
                        (engine.store(), engine.prepare_save(false))
                    };
                    let written =
                        pending.and_then(|files| files.into_iter().try_for_each(|f| store.write(f)));
                    if let Err(e) = written {
                        tracing::error!("saving state: {e:#}");
                        lock().save_failed();
                    }
                    last_save = Instant::now();
                }
            }
            Err(e) => {
                tracing::warn!("snapshot failed: {e}");
                // Schedules and quota periods still move on.
                lock().snapshot_failed(&e.to_string(), chrono::Local::now());
                apply(&mut enforcer, &mut monitor);
            }
        }
        let deadline = started + interval;
        loop {
            match wake.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(Wake::Reapply) => {
                    reapply_queued.store(false, std::sync::atomic::Ordering::SeqCst);
                    apply(&mut enforcer, &mut monitor);
                }
                Ok(Wake::Close(key, reply)) => {
                    let _ = reply.send(monitor.close(&key).map_err(|e| e.to_string()));
                }
                Ok(Wake::Shutdown) | Err(mpsc::RecvTimeoutError::Disconnected) => break 'ticks,
                Err(mpsc::RecvTimeoutError::Timeout) => break,
            }
        }
    }
    if SYSTEM_SHUTDOWN.load(std::sync::atomic::Ordering::SeqCst) {
        tracing::info!("system shutdown: leaving the installed rules in place until the next start");
    } else if let Err(e) = enforcer.clear() {
        tracing::error!("removing installed rules: {e}");
    }
    if let Err(e) = lock().save() {
        tracing::error!("saving state: {e:#}");
    }
}

/// Fills the DNS cache: answers seen on the network (Linux, as root), and
/// direct lookups of the domains rules name, so domain rules also work
/// where answers can't be watched. The demo gets its made-up answers.
fn start_dns(engine: &Arc<Mutex<Engine>>, demo: bool) -> anyhow::Result<()> {
    let cache = engine.lock().unwrap_or_else(|p| p.into_inner()).dns_cache();
    let now = || chrono::Utc::now().timestamp();
    if demo {
        let mut c = cache.lock().unwrap_or_else(|p| p.into_inner());
        for answer in nwl_platform::sim::demo_dns() {
            c.insert(&answer, now());
        }
    } else {
        #[cfg(target_os = "linux")]
        match nwl_platform::linux::dnswatch::DnsWatcher::open() {
            Ok(watcher) => {
                let cache = cache.clone();
                std::thread::Builder::new().name("dns".into()).spawn(move || {
                    let err = watcher.run(|answers| {
                        let mut c = cache.lock().unwrap_or_else(|p| p.into_inner());
                        for a in &answers {
                            c.insert(a, now());
                        }
                    });
                    tracing::warn!("stopped watching DNS answers: {err}");
                })?;
            }
            Err(e) => tracing::info!("not watching DNS answers ({e}); domain names need root"),
        }
    }
    let engine = engine.clone();
    std::thread::Builder::new().name("domains".into()).spawn(move || loop {
        let domains = engine.lock().unwrap_or_else(|p| p.into_inner()).rule_domains();
        for domain in domains {
            let Ok(ips) = dns_lookup::lookup_host(&domain) else { continue };
            let mut c = cache.lock().unwrap_or_else(|p| p.into_inner());
            for ip in ips {
                c.insert(&nwl_core::dns::Answer { ip, names: vec![domain.clone()], ttl: 300 }, now());
            }
        }
        cache.lock().unwrap_or_else(|p| p.into_inner()).prune(now());
        std::thread::sleep(Duration::from_secs(60));
    })?;
    Ok(())
}

/// Polls which network the machine is on. A thread of its own: detection
/// talks to D-Bus or WinRT and must not delay traffic sampling. Changes take
/// effect at the next tick.
fn watch_network(engine: &Mutex<Engine>, mut probe: Box<dyn NetworkProbe>) {
    loop {
        std::thread::sleep(Duration::from_secs(5));
        let detected = probe.detect();
        engine.lock().unwrap_or_else(|p| p.into_inner()).set_network(probe.name(), detected);
    }
}

async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler");
        tokio::select! {
            _ = ctrl_c => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = ctrl_c.await;
    }
}

fn state_dir(args: &Args) -> PathBuf {
    let dir = args.state_dir.clone().unwrap_or_else(store::default_state_dir);
    if args.demo {
        dir.join("demo")
    } else {
        dir
    }
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let filter = || tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    #[cfg(windows)]
    {
        if args.install_service {
            return winservice::install();
        }
        if args.uninstall_service {
            return winservice::uninstall();
        }
        if args.service {
            // No console under the service manager: log to a file.
            let dir = state_dir(&args);
            std::fs::create_dir_all(&dir)?;
            // Before anything is written there (the log included).
            store::secure_service_dir(&dir)?;
            let log = logfile::RotatingLog::open(dir.join("nwld.log"))?;
            tracing_subscriber::fmt()
                .with_env_filter(filter())
                .with_ansi(false)
                .with_writer(Mutex::new(log))
                .init();
            return winservice::run(args);
        }
    }
    tracing_subscriber::fmt().with_env_filter(filter()).init();
    if args.clear {
        return clear_enforcement(&args);
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the async runtime")?
        .block_on(run(args, shutdown_signal()))
}

/// Set when the system is shutting down (Windows service manager): the
/// installed rules then stay, so they protect from the next boot until nwld
/// reconciles them, instead of leaving a gap.
pub static SYSTEM_SHUTDOWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// `nwld --clear`: removes everything enforcement installed, without
/// starting the daemon. Refuses while a daemon runs (it would reinstall
/// the rules within a second).
fn clear_enforcement(args: &Args) -> anyhow::Result<()> {
    let dir = state_dir(args);
    std::fs::create_dir_all(&dir)?;
    let _instance = store::lock_instance(&dir).map_err(|e| {
        anyhow::anyhow!(
            "{e}. Stop it first (Linux: sudo systemctl stop nwld; Windows: stop \"NattoWok Limiter\" in Services), \
             or pause enforcement with `nwl pause`"
        )
    })?;
    let mut enforcer = nwl_platform::native_enforcer(EnforcerOptions::default())
        .context("this account can't change the firewall (run as root / Administrator)")?;
    enforcer.clear().map_err(|e| anyhow::anyhow!("removing installed rules: {e}"))?;
    println!("Removed every firewall rule, limit and cgroup NattoWok Limiter installed. Your rules are kept and apply again when nwld starts.");
    Ok(())
}

/// The daemon, until `stop` completes (Ctrl+C / SIGTERM, or the Windows
/// service manager's stop request).
#[cfg(unix)]
fn place_text(p: &std::path::Path) -> String {
    p.display().to_string()
}
#[cfg(not(unix))]
fn place_text(p: &str) -> String {
    p.to_string()
}

async fn run(args: Args, stop: impl std::future::Future<Output = ()> + Send + 'static) -> anyhow::Result<()> {
    if !args.listen.ip().is_loopback() {
        bail!("--listen must be a loopback address: the API is for this computer only");
    }

    let state_dir = state_dir(&args);
    let store = store::Store::open(state_dir.clone())
        .with_context(|| format!("opening state directory {}", state_dir.display()))?;
    // One daemon per state directory, checked before anything touches the
    // firewall: a second one would tear down the first one's enforcement.
    let _instance = store::lock_instance(&state_dir)?;
    // Bind before starting the backends, for the same reason.
    let listener = tokio::net::TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("binding {} (is another nwld running?)", args.listen))?;
    let mut engine = Engine::new(store, args.history)?;
    engine.set_count_loopback(args.include_loopback);
    // Friendly names and icons. Also in the demo: its apps get the real
    // icons of the same apps installed here.
    engine.set_catalog(nwl_platform::appinfo::native_catalog(&state_dir));
    engine.enable_fingerprints();
    let geo_dirs: Vec<PathBuf> = args.geoip.iter().cloned().chain(geo::search_dirs(&state_dir)).collect();
    match geo::GeoDb::open(&geo_dirs) {
        Some(db) => {
            tracing::info!("country and network owner from {}", db.sources.join(", "));
            engine.set_geo(db);
        }
        None => {
            tracing::info!("no GeoIP database found (see --geoip); countries and network owners not shown")
        }
    }
    if !args.no_resolve {
        let lookup = if args.demo { nwl_platform::sim::demo_hostname } else { resolver::system_lookup };
        engine.set_resolver(resolver::Resolver::new(4, lookup));
    }

    let (monitor, enforcer, warning) = backends(&args)?;
    engine.status.monitor = monitor.name().to_string();
    engine.status.enforcer = enforcer.name().to_string();
    engine.capabilities = nwl_core::api::Capabilities {
        monitor: monitor.name().to_string(),
        enforcer: enforcer.name().to_string(),
        monitoring: monitor.capabilities(),
        enforcement: enforcer.capabilities(),
    };
    engine.status.enforcing = !args.monitor_only && warning.is_none();
    for w in monitor.warnings().into_iter().chain(warning) {
        tracing::warn!("{w}");
        engine.add_startup_warning(w);
    }
    let mut network: Box<dyn NetworkProbe> = if args.demo {
        Box::new(nwl_platform::network::FixedNetwork::demo())
    } else {
        nwl_platform::network::native_network_probe()
    };
    engine.set_network(network.name(), network.detect());
    tracing::info!(
        monitor = monitor.name(),
        enforcer = enforcer.name(),
        network = network.name(),
        state = %state_dir.display(),
        "starting"
    );

    let engine = Arc::new(Mutex::new(engine));
    let (updates, _) = broadcast::channel(16);
    let (wake_tx, wake_rx) = mpsc::channel();
    let waker = api::Waker::new(wake_tx);
    let worker = {
        let (engine, updates, queued) = (engine.clone(), updates.clone(), waker.reapply_flag());
        let interval = Duration::from_millis(args.interval_ms.max(100));
        std::thread::Builder::new()
            .name("engine".into())
            .spawn(move || run_engine(engine, monitor, enforcer, updates, wake_rx, queued, interval))?
    };

    {
        let engine = engine.clone();
        std::thread::Builder::new().name("network".into()).spawn(move || watch_network(&engine, network))?;
    }
    start_dns(&engine, args.demo)?;

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let sessions = Arc::new(auth::Sessions::default());
    {
        let engine = engine.clone();
        let settings = move || engine.lock().unwrap_or_else(|p| p.into_inner()).settings();
        let place = auth::listen(sessions.clone(), settings).context("starting the sign-in channel")?;
        tracing::info!("sign-in channel: {}", place_text(&place));
    }
    let state = AppState {
        engine,
        updates,
        wake: waker.clone(),
        started: Instant::now(),
        shutdown: stop_rx,
        sessions,
    };
    tracing::info!("dashboard: http://{} (sign in with `nwl dashboard` or from the app)", args.listen);
    axum::serve(listener, api::router(state))
        .with_graceful_shutdown(async move {
            stop.await;
            let _ = stop_tx.send(true);
        })
        .await?;

    tracing::info!("shutting down");
    let _ = waker.send(Wake::Shutdown);
    let _ = tokio::task::spawn_blocking(move || worker.join()).await;
    Ok(())
}
