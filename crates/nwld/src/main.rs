//! `nwld`: the NattoWokLimiter daemon.

mod api;
mod auth;
#[cfg(any(windows, test))]
mod driver;
mod engine;
mod geo;
mod identity;
#[cfg_attr(not(windows), allow(dead_code))]
mod logfile;
#[cfg(target_os = "linux")]
mod privsep;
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
    /// Linux: the account the rule engine, API and dashboard run as. Only a
    /// small helper keeps root, for the firewall and traffic counters. By
    /// default `nwld` (created by the packages); without that account, or
    /// with `--user root`, everything runs as root in one process.
    #[cfg(target_os = "linux")]
    #[arg(long)]
    user: Option<String>,
    /// Set by nwld itself for its unprivileged worker process.
    #[cfg(target_os = "linux")]
    #[arg(long, hide = true)]
    privsep_fd: Option<i32>,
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
    /// Install the optional packet driver (WinDivert), which download limits
    /// need: from its author's website, or from WinDivert-2.2.2-A.zip if
    /// that is given. As Administrator.
    #[cfg(windows)]
    #[arg(long, value_name = "ZIP", num_args = 0..=1)]
    install_driver: Option<Option<PathBuf>>,
    /// Remove the packet driver's files. Other programs that use WinDivert
    /// keep theirs.
    #[cfg(windows)]
    #[arg(long)]
    remove_driver: bool,
}

/// How `run` gets its backends: the worker's connection to the root
/// helper (privilege separation), or none (open them here).
#[derive(Default)]
pub struct Setup {
    #[cfg(target_os = "linux")]
    worker: Option<(privsep::Hello, privsep::Channel)>,
    /// Said at startup and shown in the dashboard.
    warning: Option<String>,
}

/// The monitor, the enforcer, and a warning when enforcement had to be disabled.
type Backends = (Box<dyn Monitor>, Box<dyn Enforcer>, Option<String>);

fn backends(args: &Args) -> anyhow::Result<Backends> {
    if args.demo {
        let (monitor, enforcer) = nwl_platform::sim::simulated();
        let enforcer: Box<dyn Enforcer> =
            if args.monitor_only { Box::new(NullEnforcer) } else { Box::new(enforcer) };
        return Ok((Box::new(monitor), enforcer, None));
    }
    let opts = nwl_platform::MonitorOptions { ebpf: !args.no_ebpf, count_loopback: args.include_loopback };
    let monitor = nwl_platform::native_monitor(opts).context("starting the traffic monitor")?;
    if args.monitor_only {
        return Ok((monitor, Box::new(NullEnforcer), None));
    }
    let opts = EnforcerOptions {
        include_loopback: args.include_loopback,
        api_port: Some(args.listen.port()),
        ..Default::default()
    };
    match nwl_platform::native_enforcer(opts) {
        Ok(enforcer) => Ok((monitor, enforcer, None)),
        Err(e) => {
            let warning = format!("enforcement unavailable, running in monitor-only mode: {e}");
            Ok((monitor, Box::new(NullEnforcer), Some(warning)))
        }
    }
}

/// The sampling loop. Runs on its own thread because backends block.
fn capabilities(monitor: &dyn Monitor, enforcer: &dyn Enforcer) -> nwl_core::api::Capabilities {
    nwl_core::api::Capabilities {
        monitor: monitor.name().to_string(),
        enforcer: enforcer.name().to_string(),
        monitoring: monitor.capabilities(),
        enforcement: enforcer.capabilities(),
        packet_driver: enforcer.packet_driver(),
    }
}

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
        let (name, now) = (enforcer.name(), capabilities(monitor.as_ref(), enforcer.as_ref()));
        let mut eng = lock();
        eng.set_backends(name, now, monitor.warnings());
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

/// Fills the DNS cache: answers seen on the network (Linux, as root) or
/// lookups the DNS client reports (Windows, as Administrator), and
/// direct lookups of the domains rules name, so domain rules also work
/// where answers can't be watched. The demo gets its made-up answers.
fn start_dns(engine: &Arc<Mutex<Engine>>, demo: bool, setup: &Setup) -> anyhow::Result<()> {
    let cache = engine.lock().unwrap_or_else(|p| p.into_inner()).dns_cache();
    let now = || chrono::Utc::now().timestamp();
    #[cfg(target_os = "linux")]
    let worker = setup.worker.as_ref();
    #[cfg(not(target_os = "linux"))]
    let worker: Option<()> = {
        let _ = setup;
        None
    };
    if demo {
        let mut c = cache.lock().unwrap_or_else(|p| p.into_inner());
        for answer in nwl_platform::sim::demo_dns() {
            c.insert(&answer, now());
        }
    } else if let Some(_worker) = worker {
        // The root helper watches; this process collects what it saw.
        #[cfg(target_os = "linux")]
        if _worker.0.dns {
            let (cache, channel) = (cache.clone(), _worker.1.clone());
            std::thread::Builder::new().name("dns".into()).spawn(move || loop {
                match privsep::dns_answers(&channel) {
                    Ok(answers) => {
                        let mut c = cache.lock().unwrap_or_else(|p| p.into_inner());
                        for a in &answers {
                            c.insert(a, now());
                        }
                    }
                    Err(e) => {
                        tracing::warn!("stopped collecting DNS answers: {e}");
                        return;
                    }
                }
                std::thread::sleep(Duration::from_millis(500));
            })?;
        } else {
            tracing::info!("not watching DNS answers; domain names need the DNS watcher");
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
        #[cfg(windows)]
        match nwl_platform::windows::etw::DnsWatcher::open() {
            Ok(watcher) => {
                let cache = cache.clone();
                let mut watcher = Some(watcher);
                std::thread::Builder::new().name("dns".into()).spawn(move || loop {
                    while let Some(answers) = watcher.as_ref().and_then(|w| w.next()) {
                        let mut c = cache.lock().unwrap_or_else(|p| p.into_inner());
                        for a in &answers {
                            c.insert(a, now());
                        }
                    }
                    // Any administrator can stop a trace.
                    tracing::warn!("the trace of DNS lookups ended; starting it again");
                    watcher = nwl_platform::windows::etw::DnsWatcher::open()
                        .inspect_err(|e| tracing::warn!("not watching DNS lookups: {e}"))
                        .ok();
                    std::thread::sleep(Duration::from_secs(if watcher.is_some() { 1 } else { 30 }));
                })?;
            }
            Err(e) => tracing::info!("not watching DNS lookups ({e}); domain names need Administrator"),
        }
    }
    let engine = engine.clone();
    std::thread::Builder::new().name("domains".into()).spawn(move || {
        let locked = || cache.lock().unwrap_or_else(|p| p.into_inner());
        // Names looked up lately, and when.
        let mut asked: std::collections::HashMap<String, Instant> = Default::default();
        let minute = Duration::from_secs(60);
        loop {
            let (exact, allowed) = {
                let e = engine.lock().unwrap_or_else(|p| p.into_inner());
                (e.rule_domains(), e.allowed_domains())
            };
            // Allow rules need a name server's word for what programs claim,
            // also before the last answer runs out. (Our own lookups are
            // reported like everyone's; `asked` keeps that from going on.)
            let claimed = locked().unconfirmed(&allowed, now(), now() + 120);
            asked.retain(|_, at| at.elapsed() < minute);
            for name in exact.into_iter().chain(claimed).take(1000) {
                if asked.contains_key(&name) {
                    continue;
                }
                asked.insert(name.clone(), Instant::now());
                let Ok(ips) = dns_lookup::lookup_host(&name) else { continue };
                let mut c = locked();
                for ip in ips {
                    let names = vec![name.clone()];
                    c.insert(&nwl_core::dns::Answer { ip, names, ttl: 300, claimed: false }, now());
                }
            }
            locked().prune(now());
            std::thread::sleep(Duration::from_secs(1));
        }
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
        if args.install_driver.is_some() || args.remove_driver {
            let result = match &args.install_driver {
                Some(archive) => driver::install(archive.as_deref()),
                None => driver::remove(),
            };
            // The code is all the desktop app gets to see.
            if let Err((why, e)) = result {
                eprintln!("{why} ({e:#})");
                std::process::exit(why.code());
            }
            return Ok(());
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
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut setup = Setup::default();
    #[cfg(target_os = "linux")]
    match split(&args)? {
        Split::Helper(code) => std::process::exit(code),
        Split::Worker(hello, channel) => setup.worker = Some((hello, channel)),
        Split::Off(warning) => setup.warning = warning,
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the async runtime")?
        .block_on(run(args, setup, shutdown_signal()))
}

#[cfg(target_os = "linux")]
enum Split {
    /// This was the root helper; its worker exited with this code.
    Helper(i32),
    /// This is the worker.
    Worker(privsep::Hello, privsep::Channel),
    /// One process, with a warning when separation was wanted but isn't
    /// possible.
    Off(Option<String>),
}

/// Privilege separation: as root (and not in the demo), becomes the helper
/// and runs the rest as the `--user` account in a worker process.
#[cfg(target_os = "linux")]
fn split(args: &Args) -> anyhow::Result<Split> {
    if let Some(fd) = args.privsep_fd {
        let (hello, channel) = privsep::connect(fd)?;
        return Ok(Split::Worker(hello, channel));
    }
    // SAFETY: geteuid has no preconditions.
    if args.demo || unsafe { libc::geteuid() } != 0 {
        return Ok(Split::Off(None));
    }
    let name = args.user.as_deref().unwrap_or(privsep::DEFAULT_USER);
    let account = match privsep::Account::lookup(name)? {
        Some(a) if a.uid == 0 => return Ok(Split::Off(None)), // --user root: asked for one process
        Some(a) => a,
        None if args.user.is_some() => bail!("there is no account named {name}"),
        None => {
            return Ok(Split::Off(Some(format!(
                "everything runs as root: there is no `{name}` account for the API and rule engine \
                 (the packages create it; or pass --user)"
            ))))
        }
    };
    if args.listen.port() < 1024 {
        bail!("--listen needs a port of 1024 or more: the API runs as {name}, not root");
    }
    let code = privsep::run_helper(&state_dir(args), &account, || backends(args), args.monitor_only)?;
    Ok(Split::Helper(code))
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

async fn run(
    args: Args,
    setup: Setup,
    stop: impl std::future::Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    if !args.listen.ip().is_loopback() {
        bail!("--listen must be a loopback address: the API is for this computer only");
    }

    #[cfg(target_os = "linux")]
    let worker = setup.worker.as_ref();
    #[cfg(not(target_os = "linux"))]
    let worker: Option<()> = None;
    #[cfg(target_os = "linux")]
    let state_dir = worker.map(|w| w.0.state_dir.clone()).unwrap_or_else(|| state_dir(&args));
    #[cfg(not(target_os = "linux"))]
    let state_dir = state_dir(&args);
    let store = store::Store::open(state_dir.clone())
        .with_context(|| format!("opening state directory {}", state_dir.display()))?;
    // One daemon per state directory, checked before anything touches the
    // firewall: a second one would tear down the first one's enforcement.
    // (With privilege separation the helper holds it.)
    let _instance = if worker.is_none() { Some(store::lock_instance(&state_dir)?) } else { None };
    // Bind before starting the backends, for the same reason.
    let listener = tokio::net::TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("binding {} (is another nwld running?)", args.listen))?;
    let mut engine = Engine::new(store, args.history)?;
    engine.set_count_loopback(args.include_loopback);
    engine.set_api_port(args.listen.port());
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

    #[cfg(target_os = "linux")]
    let (monitor, enforcer, warning, enforcing): (Box<dyn Monitor>, Box<dyn Enforcer>, _, _) = match worker {
        Some((hello, channel)) => {
            let warnings = hello.warnings.clone();
            (
                Box::new(privsep::RemoteMonitor::new(channel.clone(), hello)),
                Box::new(privsep::RemoteEnforcer::new(channel.clone(), hello)),
                warnings,
                hello.enforcing,
            )
        }
        None => {
            let (monitor, enforcer, warning) = backends(&args)?;
            let enforcing = !args.monitor_only && warning.is_none();
            let warnings = monitor.warnings().into_iter().chain(warning).collect::<Vec<_>>();
            (monitor, enforcer, warnings, enforcing)
        }
    };
    #[cfg(not(target_os = "linux"))]
    let (monitor, enforcer, warning, enforcing) = {
        let (monitor, enforcer, warning) = backends(&args)?;
        let enforcing = !args.monitor_only && warning.is_none();
        let warnings = monitor.warnings().into_iter().chain(warning).collect::<Vec<_>>();
        (monitor, enforcer, warnings, enforcing)
    };
    engine.status.monitor = monitor.name().to_string();
    engine.status.enforcer = enforcer.name().to_string();
    engine.capabilities = capabilities(monitor.as_ref(), enforcer.as_ref());
    engine.status.enforcing = enforcing;
    for w in warning.into_iter().chain(setup.warning.clone()) {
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
    start_dns(&engine, args.demo, &setup)?;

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
