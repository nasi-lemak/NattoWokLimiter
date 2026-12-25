//! Operating-system backends.
//!
//! A backend has two halves:
//!
//! * a [`Monitor`] that reports sockets, their owning processes and byte
//!   counters as a [`Snapshot`];
//! * an [`Enforcer`] that makes the kernel apply a [`RuleSet`] (block, limit,
//!   exhausted quotas).
//!
//! | Platform | Monitor | Enforcer |
//! |----------|---------|----------|
//! | Linux    | `NETLINK_SOCK_DIAG` + `/proc`, eBPF byte counters | cgroup v2 + nftables |
//! | Windows  | IP Helper (`GetExtendedTcpTable`, TCP EStats), ETW | Windows Filtering Platform; WinDivert or QoS policies for limits |
//! | any      | [`sim::SimulatedMonitor`] (demo data) | [`NullEnforcer`] (monitor only) |
//!
//! [`network`] detects which network the machine is on and whether it is
//! metered.

use nwl_core::model::{AppId, ConnKey, Snapshot};
use nwl_core::rules::{Action, RuleId, RuleSet};
use std::collections::{BTreeMap, BTreeSet};

pub mod appinfo;
pub mod dnsetw;
#[cfg(target_os = "linux")]
pub mod linux;
pub mod network;
pub mod shaper;
pub mod sim;
pub mod tcpetw;
pub mod udpetw;
#[cfg(windows)]
pub mod windows;
pub mod winplan;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{0}")]
    Unsupported(String),
    #[error("{0}")]
    Other(String),
}

impl Error {
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Error::Io { context: context.into(), source }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Observes sockets and traffic.
pub trait Monitor: Send {
    fn name(&self) -> &'static str;
    fn snapshot(&mut self) -> Result<Snapshot>;
    /// Degraded capabilities worth telling the user about.
    fn warnings(&self) -> Vec<String> {
        Vec::new()
    }

    /// What this monitor does on this machine (one row per
    /// [`nwl_core::api::MONITORING_IDS`]).
    fn capabilities(&self) -> Vec<Capability>;

    /// Closes a connection (the kernel aborts it; the app sees a reset).
    fn close(&mut self, key: &ConnKey) -> Result<()> {
        let _ = key;
        Err(Error::Unsupported("closing connections isn't supported on this system".into()))
    }
}

/// Options for constructing the native monitor.
#[derive(Debug, Clone)]
pub struct MonitorOptions {
    /// Use eBPF for exact per-socket counters of every protocol (Linux,
    /// needs root). Falls back to TCP-only counters when unavailable.
    pub ebpf: bool,
    /// Count loopback traffic at the source (eBPF counters skip packets on
    /// the loopback interface otherwise).
    pub count_loopback: bool,
}

impl Default for MonitorOptions {
    fn default() -> Self {
        Self { ebpf: true, count_loopback: false }
    }
}

/// What an enforcer should make the kernel do.
pub struct Policy<'a> {
    pub rules: &'a RuleSet,
    /// Quota rules whose cap is reached in the current period.
    pub exhausted_quotas: &'a [RuleId],
    /// The latest observation, for backends that resolve apps from it.
    pub snapshot: &'a Snapshot,
    /// Every program the daemon has seen, kept across restarts, so
    /// backends that install rules by program path cover programs that
    /// are not running right now.
    pub known_apps: &'a BTreeSet<AppId>,
    /// Hold every program that isn't known until the user answers. Backends
    /// that can stop a program's first packet do so and report the attempt
    /// (Windows); others leave it to the engine, which holds a program once
    /// it is seen.
    pub hold: Option<winplan::Hold>,
}

#[derive(Debug, Default, Clone)]
pub struct EnforceReport {
    /// Whether kernel state was modified by this call.
    pub changed: bool,
    /// Rules or features the backend could not apply.
    pub warnings: Vec<String>,
    /// Rules (or parts of them) this backend does not enforce, and why.
    pub gaps: Vec<RuleGap>,
}

pub use nwl_core::api::RuleGap;
pub use nwl_core::api::{Capability, Support};

/// Applies policies. `apply` is called every tick with the full desired
/// state and must be idempotent and cheap when nothing changed.
pub trait Enforcer: Send {
    fn name(&self) -> &'static str;
    fn apply(&mut self, policy: &Policy<'_>) -> Result<EnforceReport>;
    /// Removes everything this enforcer installed.
    fn clear(&mut self) -> Result<()>;
    /// What this enforcer does on this machine (one row per
    /// [`nwl_core::api::ENFORCEMENT_IDS`]).
    fn capabilities(&self) -> Vec<Capability>;

    /// The optional packet driver, where there is such a thing (Windows).
    fn packet_driver(&self) -> Option<nwl_core::driver::PacketDriver> {
        None
    }
}

/// Monitor-only mode: never touches the system.
pub struct NullEnforcer;

impl Enforcer for NullEnforcer {
    fn name(&self) -> &'static str {
        "none (monitor only)"
    }
    fn apply(&mut self, _: &Policy<'_>) -> Result<EnforceReport> {
        Ok(EnforceReport::default())
    }
    fn clear(&mut self) -> Result<()> {
        Ok(())
    }
    fn capabilities(&self) -> Vec<Capability> {
        Capability::all(nwl_core::api::ENFORCEMENT_IDS, Support::No, "monitor-only mode: nothing is enforced")
    }
}

/// Options for constructing the native enforcer.
#[derive(Debug, Clone, Default)]
pub struct EnforcerOptions {
    /// Also police loopback traffic (off by default: throttling localhost
    /// breaks local IPC and is almost never what users want).
    pub include_loopback: bool,
    /// The daemon's own TCP port, always reachable over loopback so rules
    /// can't lock the user out of the dashboard.
    pub api_port: Option<u16>,
    /// Windows: the folder to load the packet driver from. By default this
    /// program's own, if only administrators can write to it.
    pub driver_folder: Option<std::path::PathBuf>,
}

/// Runs a helper (`nft`, `powershell.exe`) with `input` on stdin, killing it
/// after `timeout` so a hung helper can't freeze the engine. Its error
/// output (capped) becomes the error message.
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn run_piped(
    cmd: std::process::Command,
    input: &[u8],
    timeout: std::time::Duration,
    what: &str,
) -> Result<()> {
    run_helper(cmd, input, timeout, what, false).map(drop)
}

/// Like [`run_piped`], returning the helper's output (capped at 4 MiB).
#[cfg(target_os = "linux")]
pub(crate) fn run_captured(
    cmd: std::process::Command,
    timeout: std::time::Duration,
    what: &str,
) -> Result<String> {
    run_helper(cmd, &[], timeout, what, true)
}

#[cfg(any(target_os = "linux", windows))]
fn run_helper(
    mut cmd: std::process::Command,
    input: &[u8],
    timeout: std::time::Duration,
    what: &str,
    capture: bool,
) -> Result<String> {
    use std::io::{Read, Write};
    use std::process::Stdio;
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(if capture { Stdio::piped() } else { Stdio::null() })
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Error::io(format!("start {what}"), e))?;
    let read = |mut from: Box<dyn Read + Send>, cap: u64| {
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = (&mut from).take(cap).read_to_string(&mut text);
            text
        })
    };
    let errors = read(Box::new(child.stderr.take().expect("piped")), 64 * 1024);
    let output = child.stdout.take().map(|out| read(Box::new(out), 4 << 20));
    {
        let mut stdin = child.stdin.take().expect("piped");
        let _ = stdin.write_all(input);
        // Dropping stdin closes it, so the helper sees the end of its input.
    }
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait().map_err(|e| Error::io(format!("wait for {what}"), e))? {
            Some(status) => break status,
            None if std::time::Instant::now() > deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::Other(format!("{what} didn't finish within {timeout:?}")));
            }
            None => std::thread::sleep(std::time::Duration::from_millis(20)),
        }
    };
    let errors = errors.join().unwrap_or_default();
    let output = output.map(|o| o.join().unwrap_or_default()).unwrap_or_default();
    if !status.success() {
        return Err(Error::Other(format!("{what} failed: {}", errors.trim())));
    }
    Ok(output)
}

/// The native monitor for this OS.
pub fn native_monitor(opts: MonitorOptions) -> Result<Box<dyn Monitor>> {
    #[cfg(target_os = "linux")]
    {
        Ok(Box::new(linux::LinuxMonitor::new(&opts)?))
    }
    #[cfg(windows)]
    {
        let _ = opts;
        Ok(Box::new(windows::WindowsMonitor::new()?))
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = opts;
        Err(Error::Unsupported("no native monitor for this OS yet; use --demo".into()))
    }
}

/// The native enforcer for this OS.
pub fn native_enforcer(opts: EnforcerOptions) -> Result<Box<dyn Enforcer>> {
    #[cfg(target_os = "linux")]
    {
        Ok(Box::new(linux::LinuxEnforcer::new(opts)?))
    }
    #[cfg(windows)]
    {
        Ok(Box::new(windows::WindowsEnforcer::new(opts)?))
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = opts;
        Err(Error::Unsupported("no native enforcer for this OS yet".into()))
    }
}

/// Rules that only apply to specific applications.
pub fn app_scoped_rules(rules: &RuleSet) -> impl Iterator<Item = &nwl_core::rules::Rule> {
    rules.enabled().filter(|r| r.matcher.app.is_some())
}

/// Whether a rule has any effect for an enforcer right now.
pub fn rule_is_active(action: &Action, id: RuleId, exhausted: &[RuleId]) -> bool {
    match action {
        Action::Quota { .. } => exhausted.contains(&id),
        _ => true,
    }
}

/// For every application in the snapshot targeted by at least one enabled
/// app-scoped rule: the ids of those rules.
pub fn targeted_apps(rules: &RuleSet, snapshot: &Snapshot) -> BTreeMap<AppId, BTreeSet<RuleId>> {
    let mut out: BTreeMap<AppId, BTreeSet<RuleId>> = BTreeMap::new();
    for process in snapshot.processes.values() {
        for rule in app_scoped_rules(rules) {
            let pattern = rule.matcher.app.as_ref().expect("filtered");
            if pattern.matches_process(process) {
                out.entry(process.app_id()).or_default().insert(rule.id);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use nwl_core::api::{CAPABILITY_NAMES, ENFORCEMENT_IDS, MONITORING_IDS};

    fn ids(caps: &[Capability]) -> Vec<&str> {
        caps.iter().map(|c| c.id.as_str()).collect()
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    fn every_backend_answers_every_capability_once() {
        let (monitor, enforcer) = sim::simulated();
        let mut monitors = vec![
            winplan::monitor_capabilities(true),
            winplan::monitor_capabilities(false),
            monitor.capabilities(),
        ];
        let mut enforcers = vec![enforcer.capabilities(), NullEnforcer.capabilities()];
        enforcers.extend([true, false].map(winplan::enforcer_capabilities));
        #[cfg(target_os = "linux")]
        for on in [true, false] {
            monitors.push(linux::monitor_capabilities(on));
            enforcers.push(linux::enforcer_capabilities(on, true, on));
            enforcers.push(linux::enforcer_capabilities(on, false, !on));
        }
        for caps in &monitors {
            assert_eq!(ids(caps), MONITORING_IDS);
        }
        for caps in &enforcers {
            assert_eq!(ids(caps), ENFORCEMENT_IDS);
        }
        for c in monitors.iter().chain(&enforcers).flatten() {
            assert!(CAPABILITY_NAMES.iter().any(|(id, _)| *id == c.id), "{} has a name", c.id);
            // Anything short of full support says why.
            assert!(c.support == Support::Yes || !c.detail.is_empty(), "{}", c.id);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_claims_follow_what_was_found_at_start() {
        let support =
            |caps: Vec<Capability>, id: &str| caps.into_iter().find(|c| c.id == id).unwrap().support;
        assert_eq!(support(linux::monitor_capabilities(false), "udp_bytes"), Support::No);
        assert_eq!(support(linux::monitor_capabilities(true), "udp_bytes"), Support::Yes);
        assert_eq!(support(linux::enforcer_capabilities(false, true, true), "block_app"), Support::No);
        assert_eq!(support(linux::enforcer_capabilities(true, true, false), "block_app"), Support::Yes);
    }
}
