//! Linux backend.
//!
//! * Monitoring: `NETLINK_SOCK_DIAG` for sockets with `tcp_info` byte
//!   counters, `/proc/<pid>/fd` for ownership, `/proc/net/dev` for totals.
//! * Enforcement: processes of targeted applications are moved into a child
//!   cgroup (`nwl-<app>`) *inside their current cgroup*, so systemd still sees
//!   them as part of their unit; an nftables table then matches their sockets
//!   with `socket cgroupv2` and drops or polices their packets.

mod cgroup;
pub mod dnswatch;
pub mod ebpf;
pub mod execwatch;
pub mod netman;
pub mod nft;
pub mod procfs;
pub mod shape;
pub mod sockdiag;

pub use cgroup::CgroupManager;

/// Skips a test that needs kernel features or privileges this environment
/// lacks, unless `NWL_E2E=1` says they must be there (as in CI), where a
/// skip would hide a broken setup: then it fails.
#[cfg(test)]
pub(crate) fn skip_unless_required(why: &str) {
    if std::env::var("NWL_E2E").as_deref() == Ok("1") {
        panic!("required by NWL_E2E=1 but unavailable: {why}");
    }
    eprintln!("skipping: {why}");
}

/// Moves the calling thread (and threads it starts afterwards) into a
/// network namespace of its own with only loopback, up. Kernel tests that
/// watch or change interfaces use it so the host's traffic can't reach
/// them and they can't touch the host's interfaces.
#[cfg(test)]
pub(crate) fn private_network() -> std::io::Result<()> {
    // SAFETY: plain syscalls with a zeroed, correctly sized `ifreq`; a
    // network namespace is per thread, so other tests are unaffected.
    unsafe {
        if libc::unshare(libc::CLONE_NEWNET) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut req: libc::ifreq = std::mem::zeroed();
        for (i, b) in b"lo".iter().enumerate() {
            req.ifr_name[i] = *b as libc::c_char;
        }
        let mut ok = libc::ioctl(fd, libc::SIOCGIFFLAGS, &mut req) == 0;
        if ok {
            req.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
            ok = libc::ioctl(fd, libc::SIOCSIFFLAGS, &mut req) == 0;
        }
        let err = std::io::Error::last_os_error();
        libc::close(fd);
        if ok {
            Ok(())
        } else {
            Err(err)
        }
    }
}

use crate::{
    EnforceReport, Enforcer, EnforcerOptions, Error, Monitor, MonitorOptions, Policy, Result, RuleGap,
};
use nwl_core::model::{ConnKey, Connection, ProcessInfo, Protocol, Snapshot};
use nwl_core::rules::{AppPattern, RuleId, RuleSet};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub struct LinuxMonitor {
    proc_root: PathBuf,
    start: Instant,
    /// Socket inode -> owning pid, kept while the socket exists.
    owners: HashMap<u32, u32>,
    /// Per-socket byte counters for all protocols, when eBPF is available.
    counters: Option<ebpf::SocketCounters>,
    /// What we last knew about sockets, by cookie: kept after they close so
    /// their final bytes are reported under the same identity.
    known: HashMap<u64, KnownSocket>,
    /// Recently seen processes, so one that exits right after its last
    /// transfer is still named.
    /// With each: when it was last seen (monotonic ms) and its start time.
    recent_processes: HashMap<u32, (ProcessInfo, u64, Option<u64>)>,
    warnings: Vec<String>,
}

/// A socket the counters saw, for reporting it after it is gone.
struct KnownSocket {
    key: ConnKey,
    pid: Option<u32>,
    /// The owner's start time, so a pid reused by another process after the
    /// owner exited isn't taken for it.
    born: Option<u64>,
    /// Counters when last reported.
    reported: (u64, u64),
    /// Monotonic ms of the last change of its counters.
    changed_ms: u64,
}

/// How long a gone socket's counters are kept once they stop changing.
const CLOSED_RETAIN_MS: u64 = 60_000;
/// How long process details are remembered after the process was last seen.
const PROCESS_RETAIN_MS: u64 = 300_000;

impl LinuxMonitor {
    pub fn new(opts: &MonitorOptions) -> Result<Self> {
        // Fail early with a clear message if sock_diag is unavailable.
        sockdiag::dump_all().map_err(|e| Error::io("NETLINK_SOCK_DIAG unavailable", e))?;
        let mut warnings = Vec::new();
        let counters = if opts.ebpf {
            let attached = std::fs::read_to_string("/proc/self/mountinfo")
                .ok()
                .and_then(|m| cgroup::find_cgroup2_mount(&m))
                .ok_or_else(|| Error::Unsupported("cgroup v2 is not mounted".into()))
                .and_then(|root| ebpf::SocketCounters::attach(&root, opts.count_loopback));
            match attached {
                Ok(c) => Some(c),
                Err(e) => {
                    warnings.push(format!(
                        "eBPF traffic counters unavailable ({e}); UDP traffic is not attributed to apps. Run as root to enable."
                    ));
                    None
                }
            }
        } else {
            None
        };
        Ok(Self {
            proc_root: PathBuf::from("/proc"),
            start: Instant::now(),
            owners: HashMap::new(),
            counters,
            known: HashMap::new(),
            recent_processes: HashMap::new(),
            warnings,
        })
    }

    /// Process details for `pid`, from `/proc` or, if it already exited,
    /// from memory or from the name eBPF recorded (`comm`). Records them in
    /// the snapshot.
    fn process(&mut self, snap: &mut Snapshot, pid: u32, comm: Option<String>) -> bool {
        if snap.processes.contains_key(&pid) {
            return true;
        }
        let info = match procfs::process_info(&self.proc_root, pid) {
            Some(info) => {
                let born = procfs::start_time(&self.proc_root, pid);
                self.recent_processes.insert(pid, (info.clone(), snap.mono_ms, born));
                info
            }
            None => match (self.recent_processes.get(&pid), comm) {
                (Some((info, ..)), _) => info.clone(),
                // Exited before we ever saw it (e.g. a 30 ms `getent`): use
                // the name, and the executable of another recent process of
                // that name so it groups with the same application.
                (None, Some(name)) => {
                    let exe = self
                        .recent_processes
                        .values()
                        .find(|(p, ..)| p.name == name)
                        .and_then(|(p, ..)| p.exe.clone());
                    ProcessInfo { pid, name, exe, uid: None }
                }
                (None, None) => return false,
            },
        };
        snap.processes.insert(pid, info);
        true
    }

    /// The start time recorded for `pid` this sample (or while it lived).
    fn born(&self, pid: u32) -> Option<u64> {
        self.recent_processes.get(&pid).and_then(|r| r.2)
    }

    /// Whether `pid` still names the process that started at `born`: it
    /// does unless a process with that pid started at another time (the
    /// owner exited and the pid was reused).
    fn same_process(&self, pid: u32, born: Option<u64>) -> bool {
        let Some(born) = born else { return true };
        let now = procfs::start_time(&self.proc_root, pid).or_else(|| self.born(pid));
        now.is_none_or(|t| t == born)
    }
}

/// The monitor's capabilities, with or without the eBPF counters.
pub fn monitor_capabilities(ebpf: bool) -> Vec<crate::Capability> {
    use crate::{Capability as C, Support::*};
    let no_ebpf = "needs the eBPF counters (root, cgroup v2)";
    vec![
        C::new("sockets", Yes, "sock_diag and /proc", "CI, kernel tests"),
        if ebpf {
            C::new(
                "tcp_bytes",
                Yes,
                "eBPF: IP packet sizes, headers and retransmissions included",
                "kernel test",
            )
        } else {
            C::new("tcp_bytes", Yes, "tcp_info: TCP payload bytes", "CI")
        },
        if ebpf {
            C::new("udp_bytes", Yes, "eBPF", "kernel test")
        } else {
            C::new("udp_bytes", No, no_ebpf, "")
        },
        if ebpf {
            C::new("short_lived", Yes, "eBPF keeps closed sockets' counters", "kernel test")
        } else {
            C::new("short_lived", No, no_ebpf, "")
        },
        C::new("interface_totals", Yes, "/proc/net/dev", "CI"),
        C::new("close_connections", Yes, "sock_diag destroy (TCP and UDP)", ""),
    ]
}

impl Monitor for LinuxMonitor {
    fn capabilities(&self) -> Vec<crate::Capability> {
        monitor_capabilities(self.counters.is_some())
    }

    fn name(&self) -> &'static str {
        if self.counters.is_some() {
            "linux (sock_diag + eBPF)"
        } else {
            "linux (sock_diag)"
        }
    }

    fn warnings(&self) -> Vec<String> {
        self.warnings.clone()
    }

    fn close(&mut self, key: &ConnKey) -> Result<()> {
        sockdiag::destroy(key).map_err(|e| match e.raw_os_error() {
            Some(libc::EOPNOTSUPP) => {
                Error::Unsupported("this kernel can't close connections (no CONFIG_INET_DIAG_DESTROY)".into())
            }
            Some(libc::EPERM) | Some(libc::EACCES) => {
                Error::Other("closing connections needs nwld to run as root".into())
            }
            Some(libc::ENOENT) => Error::Other("the connection is already closed".into()),
            _ => Error::io("closing the connection", e),
        })
    }

    fn snapshot(&mut self) -> Result<Snapshot> {
        let socks = sockdiag::dump_all().map_err(|e| Error::io("sock_diag dump", e))?;
        let mono_ms = self.start.elapsed().as_millis() as u64;

        let live: HashSet<u32> = socks.iter().map(|s| s.inode).filter(|&i| i != 0).collect();
        self.owners.retain(|inode, _| live.contains(inode));
        let unknown: HashSet<u32> = live.iter().copied().filter(|i| !self.owners.contains_key(i)).collect();
        if !unknown.is_empty() {
            self.owners.extend(procfs::socket_owners(&self.proc_root, &unknown));
        }

        // eBPF counts every protocol at the IP layer; tcp_info is the
        // TCP-only fallback. One source is used for all sockets so the
        // numbers stay comparable.
        // `Some(None)`: eBPF is on but this read failed. Then nothing is
        // known about any socket this time (not zero, and not tcp_info,
        // which counts differently).
        let read = self.counters.as_mut().map(|c| c.all());
        let read_failed = matches!(read, Some(None));
        let mut counted = read.flatten();
        let mut snap = Snapshot { mono_ms, ..Default::default() };
        for s in socks {
            let cookie = s.key.cookie;
            let counter = counted.as_mut().map(|all| all.remove(&cookie).unwrap_or_default());
            // Owner from /proc; failing that, the creator eBPF recorded.
            let mut pid = self.owners.get(&s.inode).copied();
            if pid.is_none() {
                pid = counter.map(|c| c.tgid).filter(|&t| t != 0);
            }
            let comm = counter.and_then(|c| c.comm());
            let pid = pid.filter(|&p| self.process(&mut snap, p, comm.clone()));
            let (bytes_sent, bytes_recv) = match counter {
                Some(c) => {
                    let born = pid.and_then(|p| self.born(p));
                    let known = self.known.entry(cookie).or_insert(KnownSocket {
                        key: s.key.clone(),
                        pid,
                        born,
                        reported: (0, 0),
                        changed_ms: mono_ms,
                    });
                    if known.reported != (c.tx, c.rx) {
                        known.changed_ms = mono_ms;
                    }
                    (known.key, known.pid, known.born, known.reported) =
                        (s.key.clone(), pid, born, (c.tx, c.rx));
                    (Some(c.tx), Some(c.rx))
                }
                None if read_failed => (None, None),
                None => (s.bytes_sent, s.bytes_recv),
            };
            snap.connections.push(Connection {
                key: s.key,
                state: s.state,
                pid,
                uid: Some(s.uid),
                bytes_sent,
                bytes_recv,
                rtt_us: s.rtt_us,
                closed: false,
            });
        }

        // Whatever is left was counted but is not an open socket we can see:
        // it closed since the last sample, or lives in another network
        // namespace (a container). Report it whenever its counters moved.
        if let Some(rest) = counted {
            for (cookie, c) in rest {
                let protocol = match c.protocol {
                    6 => Protocol::Tcp,
                    17 => Protocol::Udp,
                    _ => continue,
                };
                let known = self.known.entry(cookie).or_insert_with(|| KnownSocket {
                    key: ConnKey {
                        protocol,
                        local: SocketAddr::from(([0, 0, 0, 0], 0)),
                        remote: None,
                        cookie,
                    },
                    pid: Some(c.tgid).filter(|&t| t != 0),
                    born: None,
                    reported: (0, 0),
                    changed_ms: mono_ms,
                });
                if known.reported == (c.tx, c.rx) {
                    continue;
                }
                known.reported = (c.tx, c.rx);
                known.changed_ms = mono_ms;
                let (key, pid, born) = (known.key.clone(), known.pid, known.born);
                // A reused pid belongs to another program now: the bytes
                // stay unattributed rather than go to the wrong one.
                let pid = pid
                    .filter(|&p| self.same_process(p, born))
                    .filter(|&p| self.process(&mut snap, p, c.comm()));
                snap.connections.push(Connection {
                    key,
                    state: None,
                    pid,
                    uid: None,
                    bytes_sent: Some(c.tx),
                    bytes_recv: Some(c.rx),
                    rtt_us: None,
                    closed: true,
                });
            }
            // Forget sockets that are gone and quiet, in the kernel too.
            let open: HashSet<u64> =
                snap.connections.iter().filter(|c| !c.closed).map(|c| c.key.cookie).collect();
            let counters = self.counters.as_ref().expect("counted implies counters");
            self.known.retain(|cookie, k| {
                let keep = open.contains(cookie) || mono_ms.saturating_sub(k.changed_ms) <= CLOSED_RETAIN_MS;
                if !keep {
                    counters.remove(*cookie);
                }
                keep
            });
        }
        self.recent_processes.retain(|_, (_, seen, _)| mono_ms.saturating_sub(*seen) <= PROCESS_RETAIN_MS);
        snap.interfaces = procfs::interface_counters(&self.proc_root);
        Ok(snap)
    }
}

/// Enforcement through nftables, cgroups and tc. Its state is shared with
/// a thread that places programs named by app rules into their cgroup as
/// soon as they start (see [`execwatch`]), instead of at the next sample.
pub struct LinuxEnforcer {
    core: Arc<Mutex<Core>>,
    /// Whether programs are placed when they start (process events work here).
    exec_events: bool,
    stop: Arc<AtomicBool>,
}

struct Core {
    /// The rules last applied, for applying again when a program starts.
    last: Option<(RuleSet, Vec<RuleId>)>,
    opts: EnforcerOptions,
    cgroups: CgroupManager,
    /// nftables can match sockets by cgroup (`socket cgroupv2`, Linux 5.13+).
    cgroup_match: bool,
    /// What was last installed: the ruleset plus the ids of the cgroups it
    /// names (see [`CgroupManager::id`]).
    installed: Option<String>,
    /// Rules in the installed table, to check it is still intact.
    installed_rules: usize,
    verified_at: Instant,
    verify_every: Duration,
    /// When the table was found changed outside NattoWok Limiter.
    tampered_at: Option<Instant>,
    /// Upload queueing with tc (see [`shape`]); `None` without `tc`.
    shaper: Option<Shaper>,
}

/// What tc holds for upload queueing.
#[derive(Default)]
struct Shaper {
    /// Interfaces carrying our tree, all with `classes`.
    shaped: BTreeSet<String>,
    classes: Vec<shape::Class>,
    /// Interfaces up at the last pass.
    seen_up: BTreeSet<String>,
    /// Up interfaces someone else configured, with their qdisc kind: left
    /// to policing.
    foreign: Vec<(String, String)>,
    /// `fq_codel` leaves can be added (off after the first failure).
    fq_codel: bool,
}

/// `nft` must answer within this; a hung `nft` must not freeze the engine.
const NFT_TIMEOUT: Duration = Duration::from_secs(30);
/// How often the installed table is checked against what was installed.
const VERIFY_EVERY: Duration = Duration::from_secs(10);

impl LinuxEnforcer {
    /// With process events when they are available (root, the initial
    /// network namespace).
    pub fn new(opts: EnforcerOptions) -> Result<Self> {
        let watcher = execwatch::ExecWatcher::open()
            .inspect_err(|e| {
                tracing::info!("not watching programs start ({e}); app rules apply from the next sample")
            })
            .ok();
        Self::with_exec_watcher(opts, watcher)
    }

    pub fn with_exec_watcher(opts: EnforcerOptions, watcher: Option<execwatch::ExecWatcher>) -> Result<Self> {
        let core = Arc::new(Mutex::new(Core::new(opts)?));
        let stop = Arc::new(AtomicBool::new(false));
        let exec_events = watcher.is_some();
        if let Some(watcher) = watcher {
            let (core, stop) = (Arc::downgrade(&core), stop.clone());
            std::thread::Builder::new()
                .name("exec-watch".into())
                .spawn(move || watch_exec(core, watcher, stop))
                .map_err(|e| Error::io("starting the exec watcher", e))?;
        }
        Ok(Self { core, exec_events, stop })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Core> {
        self.core.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// How often the installed table is checked (tests use zero).
    pub fn set_verify_interval(&mut self, every: Duration) {
        self.lock().verify_every = every;
    }
}

impl Drop for LinuxEnforcer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// How soon after one apply a program start may trigger the next: bursts
/// (a build starting hundreds of programs) are taken together.
const EXEC_APPLY_GAP: Duration = Duration::from_millis(50);

/// Applies the last rules again whenever a program that an app rule names
/// starts (or events were lost), so it is placed in its cgroup within
/// milliseconds rather than at the next sample.
fn watch_exec(core: std::sync::Weak<Mutex<Core>>, watcher: execwatch::ExecWatcher, stop: Arc<AtomicBool>) {
    use execwatch::Events;
    let proc_root = Path::new("/proc");
    let mut last_apply: Option<Instant> = None;
    while !stop.load(Ordering::Relaxed) {
        let started = match watcher.read(false) {
            Ok(Events::Idle) => continue,
            Ok(Events::Lost) => None,
            Ok(Events::Exec(pids)) => Some(pids),
            Err(e) => {
                tracing::warn!("stopped watching programs start: {e}");
                return;
            }
        };
        let Some(core) = core.upgrade() else { return };
        let patterns: Vec<AppPattern> = {
            let c = core.lock().unwrap_or_else(|p| p.into_inner());
            let Some((rules, _)) = &c.last else { continue };
            crate::app_scoped_rules(rules).filter_map(|r| r.matcher.app.clone()).collect()
        };
        if patterns.is_empty() {
            continue;
        }
        let wanted = started.is_none_or(|pids| {
            pids.iter().any(|&pid| {
                procfs::process_info(proc_root, pid)
                    .is_some_and(|p| patterns.iter().any(|a| a.matches_process(&p)))
            })
        });
        if !wanted {
            continue;
        }
        if let Some(gap) = last_apply.map(|t| EXEC_APPLY_GAP.saturating_sub(t.elapsed())) {
            if !gap.is_zero() {
                std::thread::sleep(gap);
                // The apply below looks at every process anyway.
                let _ = watcher.read(true);
            }
        }
        let mut c = core.lock().unwrap_or_else(|p| p.into_inner());
        let Some((rules, exhausted)) = c.last.clone() else { continue };
        if let Err(e) = c.apply(&rules, &exhausted) {
            tracing::warn!("placing a program that just started: {e}");
        }
        last_apply = Some(Instant::now());
    }
}

impl Core {
    fn new(opts: EnforcerOptions) -> Result<Self> {
        let status = Command::new("nft")
            .arg("--version")
            .stdout(Stdio::null())
            .status()
            .map_err(|e| Error::io("cannot run `nft` (install nftables)", e))?;
        if !status.success() {
            return Err(Error::Other("`nft --version` failed".into()));
        }
        let mut cgroups = CgroupManager::detect()?;
        cgroups.release_stale();
        let cgroup_match = probe_cgroup_match();
        if !cgroup_match {
            tracing::warn!(
                "nftables can't match sockets by cgroup (needs Linux 5.13+); app rules won't be enforced"
            );
        }
        let shaper = tc_available().then(|| {
            // Left behind by a crash: back to the kernel's default.
            if let Ok(roots) = tc_roots() {
                remove_trees(&roots);
            }
            Shaper { fq_codel: true, ..Default::default() }
        });
        if shaper.is_none() {
            tracing::warn!(
                "`tc` not found (install iproute2): upload limits drop packets instead of queueing them"
            );
        }
        Ok(Self {
            last: None,
            opts,
            cgroups,
            cgroup_match,
            installed: None,
            installed_rules: 0,
            verified_at: Instant::now(),
            verify_every: VERIFY_EVERY,
            tampered_at: None,
            shaper,
        })
    }

    /// Brings tc in line with the upload limits: our tree on every up
    /// interface still on default queueing. `recheck` looks at the kernel
    /// even when nothing changed here (someone may have replaced a qdisc).
    fn sync_shaping(&mut self, rules: &RuleSet, recheck: bool, warnings: &mut Vec<String>) {
        let include_loopback = self.opts.include_loopback;
        let Some(sh) = self.shaper.as_mut() else { return };
        let classes = shape::classes(rules);
        let up = if classes.is_empty() {
            BTreeSet::new()
        } else {
            shape::up_interfaces(Path::new("/sys/class/net"), include_loopback)
        };
        let idle = classes.is_empty() && sh.classes.is_empty() && sh.shaped.is_empty();
        if idle || (classes == sh.classes && up == sh.seen_up && !recheck) {
            push_foreign(&sh.foreign, warnings);
            return;
        }
        let roots = match tc_roots() {
            Ok(roots) => roots,
            Err(e) => {
                warnings.push(format!(
                    "can't read the interfaces' queueing setup ({e}); upload limits drop packets"
                ));
                return;
            }
        };
        let mut shaped = BTreeSet::new();
        let mut foreign = Vec::new();
        for dev in &up {
            let fresh = classes == sh.classes && sh.shaped.contains(dev);
            match roots.get(dev) {
                Some(shape::Root::Ours) if fresh => {
                    shaped.insert(dev.clone());
                }
                Some(root @ (shape::Root::Ours | shape::Root::Default)) => {
                    let batch = shape::install(dev, &classes, *root == shape::Root::Ours);
                    match run_tc(&batch) {
                        Ok(()) => {
                            if sh.fq_codel && run_tc(&shape::leaves(dev, &classes)).is_err() {
                                tracing::info!("fq_codel unavailable; upload queues use plain FIFOs");
                                sh.fq_codel = false;
                            }
                            shaped.insert(dev.clone());
                        }
                        Err(e) => {
                            // Don't leave half a tree; policing covers it.
                            let _ = run_tc(&format!("qdisc del dev {dev} root\n"));
                            warnings.push(format!(
                                "upload queueing on {dev} failed ({e}); upload limits there drop packets instead"
                            ));
                        }
                    }
                }
                Some(shape::Root::Other(kind)) => foreign.push((dev.clone(), kind.clone())),
                None => {}
            }
        }
        // Interfaces gone down (or every upload limit removed).
        let gone: BTreeMap<String, shape::Root> = roots
            .into_iter()
            .filter(|(dev, root)| *root == shape::Root::Ours && !shaped.contains(dev))
            .collect();
        remove_trees(&gone);
        push_foreign(&foreign, warnings);
        *sh = Shaper { shaped, classes, seen_up: up, foreign, fq_codel: sh.fq_codel };
    }

    /// Whether the installed table still holds what was installed: someone
    /// may have flushed the ruleset (`nft flush ruleset`, a firewall reload).
    fn intact(&self) -> bool {
        let Ok(out) =
            Command::new("nft").args(["list", "table", "inet", nft::TABLE]).stderr(Stdio::null()).output()
        else {
            return true; // can't tell; don't churn
        };
        out.status.success() && count_rules(&String::from_utf8_lossy(&out.stdout)) == self.installed_rules
    }
}

fn tc_available() -> bool {
    Command::new("tc")
        .arg("-V")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn tc_roots() -> Result<BTreeMap<String, shape::Root>> {
    let mut cmd = Command::new("tc");
    cmd.args(["qdisc", "show"]);
    crate::run_captured(cmd, NFT_TIMEOUT, "tc").map(|out| shape::parse_roots(&out))
}

fn run_tc(batch: &str) -> Result<()> {
    let mut cmd = Command::new("tc");
    cmd.args(["-batch", "-"]);
    crate::run_piped(cmd, batch.as_bytes(), NFT_TIMEOUT, "tc")
}

/// Removes our tree from each device listed as ours, one at a time so one
/// failure doesn't keep the others.
fn remove_trees(roots: &BTreeMap<String, shape::Root>) {
    for line in shape::remove_all(roots).lines() {
        if let Err(e) = run_tc(&format!("{line}\n")) {
            tracing::warn!("{line}: {e}");
        }
    }
}

fn push_foreign(foreign: &[(String, String)], warnings: &mut Vec<String>) {
    for (dev, kind) in foreign {
        warnings.push(format!(
            "upload limits on {dev} drop packets above the rate instead of queueing them: it has its own \
             queueing setup ({kind}), which is left alone"
        ));
    }
}

/// Rules (and essential-traffic entries) in an nft listing or script.
fn count_rules(text: &str) -> usize {
    text.matches("comment \"nwl ").count()
}

/// Checks that nftables accepts `socket cgroupv2` (checked, not applied).
fn probe_cgroup_match() -> bool {
    let script = format!(
        "table inet {0}_probe {{\n\tchain probe {{\n\t\tsocket cgroupv2 level 0 \"/\" accept\n\t}}\n}}\n",
        nft::TABLE
    );
    let mut cmd = Command::new("nft");
    cmd.args(["-c", "-f", "-"]);
    crate::run_piped(cmd, script.as_bytes(), NFT_TIMEOUT, "nft").is_ok()
}

fn run_nft(script: &str) -> Result<()> {
    let mut cmd = Command::new("nft");
    cmd.args(["-f", "-"]);
    crate::run_piped(cmd, script.as_bytes(), NFT_TIMEOUT, "nft")
}

/// The enforcer's capabilities, with or without cgroup matching in nftables.
/// `exec_events`: programs are placed in their cgroup when they start, not
/// only at samples.
pub fn enforcer_capabilities(apps: bool, queueing: bool, exec_events: bool) -> Vec<crate::Capability> {
    use crate::{Capability as C, Support::*};
    let no_cgroup = "nftables here can't match cgroups (`socket cgroupv2`, Linux 5.13+): app rules are reported as not enforced";
    let policing = "policing: packets above the rate are dropped; sockets opened before the app was placed aren't limited";
    let upload = if queueing {
        "queued per rule (tc HTB) on interfaces still on default queueing, so senders slow down instead of \
         getting errors; policed on interfaces with their own queueing setup; sockets opened before the app was \
         placed aren't limited"
    } else {
        "policing (install iproute2 for queueing): packets above the rate are dropped and UDP senders get errors; \
         sockets opened before the app was placed aren't limited"
    };
    let upload_check =
        if queueing { "kernel test (TCP and UDP at 1 MB/s within 15 %, no send errors)" } else { "" };
    vec![
            if apps {
                C::new(
                    "block_app",
                    Yes,
                    if exec_events {
                        "nftables `socket cgroupv2`; a program is placed when it starts (process events), \
                         within milliseconds"
                    } else {
                        "nftables `socket cgroupv2`; a program is placed at the next sample (process events \
                         unavailable here, as in most containers)"
                    },
                    if exec_events { "kernel test (blocked without a sample)" } else { "kernel test" },
                )
            } else {
                C::new("block_app", No, no_cgroup, "")
            },
            C::new("block_remote", Yes, "nftables", "kernel test (table loads)"),
            C::new("block_user", Yes, "nftables `meta skuid`", ""),
            C::new("allow_before_block", Yes, "rule order kept in the table", ""),
            if apps {
                C::new("limit_download", Partial, policing, "kernel test (1 MB/s within 15 %)")
            } else {
                C::new("limit_download", No, no_cgroup, "")
            },
            if apps {
                C::new("limit_upload", Partial, upload, upload_check)
            } else {
                C::new("limit_upload", No, no_cgroup, "")
            },
            C::new(
                "limit_global",
                Partial,
                if queueing { "uploads queued (tc HTB), downloads policed" } else { "policing" },
                "",
            ),
            C::new("quota", Yes, "a used-up quota becomes a block", ""),
            C::new("domain_rules", Partial, "addresses from this machine's DNS answers and lookups; shared addresses (CDNs) match other sites too", "kernel test (forged answers ignored)"),
            C::new("essential_traffic", Yes, "DHCP, DHCPv6, neighbour discovery, MLD, path MTU; the API on loopback", "kernel test"),
            C::new("ask_first_packet", No, "new apps are noticed within a second", ""),
            C::new("tamper_repair", Yes, "the table is checked every 10 s and reinstalled", "kernel test"),
        ]
}

impl Enforcer for LinuxEnforcer {
    fn capabilities(&self) -> Vec<crate::Capability> {
        let c = self.lock();
        enforcer_capabilities(c.cgroup_match, c.shaper.is_some(), self.exec_events)
    }

    fn name(&self) -> &'static str {
        "linux (cgroup v2 + nftables)"
    }

    fn apply(&mut self, policy: &Policy<'_>) -> Result<EnforceReport> {
        let mut c = self.lock();
        let last = (policy.rules.clone(), policy.exhausted_quotas.to_vec());
        let report = c.apply(&last.0, &last.1);
        c.last = Some(last);
        report
    }

    fn clear(&mut self) -> Result<()> {
        let mut c = self.lock();
        c.last = None;
        c.clear()
    }
}

impl Core {
    fn apply(&mut self, rules: &RuleSet, exhausted: &[RuleId]) -> Result<EnforceReport> {
        let mut report = EnforceReport::default();
        let targets = if self.cgroup_match {
            self.cgroups.sync(rules, &mut report.warnings, &mut report.gaps)
        } else {
            for rule in crate::app_scoped_rules(rules) {
                report.gaps.push(RuleGap {
                    rule: rule.id,
                    reason: "matching apps needs Linux 5.13 or newer (nftables `socket cgroupv2`)".into(),
                });
            }
            BTreeMap::new()
        };
        let recheck = self.installed.is_some() && self.verified_at.elapsed() >= self.verify_every;
        self.sync_shaping(rules, recheck, &mut report.warnings);
        let ruleset = nft::render(&nft::RenderInput {
            table: nft::TABLE,
            rules,
            exhausted_quotas: exhausted,
            app_cgroups: &targets,
            include_loopback: self.opts.include_loopback,
            api_port: self.opts.api_port,
            shaping: self
                .shaper
                .as_ref()
                .map(|s| nft::Shaping { interfaces: &s.shaped, classes: &s.classes }),
        });
        let mut key = ruleset.clone();
        for cg in targets.values().flatten() {
            let _ = write!(key, "\n{} {:?}", cg.path, self.cgroups.id(cg));
        }
        if self.installed.is_some() && self.verified_at.elapsed() >= self.verify_every {
            self.verified_at = Instant::now();
            if !self.intact() {
                tracing::warn!(
                    "the nftables table was removed or changed outside NattoWok Limiter; reinstalling it"
                );
                self.tampered_at = Some(Instant::now());
                self.installed = None;
            }
        }
        if self.installed.as_deref() != Some(key.as_str()) {
            // On failure the previous table stays in force (nft applies a
            // script as one transaction) and the next tick tries again.
            run_nft(&ruleset)?;
            self.installed_rules = count_rules(&ruleset);
            self.installed = Some(key);
            self.verified_at = Instant::now();
            report.changed = true;
        }
        if self.tampered_at.is_some_and(|t| t.elapsed() < Duration::from_secs(300)) {
            report.warnings.push(
                "the firewall table was removed or changed by another program (for example a firewall reload) and \
                 has been reinstalled"
                    .into(),
            );
        }
        Ok(report)
    }

    fn clear(&mut self) -> Result<()> {
        let result = run_nft(&format!("table inet {0}\ndelete table inet {0}\n", nft::TABLE));
        self.installed = None;
        self.tampered_at = None;
        self.cgroups.release_all();
        if let Some(sh) = self.shaper.as_mut() {
            // Whatever the kernel lists as ours, not only what we remember.
            if let Ok(roots) = tc_roots() {
                remove_trees(&roots);
            }
            *sh = Shaper { fq_codel: sh.fq_codel, ..Default::default() };
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

    #[test]
    fn a_reused_pid_is_not_the_old_owner() {
        let root = std::env::temp_dir().join(format!("nwl-proc-reuse-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("77")).unwrap();
        let stat = |start: u64| format!("77 (app) S 1 77 77 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 {start} 0 0");
        std::fs::write(root.join("77/stat"), stat(500)).unwrap();
        let mut m = LinuxMonitor {
            proc_root: root.clone(),
            start: Instant::now(),
            owners: HashMap::new(),
            counters: None,
            known: HashMap::new(),
            recent_processes: HashMap::new(),
            warnings: Vec::new(),
        };
        assert!(m.same_process(77, Some(500)));
        assert!(m.same_process(77, None), "nothing recorded: nothing to contradict");
        // The owner exited and pid 77 now names a later process.
        std::fs::write(root.join("77/stat"), stat(900)).unwrap();
        assert!(!m.same_process(77, Some(500)));
        // Gone from /proc: what was remembered while it lived decides.
        std::fs::remove_dir_all(root.join("77")).unwrap();
        assert!(m.same_process(77, Some(500)), "exited, nothing else known");
        let info = ProcessInfo { pid: 77, name: "later".into(), exe: None, uid: None };
        m.recent_processes.insert(77, (info, 0, Some(900)));
        assert!(!m.same_process(77, Some(500)), "the remembered process is the later one");
        assert!(m.same_process(77, Some(900)));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A socket that opens, transfers and closes between two samples is
    /// still counted and attributed. Needs root (eBPF); skipped otherwise.
    #[test]
    fn short_lived_sockets_are_attributed() {
        let _guard = ebpf::test_lock();
        let opts = MonitorOptions { ebpf: true, count_loopback: true };
        let mut monitor = LinuxMonitor::new(&opts).unwrap();
        if monitor.counters.is_none() {
            return skip_unless_required("eBPF counters");
        }
        monitor.snapshot().unwrap();
        // The kernel's cookie of a socket: closed sockets are known by it only.
        let cookie = |sock: &UdpSocket| {
            use std::os::fd::AsRawFd;
            let mut cookie = 0u64;
            let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
            // SAFETY: the buffer and its length are valid for the call.
            let rc = unsafe {
                libc::getsockopt(
                    sock.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_COOKIE,
                    (&mut cookie as *mut u64).cast(),
                    &mut len,
                )
            };
            assert_eq!(rc, 0, "SO_COOKIE");
            cookie
        };
        let cookies = {
            let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
            let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
            tx.connect(rx.local_addr().unwrap()).unwrap();
            for _ in 0..20 {
                tx.send(&[7u8; 500]).unwrap();
                rx.recv(&mut [0u8; 600]).unwrap();
            }
            [cookie(&rx), cookie(&tx)]
        }; // both sockets closed before the next sample
           // Other tests in this process open and close sockets too: only these
           // two count.
        let me = std::process::id();
        let ours = |c: &&Connection| c.closed && c.pid == Some(me) && cookies.contains(&c.key.cookie);
        let snap = monitor.snapshot().unwrap();
        let mine: Vec<&Connection> = snap.connections.iter().filter(ours).collect();
        let sent: u64 = mine.iter().filter_map(|c| c.bytes_sent).sum();
        let received: u64 = mine.iter().filter_map(|c| c.bytes_recv).sum();
        assert_eq!((sent, received), (20 * 528, 20 * 528), "{mine:#?}");
        assert!(mine.iter().all(|c| c.key.protocol == Protocol::Udp));
        assert!(snap.processes.contains_key(&me));

        // Reported once: the next sample does not count them again.
        let again = monitor.snapshot().unwrap();
        assert!(!again.connections.iter().any(|c| ours(&c)), "{:#?}", again.connections);
    }
}
