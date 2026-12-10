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
pub mod netman;
pub mod nft;
pub mod procfs;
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

use crate::{
    EnforceReport, Enforcer, EnforcerOptions, Error, Monitor, MonitorOptions, Policy, Result, RuleGap,
};
use nwl_core::model::{ConnKey, Connection, ProcessInfo, Protocol, Snapshot};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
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
    recent_processes: HashMap<u32, (ProcessInfo, u64)>,
    warnings: Vec<String>,
}

/// A socket the counters saw, for reporting it after it is gone.
struct KnownSocket {
    key: ConnKey,
    pid: Option<u32>,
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
                self.recent_processes.insert(pid, (info.clone(), snap.mono_ms));
                info
            }
            None => match (self.recent_processes.get(&pid), comm) {
                (Some((info, _)), _) => info.clone(),
                // Exited before we ever saw it (e.g. a 30 ms `getent`): use
                // the name, and the executable of another recent process of
                // that name so it groups with the same application.
                (None, Some(name)) => {
                    let exe = self
                        .recent_processes
                        .values()
                        .find(|(p, _)| p.name == name)
                        .and_then(|(p, _)| p.exe.clone());
                    ProcessInfo { pid, name, exe, uid: None }
                }
                (None, None) => return false,
            },
        };
        snap.processes.insert(pid, info);
        true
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
                    let known = self.known.entry(cookie).or_insert(KnownSocket {
                        key: s.key.clone(),
                        pid,
                        reported: (0, 0),
                        changed_ms: mono_ms,
                    });
                    if known.reported != (c.tx, c.rx) {
                        known.changed_ms = mono_ms;
                    }
                    (known.key, known.pid, known.reported) = (s.key.clone(), pid, (c.tx, c.rx));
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
                    reported: (0, 0),
                    changed_ms: mono_ms,
                });
                if known.reported == (c.tx, c.rx) {
                    continue;
                }
                known.reported = (c.tx, c.rx);
                known.changed_ms = mono_ms;
                let (key, pid) = (known.key.clone(), known.pid);
                let pid = pid.filter(|&p| self.process(&mut snap, p, c.comm()));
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
        self.recent_processes.retain(|_, (_, seen)| mono_ms.saturating_sub(*seen) <= PROCESS_RETAIN_MS);
        snap.interfaces = procfs::interface_counters(&self.proc_root);
        Ok(snap)
    }
}

pub struct LinuxEnforcer {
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
}

/// `nft` must answer within this; a hung `nft` must not freeze the engine.
const NFT_TIMEOUT: Duration = Duration::from_secs(30);
/// How often the installed table is checked against what was installed.
const VERIFY_EVERY: Duration = Duration::from_secs(10);

impl LinuxEnforcer {
    pub fn new(opts: EnforcerOptions) -> Result<Self> {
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
        Ok(Self {
            opts,
            cgroups,
            cgroup_match,
            installed: None,
            installed_rules: 0,
            verified_at: Instant::now(),
            verify_every: VERIFY_EVERY,
            tampered_at: None,
        })
    }

    /// How often the installed table is checked (tests use zero).
    pub fn set_verify_interval(&mut self, every: Duration) {
        self.verify_every = every;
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
pub fn enforcer_capabilities(apps: bool) -> Vec<crate::Capability> {
    use crate::{Capability as C, Support::*};
    let no_cgroup = "nftables here can't match cgroups (`socket cgroupv2`, Linux 5.13+): app rules are reported as not enforced";
    let policing = "policing: packets above the rate are dropped; sockets opened before the app was placed aren't limited";
    vec![
            if apps {
                C::new("block_app", Yes, "nftables `socket cgroupv2`", "kernel test")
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
            if apps { C::new("limit_upload", Partial, policing, "") } else { C::new("limit_upload", No, no_cgroup, "") },
            C::new("limit_global", Partial, "policing", ""),
            C::new("quota", Yes, "a used-up quota becomes a block", ""),
            C::new("domain_rules", Partial, "addresses from this machine's DNS answers and lookups; shared addresses (CDNs) match other sites too", "kernel test (forged answers ignored)"),
            C::new("essential_traffic", Yes, "DHCP, DHCPv6, neighbour discovery, MLD, path MTU; the API on loopback", "kernel test"),
            C::new("tamper_repair", Yes, "the table is checked every 10 s and reinstalled", "kernel test"),
        ]
}

impl Enforcer for LinuxEnforcer {
    fn capabilities(&self) -> Vec<crate::Capability> {
        enforcer_capabilities(self.cgroup_match)
    }

    fn name(&self) -> &'static str {
        "linux (cgroup v2 + nftables)"
    }

    fn apply(&mut self, policy: &Policy<'_>) -> Result<EnforceReport> {
        let mut report = EnforceReport::default();
        let targets = if self.cgroup_match {
            self.cgroups.sync(policy.rules, &mut report.warnings, &mut report.gaps)
        } else {
            for rule in crate::app_scoped_rules(policy.rules) {
                report.gaps.push(RuleGap {
                    rule: rule.id,
                    reason: "matching apps needs Linux 5.13 or newer (nftables `socket cgroupv2`)".into(),
                });
            }
            BTreeMap::new()
        };
        let ruleset = nft::render(&nft::RenderInput {
            table: nft::TABLE,
            rules: policy.rules,
            exhausted_quotas: policy.exhausted_quotas,
            app_cgroups: &targets,
            include_loopback: self.opts.include_loopback,
            api_port: self.opts.api_port,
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
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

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
        {
            let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
            let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
            tx.connect(rx.local_addr().unwrap()).unwrap();
            for _ in 0..20 {
                tx.send(&[7u8; 500]).unwrap();
                rx.recv(&mut [0u8; 600]).unwrap();
            }
        } // both sockets closed before the next sample
        let snap = monitor.snapshot().unwrap();
        let me = std::process::id();
        let mine: Vec<&Connection> =
            snap.connections.iter().filter(|c| c.closed && c.pid == Some(me)).collect();
        let sent: u64 = mine.iter().filter_map(|c| c.bytes_sent).sum();
        let received: u64 = mine.iter().filter_map(|c| c.bytes_recv).sum();
        assert_eq!((sent, received), (20 * 528, 20 * 528), "{mine:#?}");
        assert!(mine.iter().all(|c| c.key.protocol == Protocol::Udp));
        assert!(snap.processes.contains_key(&me));

        // Reported once: the next sample does not count them again.
        let again = monitor.snapshot().unwrap();
        assert!(!again.connections.iter().any(|c| c.closed && c.pid == Some(me)));
    }
}
