//! End-to-end enforcement test against the real kernel.
//!
//! Needs root, nftables and cgroup v2, so it only runs with `NWL_E2E=1`:
//! `sudo -E NWL_E2E=1 cargo test -p nwl-platform --test linux_enforce`
//!
//! The test binary copies itself to a file named `nwl-e2e-client` and runs
//! that as the client, so rules can target the client application without
//! also matching the test process that runs the server.

use std::time::Duration;

const CLIENT_ENV: &str = "NWL_E2E_CLIENT";

fn main() {
    if let Ok(args) = std::env::var(CLIENT_ENV) {
        client(&args);
        return;
    }
    if std::env::var("NWL_E2E").as_deref() != Ok("1") {
        println!("linux_enforce: skipped (set NWL_E2E=1 and run as root)");
        return;
    }
    #[cfg(target_os = "linux")]
    e2e::run();
    #[cfg(not(target_os = "linux"))]
    println!("linux_enforce: skipped (not Linux)");
}

/// Client mode: `mode,port,secs,warmup`. Waits so the enforcer can classify
/// this process, then:
///
/// * `down`: downloads for `warmup` seconds without counting (the kernel's
///   limiter starts with a full one-second bucket), then prints the bytes
///   received during the next `secs` seconds, or `error ...`;
/// * `up`: sends over TCP for `warmup + secs` seconds (the server counts);
/// * `udp`: sends 1200-byte datagrams for `warmup + secs` seconds and prints
///   how many sends failed.
///
/// `soon-` before the mode waits only 0.1 s.
fn client(args: &str) {
    use std::io::{Read, Write};
    use std::time::Instant;
    let (mode, rest) = args.split_once(',').expect("client mode");
    let parts: Vec<f64> = rest.split(',').map(|p| p.parse().expect("numeric client arg")).collect();
    let (port, secs, warmup) = (parts[0] as u16, parts[1], parts[2]);
    let (mode, wait) = match mode.strip_prefix("soon-") {
        Some(mode) => (mode, 100),
        None => (mode, 700),
    };
    std::thread::sleep(Duration::from_millis(wait));
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let end = Instant::now() + Duration::from_secs_f64(warmup + secs);
    if mode == "up" {
        let result = (|| -> std::io::Result<()> {
            let mut s = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
            let buf = vec![0u8; 64 * 1024];
            while Instant::now() < end {
                s.write_all(&buf)?;
            }
            Ok(())
        })();
        match result {
            Ok(()) => println!("ok"),
            Err(e) => println!("error {e}"),
        }
        return;
    }
    if mode == "udp" {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let buf = [0u8; 1200];
        let mut errors = std::collections::BTreeMap::<String, u64>::new();
        while Instant::now() < end {
            if let Err(e) = socket.send_to(&buf, addr) {
                *errors.entry(e.to_string()).or_default() += 1;
            }
        }
        println!("send errors: {errors:?}");
        return;
    }
    let result = (|| -> std::io::Result<u64> {
        let mut s = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
        s.set_read_timeout(Some(Duration::from_secs(2)))?;
        let start = Instant::now() + Duration::from_secs_f64(warmup);
        let end = start + Duration::from_secs_f64(secs);
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0;
        while Instant::now() < end {
            let n = s.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if Instant::now() >= start {
                total += n as u64;
            }
        }
        Ok(total)
    })();
    match result {
        Ok(total) => println!("{total}"),
        Err(e) => println!("error {e}"),
    }
}

#[cfg(target_os = "linux")]
mod e2e {
    use super::*;

    const CLIENT_NAME: &str = "nwl-e2e-client";
    use nwl_core::model::Snapshot;
    use nwl_core::rules::{Rule, RuleSet};
    use nwl_platform::linux::{execwatch::ExecWatcher, LinuxEnforcer};
    use nwl_platform::{Enforcer, EnforcerOptions, Policy};
    use std::io::Write;
    use std::net::TcpListener;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::thread;

    /// A TCP and a UDP server on the same port that count what they receive.
    fn sink_forever(received: Arc<AtomicU64>) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let udp = std::net::UdpSocket::bind(("127.0.0.1", port)).unwrap();
        let count = received.clone();
        thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            while let Ok(n) = udp.recv(&mut buf) {
                count.fetch_add(n as u64, Ordering::Relaxed);
            }
        });
        thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let count = received.clone();
                thread::spawn(move || {
                    use std::io::Read;
                    let mut buf = vec![0u8; 64 * 1024];
                    while let Ok(n @ 1..) = stream.read(&mut buf) {
                        count.fetch_add(n as u64, Ordering::Relaxed);
                    }
                });
            }
        });
        port
    }

    /// Puts this process in a network namespace of its own with only
    /// loopback, so queueing set up on interfaces can't touch the host's.
    fn isolate_network() {
        // SAFETY: plain syscalls on a single-threaded process (no server
        // threads yet), with a zeroed, correctly sized `ifreq`.
        unsafe {
            assert_eq!(libc::unshare(libc::CLONE_NEWNET), 0, "unshare(CLONE_NEWNET)");
            let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
            assert!(fd >= 0);
            let mut req: libc::ifreq = std::mem::zeroed();
            for (i, b) in b"lo".iter().enumerate() {
                req.ifr_name[i] = *b as libc::c_char;
            }
            assert_eq!(libc::ioctl(fd, libc::SIOCGIFFLAGS, &mut req), 0);
            req.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
            assert_eq!(libc::ioctl(fd, libc::SIOCSIFFLAGS, &mut req), 0, "bring lo up");
            libc::close(fd);
        }
    }

    fn serve_forever() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                thread::spawn(move || {
                    let buf = vec![0u8; 64 * 1024];
                    while stream.write_all(&buf).is_ok() {}
                });
            }
        });
        port
    }

    fn client_binary() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("nwl-e2e-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(CLIENT_NAME);
        std::fs::copy(std::env::current_exe().unwrap(), &path).unwrap();
        path
    }

    struct Harness {
        enforcer: LinuxEnforcer,
        client: PathBuf,
        port: u16,
        sink: u16,
        received: Arc<AtomicU64>,
    }

    impl Harness {
        fn run(&mut self, rules: &RuleSet, secs: f64, warmup: f64) -> String {
            self.run_in(rules, secs, warmup, None)
        }

        /// Like `run`, with the client first placed in `cgroup` (a path
        /// under the cgroup2 mount), as systemd would have started it.
        fn run_in(&mut self, rules: &RuleSet, secs: f64, warmup: f64, cgroup: Option<&Path>) -> String {
            self.spawn(rules, &format!("down,{},{secs},{warmup}", self.port), cgroup)
        }

        /// Starts the client with `args`, then applies `rules`.
        fn spawn(&mut self, rules: &RuleSet, args: &str, cgroup: Option<&Path>) -> String {
            let child = Command::new(&self.client)
                .env(CLIENT_ENV, args)
                .stdout(Stdio::piped())
                .spawn()
                .expect("spawn client");
            if let Some(cg) = cgroup {
                std::fs::write(cg.join("cgroup.procs"), child.id().to_string()).expect("move client");
            }
            thread::sleep(Duration::from_millis(200));
            let snap = Snapshot::default();
            let report = self
                .enforcer
                .apply(&Policy {
                    rules,
                    exhausted_quotas: &[],
                    snapshot: &snap,
                    known_apps: &Default::default(),
                    hold: None,
                })
                .unwrap();
            assert!(report.warnings.is_empty(), "{:?}", report.warnings);
            let out = child.wait_with_output().unwrap();
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        }

        /// Applies `rules` first, then starts the client with `args` and
        /// never applies again: only placement at program start can catch it.
        fn start_after(&mut self, rules: &RuleSet, args: &str) -> String {
            let snap = Snapshot::default();
            self.enforcer
                .apply(&Policy {
                    rules,
                    exhausted_quotas: &[],
                    snapshot: &snap,
                    known_apps: &Default::default(),
                    hold: None,
                })
                .unwrap();
            let child = Command::new(&self.client)
                .env(CLIENT_ENV, args)
                .stdout(Stdio::piped())
                .spawn()
                .expect("spawn client");
            let out = child.wait_with_output().unwrap();
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        }

        /// Sends to the sink (`up` or `udp`) and returns what the client
        /// printed and the bytes per second the sink received after
        /// `warmup`.
        fn send(&mut self, rules: &RuleSet, mode: &str, secs: f64, warmup: f64) -> (String, f64) {
            let args = format!("{mode},{},{secs},{warmup}", self.sink);
            let received = self.received.clone();
            let measured = thread::spawn(move || {
                // The client waits 0.7 s before sending (see `client`).
                thread::sleep(Duration::from_secs_f64(0.9 + warmup));
                let before = received.load(Ordering::Relaxed);
                thread::sleep(Duration::from_secs_f64(secs - 0.4));
                (received.load(Ordering::Relaxed) - before) as f64 / (secs - 0.4)
            });
            let out = self.spawn(rules, &args, None);
            (out, measured.join().unwrap())
        }

        fn bytes(&mut self, rules: &RuleSet, secs: f64, warmup: f64) -> f64 {
            let out = self.run(rules, secs, warmup);
            out.parse().unwrap_or_else(|_| panic!("client failed: {out}"))
        }
    }

    fn rules(json: &str) -> RuleSet {
        RuleSet::new(vec![serde_json::from_str::<Rule>(json).unwrap()]).unwrap()
    }

    fn check(name: &str, ok: bool, detail: String) {
        println!("{} {name}: {detail}", if ok { "ok  " } else { "FAIL" });
        if !ok {
            std::process::exit(1);
        }
    }

    pub fn run() {
        // Process events exist only in the first network namespace: open
        // them before leaving it.
        let exec = ExecWatcher::open().expect("process events (root)");
        isolate_network();
        let enforcer = LinuxEnforcer::with_exec_watcher(
            EnforcerOptions { include_loopback: true, ..Default::default() },
            Some(exec),
        )
        .expect("enforcer available (root, nft, cgroup v2)");
        let client = client_binary();
        let received = Arc::new(AtomicU64::new(0));
        let mut h = Harness {
            enforcer,
            client: client.clone(),
            port: serve_forever(),
            sink: sink_forever(received.clone()),
            received,
        };
        let none = RuleSet::default();
        let app =
            |action: &str| rules(&format!(r#"{{"match":{{"app":"{CLIENT_NAME}"}},"action":{action}}}"#));

        let free = h.bytes(&none, 1.0, 0.0);
        check("unthrottled", free > 20e6, format!("{free:.0} B in 1 s"));

        let secs = 3.0;
        let rate = h.bytes(&app(r#"{"type":"limit","download":"1MB/s"}"#), secs, 2.0) / secs;
        check("download limit 1 MB/s", (0.85e6..=1.15e6).contains(&rate), format!("{rate:.0} B/s"));

        // A used-up quota set to slow traffic reaches the enforcer as a limit
        // with an id far above any user rule's.
        let mut slowed = app(r#"{"type":"limit","download":"1MB/s"}"#);
        slowed.rules[0].id = (1 << 49) + 1;
        let rate = h.bytes(&slowed, secs, 2.0) / secs;
        check(
            "limit with a reserved id (quota slowing)",
            (0.85e6..=1.15e6).contains(&rate),
            format!("{rate:.0} B/s"),
        );

        // Uploads are queued (tc), not dropped: senders slow down instead of
        // getting errors.
        let limit_up = app(r#"{"type":"limit","upload":"1MB/s"}"#);
        let (out, rate) = h.send(&limit_up, "up", secs, 2.0);
        check(
            "upload limit 1 MB/s (TCP)",
            out == "ok" && (0.85e6..=1.15e6).contains(&rate),
            format!("{rate:.0} B/s, {out}"),
        );
        let queued = Command::new("tc").args(["qdisc", "show", "dev", "lo"]).output().unwrap();
        let queued = String::from_utf8_lossy(&queued.stdout).into_owned();
        check("uploads go through a queue", queued.contains("htb 4e57:"), queued.trim().to_string());
        let (out, rate) = h.send(&limit_up, "udp", secs, 1.0);
        check(
            "upload limit 1 MB/s (UDP) without send errors",
            out == "send errors: {}" && (0.8e6..=1.15e6).contains(&rate),
            format!("{rate:.0} B/s, {out}"),
        );

        // An interface someone else set up is left alone (policing there).
        h.enforcer.clear().unwrap();
        let tc = |args: &str| Command::new("tc").args(args.split(' ')).output().unwrap();
        assert!(tc("qdisc add dev lo root handle 1: pfifo").status.success());
        let snap = Snapshot::default();
        let report = h
            .enforcer
            .apply(&Policy {
                rules: &limit_up,
                exhausted_quotas: &[],
                snapshot: &snap,
                known_apps: &Default::default(),
                hold: None,
            })
            .unwrap();
        let lo = String::from_utf8_lossy(&tc("qdisc show dev lo").stdout).into_owned();
        check(
            "someone else's queueing is left alone",
            lo.contains("pfifo 1:")
                && report.warnings.iter().any(|w| w.contains("lo") && w.contains("pfifo")),
            format!("{} / {:?}", lo.trim(), report.warnings),
        );
        h.enforcer.clear().unwrap();
        assert!(tc("qdisc del dev lo root").status.success());

        let blocked = h.run(&app(r#"{"type":"block"}"#), 1.0, 0.0);
        check("block", blocked.starts_with("error"), blocked);

        // A program started after the rule, connecting 0.1 s later, with no
        // apply in between: it is placed when it starts.
        h.enforcer.clear().unwrap();
        let blocked = h.start_after(&app(r#"{"type":"block"}"#), &format!("soon-down,{},1,0", h.port));
        check("blocked from its start, without waiting for a sample", blocked.starts_with("error"), blocked);
        h.enforcer.clear().unwrap();

        // systemd escapes dashes in unit names (`app-gnome-google\x2dchrome-…`).
        let escaped = cgroup2_root().join(r"e2e-app\x2dnwl-test.scope");
        std::fs::create_dir_all(&escaped).unwrap();
        let blocked = h.run_in(&app(r#"{"type":"block"}"#), 1.0, 0.0, Some(&escaped));
        check("block in a systemd-escaped cgroup", blocked.starts_with("error"), blocked);
        h.enforcer.clear().unwrap();
        // The client may still be exiting; an empty cgroup can be removed.
        for _ in 0..50 {
            if std::fs::remove_dir(&escaped).is_ok() || !escaped.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }

        let listing = |what: &str| {
            let out = Command::new("nft").args(["list", "table", "inet", "nattowok"]).output().unwrap();
            String::from_utf8_lossy(&out.stdout).contains(what)
        };
        let global = rules(r#"{"match":{"remote":["192.0.2.0/24"]},"action":{"type":"block"}}"#);
        let snap = Snapshot::default();
        let policy = Policy {
            rules: &global,
            exhausted_quotas: &[],
            snapshot: &snap,
            known_apps: &Default::default(),
            hold: None,
        };
        h.enforcer.apply(&policy).unwrap();
        check(
            "essential traffic accepted",
            listing("udp sport 68 udp dport 67 accept"),
            "DHCP in the table".into(),
        );
        // Someone flushes the firewall (`nft flush ruleset`, a reload).
        Command::new("nft").args(["delete", "table", "inet", "nattowok"]).status().unwrap();
        h.enforcer.set_verify_interval(Duration::ZERO);
        let report = h.enforcer.apply(&policy).unwrap();
        check(
            "reinstalled after an external flush",
            listing("192.0.2.0/24") && report.warnings.iter().any(|w| w.contains("reinstalled")),
            format!("{:?}", report.warnings),
        );
        h.enforcer.set_verify_interval(Duration::from_secs(10));

        h.enforcer.clear().unwrap();
        let after = h.bytes(&none, 1.0, 0.0);
        check("cleared", after > 20e6, format!("{after:.0} B in 1 s"));
        h.enforcer.clear().unwrap();

        let qdiscs = Command::new("tc").args(["qdisc", "show"]).output().unwrap();
        let leftovers = nft_tables().contains("nattowok")
            || has_nwl_cgroups(&cgroup2_root())
            || String::from_utf8_lossy(&qdiscs.stdout).contains("4e57:");
        check("no leftovers", !leftovers, "nft table, tc queues and cgroups removed".into());
        let _ = std::fs::remove_dir_all(client.parent().unwrap());
    }

    fn nft_tables() -> String {
        let out = Command::new("nft").args(["list", "tables"]).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// Where cgroup2 is mounted: `/sys/fs/cgroup`, or a directory under it
    /// on hybrid hierarchies (`/sys/fs/cgroup/unified`), where a directory
    /// made at the top would be a plain directory, not a cgroup.
    fn cgroup2_root() -> PathBuf {
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        mountinfo
            .lines()
            .find_map(|line| {
                let (left, right) = line.split_once(" - ")?;
                let mount = left.split(' ').nth(4)?;
                (right.split(' ').next()? == "cgroup2").then(|| PathBuf::from(mount))
            })
            .expect("cgroup2 mounted")
    }

    fn has_nwl_cgroups(dir: &Path) -> bool {
        std::fs::read_dir(dir).into_iter().flatten().flatten().any(|e| {
            let is_dir = e.file_type().is_ok_and(|t| t.is_dir());
            is_dir && (e.file_name().to_string_lossy().starts_with("nwl-") || has_nwl_cgroups(&e.path()))
        })
    }
}
