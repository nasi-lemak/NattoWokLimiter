//! End-to-end enforcement test against real Windows.
//!
//! Needs Administrator, so it only runs with `NWL_E2E=1`:
//! `$env:NWL_E2E=1; cargo test -p nwl-platform --test windows_enforce`
//!
//! The test binary copies itself to other names and runs those as clients,
//! so rules can target them without matching the test itself, which runs
//! the servers. Traffic stays on loopback, except for one connection to the
//! internet.

fn main() {
    if let Ok(args) = std::env::var("NWL_E2E_CLIENT") {
        client::run(&args);
        return;
    }
    if std::env::var("NWL_E2E").as_deref() != Ok("1") {
        println!("windows_enforce: skipped (set NWL_E2E=1 and run as Administrator)");
        return;
    }
    #[cfg(windows)]
    e2e::run();
    #[cfg(not(windows))]
    println!("windows_enforce: skipped (not Windows)");
}

/// What the copies of this program do, chosen by `mode,address`.
mod client {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream, UdpSocket};
    use std::time::{Duration, Instant};

    const WAIT: Duration = Duration::from_secs(2);

    /// Opens a connection that echoes; returns a function that sends one
    /// message and waits for it to come back.
    fn open(udp: bool, to: SocketAddr) -> std::io::Result<Box<dyn FnMut() -> std::io::Result<()>>> {
        let mut buf = [0u8; 16];
        if udp {
            let any = if to.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
            let s = UdpSocket::bind(any)?;
            s.connect(to)?;
            s.set_read_timeout(Some(WAIT))?;
            return Ok(Box::new(move || {
                s.send(b"hello")?;
                s.recv(&mut buf).map(drop)
            }));
        }
        let mut s = TcpStream::connect_timeout(&to, WAIT)?;
        s.set_read_timeout(Some(WAIT))?;
        Ok(Box::new(move || {
            s.write_all(b"hello")?;
            s.read_exact(&mut buf[..5])
        }))
    }

    pub fn run(args: &str) {
        let (mode, to) = args.split_once(',').expect("mode,address");
        let to: SocketAddr = to.parse().expect("an address");
        let udp = mode.starts_with("udp");
        if mode == "connect" {
            // Only connects (to a server that doesn't echo).
            match TcpStream::connect_timeout(&to, Duration::from_secs(5)) {
                Ok(_) => println!("ok"),
                Err(e) => println!("error {e}"),
            }
            return;
        }
        let once = open(udp, to).and_then(|mut echo| echo().map(|()| echo));
        let mut echo = match once {
            Ok(echo) => echo,
            Err(e) => return println!("error {e}"),
        };
        println!("ok");
        if mode.ends_with("-stay") {
            // Keeps talking until it is cut off, for ten seconds at most.
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(10) {
                if let Err(e) = echo() {
                    return println!("cut {e}");
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            println!("still open");
        }
    }
}

#[cfg(windows)]
mod e2e {
    use nwl_core::model::{AppId, ProcessInfo, Snapshot};
    use nwl_core::rules::RuleSet;
    use nwl_platform::windows::{wfp::Wfp, WindowsEnforcer, WindowsMonitor};
    use nwl_platform::winplan::Hold;
    use nwl_platform::{EnforceReport, Enforcer, EnforcerOptions, Monitor, Policy};
    use std::collections::BTreeSet;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpListener, UdpSocket};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    const TCP4: &str = "127.0.0.1:0";
    const TCP6: &str = "[::1]:0";

    fn tcp_echo(at: &str) -> SocketAddr {
        let listener = TcpListener::bind(at).unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                std::thread::spawn(move || {
                    let mut buf = [0u8; 64];
                    while let Ok(n) = s.read(&mut buf) {
                        if n == 0 || s.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                });
            }
        });
        addr
    }

    fn udp_echo(at: &str) -> SocketAddr {
        let s = UdpSocket::bind(at).unwrap();
        let addr = s.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            loop {
                if let Ok((n, from)) = s.recv_from(&mut buf) {
                    let _ = s.send_to(&buf[..n], from);
                }
            }
        });
        addr
    }

    struct Bench {
        enforcer: WindowsEnforcer,
        snapshot: Snapshot,
        known: BTreeSet<AppId>,
        dir: PathBuf,
    }

    impl Bench {
        /// A copy of this program under another name.
        fn copy(&self, name: &str) -> PathBuf {
            let to = self.dir.join(name);
            std::fs::copy(std::env::current_exe().unwrap(), &to).unwrap();
            to
        }

        fn try_apply(&mut self, rules: &str, hold: Option<Hold>) -> nwl_platform::Result<EnforceReport> {
            let rules = RuleSet::new(serde_json::from_str(rules).expect(rules)).unwrap();
            self.enforcer.apply(&Policy {
                rules: &rules,
                exhausted_quotas: &[],
                snapshot: &self.snapshot,
                known_apps: &self.known,
                hold,
            })
        }

        fn apply(&mut self, rules: &str) -> EnforceReport {
            let report = self.try_apply(rules, None).unwrap();
            assert!(report.gaps.is_empty(), "{:?}", report.gaps);
            report
        }
    }

    fn start(exe: &Path, mode: &str, to: SocketAddr) -> Child {
        Command::new(exe)
            .env("NWL_E2E_CLIENT", format!("{mode},{to}"))
            .stdout(Stdio::piped())
            .spawn()
            .unwrap()
    }

    fn ask(exe: &Path, mode: &str, to: SocketAddr) -> String {
        let out = start(exe, mode, to).wait_with_output().unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn json(path: &Path) -> String {
        serde_json::to_string(&path.to_string_lossy()).unwrap()
    }

    fn step(what: &str) {
        println!("windows_enforce: {what}");
    }

    pub fn run() {
        let dir = std::env::temp_dir().join(format!("nwl e2e ü {}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // As the monitor sees programs: links and short names resolved.
        let dir = std::fs::canonicalize(&dir).unwrap();
        let dir = PathBuf::from(dir.to_str().unwrap().trim_start_matches(r"\\?\"));
        let options = EnforcerOptions { include_loopback: true, api_port: None };
        let mut b = Bench {
            enforcer: WindowsEnforcer::new(options).unwrap(),
            snapshot: Snapshot::default(),
            known: BTreeSet::new(),
            dir,
        };
        // Whatever happens, leave nothing behind.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| tests(&mut b)));
        b.enforcer.clear().unwrap();
        let left = Wfp::open().unwrap().installed().unwrap();
        let _ = std::fs::remove_dir_all(&b.dir);
        if let Err(e) = result {
            std::panic::resume_unwind(e);
        }
        assert!(left.is_empty(), "{} filters left after clear", left.len());
        println!("windows_enforce: ok");
    }

    fn tests(b: &mut Bench) {
        let client = b.copy("NWL Client ü.exe");
        let other = b.copy("nwl-other.exe");
        let servers = [
            ("tcp", tcp_echo(TCP4)),
            ("tcp", tcp_echo(TCP6)),
            ("udp", udp_echo(TCP4)),
            ("udp", udp_echo(TCP6)),
        ];
        let app = json(&client);
        let block = format!(r#"[{{"id":1,"match":{{"app":{app}}},"action":{{"type":"block"}}}}]"#);

        step("a blocked program can't connect, another can");
        for (mode, to) in servers {
            assert_eq!(ask(&client, mode, to), "ok", "{mode} {to} before the rule");
        }
        b.apply(&block);
        for (mode, to) in servers {
            let said = ask(&client, mode, to);
            assert!(said.starts_with("error"), "{mode} {to} blocked: {said}");
            assert_eq!(ask(&other, mode, to), "ok", "{mode} {to}, not blocked");
        }
        assert!(!b.apply(&block).changed, "nothing to do the second time");

        step("an earlier allow rule makes an exception to a block");
        let (tcp, other_tcp) = (servers[0].1, tcp_echo(TCP4));
        let port = tcp.port();
        b.apply(&format!(
            r#"[{{"id":1,"match":{{"app":{app},"remote_ports":[{port}]}},"action":{{"type":"allow"}}}},
                {{"id":2,"match":{{"app":{app}}},"action":{{"type":"block"}}}}]"#
        ));
        assert_eq!(ask(&client, "tcp", tcp), "ok");
        assert!(ask(&client, "tcp", other_tcp).starts_with("error"));

        step("a block by address and port");
        let port = other_tcp.port();
        b.apply(&format!(
            r#"[{{"id":1,"match":{{"remote":["127.0.0.0/30"],"remote_ports":["{port}-{port}"],"protocol":"tcp"}},
                 "action":{{"type":"block","direction":"out"}}}}]"#
        ));
        assert_eq!(ask(&client, "tcp", tcp), "ok");
        assert!(ask(&client, "tcp", other_tcp).starts_with("error"));

        step("a server can't accept");
        // This test is the server: only its port is blocked.
        b.apply(&format!(
            r#"[{{"id":1,"match":{{"local_ports":[{port}],"protocol":"tcp"}},
                 "action":{{"type":"block","direction":"in"}}}}]"#
        ));
        assert_eq!(ask(&client, "tcp", tcp), "ok");
        assert!(ask(&client, "tcp", other_tcp).starts_with("error"));

        step("a block stops what was already open");
        b.apply("[]");
        let mut open: Vec<_> = servers
            .iter()
            .map(|(mode, to)| {
                let mut child = start(&client, &format!("{mode}-stay"), *to);
                let mut out = BufReader::new(child.stdout.take().unwrap());
                let mut line = String::new();
                out.read_line(&mut line).unwrap();
                assert_eq!(line.trim(), "ok", "{mode} {to}");
                (mode, to, child, out)
            })
            .collect();
        b.apply(&block);
        for (mode, to, child, out) in &mut open {
            let mut line = String::new();
            out.read_line(&mut line).unwrap();
            child.wait().unwrap();
            assert!(line.starts_with("cut"), "{mode} {to}: {line}");
        }

        step("filters someone removes come back");
        let ids = Wfp::open().unwrap().installed().unwrap();
        ids.iter().for_each(|&id| Wfp::sabotage(id).unwrap());
        assert_eq!(ask(&client, "tcp", tcp), "ok", "the filters are gone");
        let deadline = Instant::now() + Duration::from_secs(20);
        let report = loop {
            let report = b.apply(&block);
            if report.changed || Instant::now() > deadline {
                break report;
            }
            std::thread::sleep(Duration::from_millis(500));
        };
        assert!(report.warnings.iter().any(|w| w.contains("put back")), "{report:?}");
        assert!(ask(&client, "tcp", tcp).starts_with("error"));

        step("a new program is held before its first packet");
        hold(b, tcp);

        step("a real connection to the internet is blocked too");
        let real = EnforcerOptions { include_loopback: false, api_port: None };
        b.enforcer.clear().unwrap();
        b.enforcer = WindowsEnforcer::new(real).unwrap();
        use std::net::ToSocketAddrs;
        let github = "github.com:443".to_socket_addrs().unwrap().find(|a| a.is_ipv4()).unwrap();
        assert_eq!(ask(&client, "connect", github), "ok");
        b.apply(&block);
        assert!(ask(&client, "connect", github).starts_with("error"));
        assert_eq!(ask(&other, "connect", github), "ok");
        assert_eq!(ask(&client, "tcp", tcp), "ok", "loopback is left alone by default");
    }

    fn hold(b: &mut Bench, tcp: SocketAddr) {
        let newcomer = b.copy("NWL Newcomer.exe");
        let mut monitor = WindowsMonitor::new().unwrap();
        // Everything that runs now is known (this is a shared machine).
        let mut sys: Vec<PathBuf> = nwl_platform::windows::running_programs();
        sys.push(std::env::current_exe().unwrap());
        b.known = sys
            .into_iter()
            .map(|p| ProcessInfo { pid: 1, name: String::new(), exe: Some(p), uid: None }.app_id())
            .chain([AppId("System".into())])
            .collect();
        monitor.snapshot().unwrap();
        let hold = Hold { allowed: vec![], system_too: true };
        b.try_apply("[]", Some(hold.clone())).unwrap();
        let said = ask(&newcomer, "tcp", tcp);
        assert!(said.starts_with("error"), "held: {said}");
        let deadline = Instant::now() + Duration::from_secs(10);
        let exe = loop {
            let snap = monitor.snapshot().unwrap();
            let found = snap.connections.iter().find(|c| c.closed && c.key.remote == Some(tcp));
            if let Some(c) = found {
                break snap.process_of(c).unwrap().app_id();
            }
            assert!(Instant::now() < deadline, "the attempt wasn't reported");
            std::thread::sleep(Duration::from_millis(100));
        };
        assert_eq!(exe.0, newcomer.to_string_lossy(), "named as on disk");
        // Allowed: it gets through, for a while or for good.
        b.try_apply("[]", Some(Hold { allowed: vec![exe], ..hold.clone() })).unwrap();
        assert_eq!(ask(&newcomer, "tcp", tcp), "ok");
        // Services aren't held unless wanted; the filters still install.
        b.try_apply("[]", Some(Hold { system_too: false, ..hold })).unwrap();
        b.try_apply("[]", None).unwrap();
        b.known.clear();
        assert_eq!(ask(&newcomer, "tcp", tcp), "ok");
    }
}
