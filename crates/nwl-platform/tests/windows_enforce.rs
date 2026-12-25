//! End-to-end enforcement test against real Windows.
//!
//! Needs Administrator, so it only runs with `NWL_E2E=1`:
//! `$env:NWL_E2E=1; cargo test -p nwl-platform --test windows_enforce`
//!
//! The test binary copies itself to other names and runs those as clients,
//! so rules can target them without matching the test itself, which runs
//! the servers. Traffic stays on loopback, except for one connection to the
//! internet and a download.
//!
//! With `NWL_DRIVER_FOLDER` set to a folder with WinDivert 2.2 (`WinDivert.dll`
//! and `WinDivert64.sys`), limits by the packet driver are tested too.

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
    pub const MEASURE: Duration = Duration::from_secs(4);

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
        let speed = |bytes: usize, start: Instant| {
            println!("{}", (bytes as f64 / start.elapsed().as_secs_f64()) as u64)
        };
        match mode {
            // Downloads for four seconds; says how fast.
            "download" => {
                let (mut s, mut buf) = (TcpStream::connect(to).unwrap(), vec![0u8; 64 * 1024]);
                s.write_all(b"d").unwrap();
                let (start, mut bytes) = (Instant::now(), 0);
                while start.elapsed() < MEASURE {
                    bytes += s.read(&mut buf).unwrap();
                }
                return speed(bytes, start);
            }
            // Uploads for four seconds; the server says how much arrived.
            "upload" => {
                let mut s = TcpStream::connect(to).unwrap();
                s.write_all(b"u").unwrap();
                // Ends with the program. (After a write that timed out,
                // Windows doesn't promise anything about a connection.)
                std::thread::spawn(move || while s.write_all(&[0u8; 64 * 1024]).is_ok() {});
                std::thread::sleep(MEASURE + Duration::from_millis(200));
                return;
            }
            // Sends 10 MB/s in datagrams for four seconds.
            "udp-flood" => {
                let any = if to.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
                let (s, start) = (UdpSocket::bind(any).unwrap(), Instant::now());
                let mut sent = 0;
                while start.elapsed() < MEASURE {
                    while (sent as f64) < start.elapsed().as_secs_f64() * 10e6 {
                        sent += s.send_to(&[0; 1200], to).unwrap_or(1200);
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                return;
            }
            _ => {}
        }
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
    use std::sync::mpsc;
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

    /// Sends or receives as fast as it can, as the client's first byte
    /// asks; reports how much each upload brought in four seconds.
    fn bulk_server(at: &str) -> (SocketAddr, mpsc::Receiver<u64>) {
        let listener = TcpListener::bind(at).unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (Ok(mut s), tx) = (stream, tx.clone()) else { continue };
                std::thread::spawn(move || {
                    let mut buf = vec![0u8; 64 * 1024];
                    if s.read_exact(&mut buf[..1]).is_err() {
                        return;
                    }
                    if buf[0] == b'd' {
                        while s.write_all(&buf).is_ok() {}
                        return;
                    }
                    let (start, mut bytes, mut each) = (Instant::now(), 0, [0u64; 9]);
                    while let Ok(n @ 1..) = s.read(&mut buf) {
                        if start.elapsed() < super::client::MEASURE {
                            bytes += n as u64;
                            each[(start.elapsed().as_millis() / 500) as usize] += n as u64 / 1000;
                        }
                    }
                    println!("windows_enforce:   KB per half second: {each:?}");
                    let _ = tx.send(bytes / super::client::MEASURE.as_secs());
                });
            }
        });
        (addr, rx)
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
        let options = EnforcerOptions { include_loopback: true, ..Default::default() };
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

        step("a program on a drive that appears later is blocked");
        let drive = Drive::free();
        let there = PathBuf::from(format!(r"{}\nwl-other.exe", drive.0));
        let late = format!(r#"[{{"id":1,"match":{{"app":{}}},"action":{{"type":"block"}}}}]"#, json(&there));
        // Reported as not enforced yet.
        let report = b.try_apply(&late, None).unwrap();
        assert_eq!(report.gaps.len(), 1, "{report:?}");
        drive.connect(&b.dir);
        assert_eq!(ask(&there, "tcp", tcp), "ok");
        let deadline = Instant::now() + Duration::from_secs(20);
        while !b.try_apply(&late, None).unwrap().gaps.is_empty() {
            assert!(Instant::now() < deadline, "the drive isn't noticed");
            std::thread::sleep(Duration::from_millis(500));
        }
        assert!(ask(&there, "tcp", tcp).starts_with("error"));
        drop(drive);

        step("a new program is held before its first packet");
        hold(b, tcp);

        step("a real connection to the internet is blocked too");
        b.enforcer.clear().unwrap();
        b.enforcer = WindowsEnforcer::new(EnforcerOptions::default()).unwrap();
        use std::net::ToSocketAddrs;
        let github = "github.com:443".to_socket_addrs().unwrap().find(|a| a.is_ipv4()).unwrap();
        assert_eq!(ask(&client, "connect", github), "ok");
        b.apply(&block);
        assert!(ask(&client, "connect", github).starts_with("error"));
        assert_eq!(ask(&other, "connect", github), "ok");
        assert_eq!(ask(&client, "tcp", tcp), "ok", "loopback is left alone by default");

        match std::env::var_os("NWL_DRIVER_FOLDER") {
            Some(folder) => limits(b, &client, &other, folder.into()),
            None => step("no packet driver: limits are not tested"),
        }
    }

    /// A drive letter for a folder, until dropped.
    struct Drive(String);

    impl Drive {
        fn free() -> Self {
            let letter = ('G'..='Z').rev().find(|l| !Path::new(&format!(r"{l}:\")).exists()).unwrap();
            Drive(format!("{letter}:"))
        }

        fn connect(&self, folder: &Path) {
            assert!(Command::new("subst").arg(&self.0).arg(folder).status().unwrap().success());
        }
    }

    impl Drop for Drive {
        fn drop(&mut self) {
            let _ = Command::new("subst").arg(&self.0).arg("/d").status();
        }
    }

    /// Speeds that were off. All are measured before the test fails.
    static OFF: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

    fn check(ok: bool, what: String) {
        println!("windows_enforce:   {}{what}", if ok { "" } else { "WRONG: " });
        if !ok {
            OFF.lock().unwrap().push(what);
        }
    }

    fn near(what: &str, got: u64, want: u64) {
        let ok = (want * 8 / 10..=want * 115 / 100).contains(&got);
        check(ok, format!("{what}: {} KB/s, limit {} KB/s", got / 1000, want / 1000));
    }

    fn free(what: &str, got: u64, least: u64) {
        check(got > least, format!("{what}: {} KB/s", got / 1000));
    }

    /// Loopback with packets of the size real networks have, until dropped.
    /// Its own are 64 KiB: too few a second under a slow limit for TCP to
    /// keep to any speed.
    struct NetworkSizedLoopback;

    impl NetworkSizedLoopback {
        fn new() -> Self {
            Self::mtu("1500");
            NetworkSizedLoopback
        }

        fn mtu(mtu: &str) {
            for ip in ["ipv4", "ipv6"] {
                let args =
                    ["interface", ip, "set", "subinterface", "1", &format!("mtu={mtu}"), "store=active"];
                let out = Command::new("netsh").args(args).output().unwrap();
                println!(
                    "windows_enforce:   {ip} mtu {mtu}: {}",
                    String::from_utf8_lossy(&out.stdout).trim()
                );
            }
        }
    }

    impl Drop for NetworkSizedLoopback {
        fn drop(&mut self) {
            Self::mtu("4294967295");
        }
    }

    fn limits(b: &mut Bench, client: &Path, other: &Path, folder: PathBuf) {
        let app = json(client);
        let options = |include_loopback| EnforcerOptions {
            include_loopback,
            driver_folder: Some(folder.clone()),
            ..Default::default()
        };
        b.enforcer.clear().unwrap();
        b.enforcer = WindowsEnforcer::new(options(true)).unwrap();
        assert!(b.enforcer.name().contains("packet driver"), "{}", b.enforcer.name());
        let speed = |exe: &Path, to| ask(exe, "download", to).parse::<u64>().unwrap();
        let sized = NetworkSizedLoopback::new();
        for at in [TCP4, TCP6] {
            step(&format!("limits at {at}"));
            let (bulk, uploads) = bulk_server(at);
            let limit = |rates: &str, app: &str| {
                format!(r#"[{{"id":1,"match":{{{app}}},"action":{{"type":"limit",{rates}}}}}]"#)
            };
            let one = format!(r#""app":{app}"#);
            b.apply(&limit(r#""download":"500KB/s""#, &one));
            let twin = start(client, "download", bulk);
            let got = speed(client, bulk);
            let twin = String::from_utf8(twin.wait_with_output().unwrap().stdout).unwrap();
            near("two downloads of one app together", got + twin.trim().parse::<u64>().unwrap(), 500_000);
            free("another app", speed(other, bulk), 20_000_000);

            b.apply(&limit(r#""upload":"300KB/s","download":"1MB/s""#, &one));
            println!("windows_enforce:   {:?}", b.enforcer.describe_limits());
            ask(client, "upload", bulk);
            println!("windows_enforce:   {:?}", b.enforcer.describe_limits());
            near("upload", uploads.recv_timeout(Duration::from_secs(20)).unwrap(), 300_000);
            near("download beside it", speed(client, bulk), 1_000_000);

            let sink = UdpSocket::bind(at).unwrap();
            sink.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
            let mut flood = start(client, "udp-flood", sink.local_addr().unwrap());
            let (mut buf, mut bytes) = ([0u8; 2048], 0);
            let started = Instant::now();
            while started.elapsed() < super::client::MEASURE {
                bytes += sink.recv(&mut buf).unwrap_or(0) as u64;
            }
            flood.wait().unwrap();
            near("datagrams", bytes / super::client::MEASURE.as_secs(), 300_000);

            b.apply(&limit(r#""download":"2MB/s""#, ""));
            near("everything together", speed(other, bulk), 2_000_000);
            b.apply("[]");
            free("after the limits", speed(client, bulk), 20_000_000);
        }

        drop(sized);

        step("a real download is limited");
        b.enforcer.clear().unwrap();
        b.enforcer = WindowsEnforcer::new(options(false)).unwrap();
        let curl = PathBuf::from(std::env::var("SystemRoot").unwrap()).join(r"System32\curl.exe");
        let fetch = || {
            let url = "https://static.rust-lang.org/rustup/dist/x86_64-pc-windows-msvc/rustup-init.exe";
            let args = ["-s", "-o", "NUL", "--max-time", "8", "-w", "%{speed_download}", url];
            let out = Command::new(&curl).args(args).output().unwrap();
            String::from_utf8_lossy(&out.stdout).trim().parse::<f64>().unwrap() as u64
        };
        free("without a limit", fetch(), 2_000_000);
        let curl = json(&curl);
        b.apply(&format!(
            r#"[{{"id":1,"match":{{"app":{curl}}},"action":{{"type":"limit","download":"500KB/s"}}}}]"#
        ));
        near("with a limit of 500 KB/s", fetch(), 500_000);
        b.apply("[]");
        free("after the limit", fetch(), 2_000_000);
        let off = std::mem::take(&mut *OFF.lock().unwrap());
        assert!(off.is_empty(), "wrong speeds: {off:#?}");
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
