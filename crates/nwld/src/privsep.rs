//! Privilege separation (Linux).
//!
//! `nwld` starts as root, opens what needs root (the traffic monitor, the
//! enforcer, the DNS watcher), and then runs everything else (the rule
//! engine, the HTTP API and dashboard, the sign-in sockets, saved state) in
//! a second process under an unprivileged account (`nwld` by default). The
//! root process, the *helper*, then only answers a fixed set of commands on
//! a socket pair:
//!
//! | Command    | What root does                                          |
//! |------------|---------------------------------------------------------|
//! | `snapshot` | samples sockets and traffic                             |
//! | `apply`    | installs rules (nftables, cgroups, tc) for a rule set   |
//! | `close`    | closes one connection                                   |
//! | `clear`    | removes everything it installed                         |
//! | `dns`      | hands over DNS answers seen since the last call         |
//!
//! Requests are size-limited JSON, parsed into typed values; anything else
//! ends the session. Rules are applied against the helper's *own* latest
//! snapshot, never one sent by the worker, and the enforcer treats every
//! rule field as data (typed addresses and ports, sanitized names), so a
//! compromised worker can do what an administrator of the API could
//! (change rules, close connections), not run code as root.
//!
//! The helper exits when the worker does, with its exit status; the worker
//! gets SIGTERM if the helper dies.

use crate::store;
use anyhow::{bail, Context};
use nwl_core::api::Capability;
use nwl_core::api::RuleGap;
use nwl_core::dns::Answer;
use nwl_core::model::{ConnKey, Snapshot};
use nwl_core::rules::{Rule, RuleId, RuleSet};
use nwl_platform::{EnforceReport, Enforcer, Monitor, Policy};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::{BTreeSet, VecDeque};
use std::ffi::CString;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// The account the worker runs as unless `--user` says otherwise.
pub const DEFAULT_USER: &str = "nwld";

/// The file descriptor the worker finds its end of the socket pair on.
const WORKER_FD: RawFd = 3;

/// Requests are small (a rule set at most); replies can carry a large
/// snapshot but come from root.
const MAX_REQUEST: u32 = 16 << 20;
const MAX_REPLY: u32 = 512 << 20;
/// More than any rule set the engine produces (rules plus apps waiting for
/// an answer).
const MAX_APPLY_RULES: usize = nwl_core::rules::MAX_RULES + 10_000;
/// DNS answers kept for the worker between two `dns` calls.
const MAX_DNS_QUEUE: usize = 20_000;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Snapshot,
    Apply { rules: Vec<Rule>, exhausted: Vec<RuleId> },
    Close { key: ConnKey },
    Clear,
    Dns,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Snapshot(Result<Snapshot, String>),
    Applied(Result<Report, String>),
    Done(Result<(), String>),
    Dns(Vec<DnsAnswer>),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Report {
    pub changed: bool,
    pub warnings: Vec<String>,
    pub gaps: Vec<RuleGap>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsAnswer {
    pub ip: IpAddr,
    pub names: Vec<String>,
    pub ttl: u32,
    pub claimed: bool,
}

/// What the helper tells the worker first.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hello {
    pub state_dir: PathBuf,
    pub auth_dir: PathBuf,
    pub monitor: String,
    pub enforcer: String,
    pub monitoring: Vec<Capability>,
    pub enforcement: Vec<Capability>,
    /// Startup warnings (degraded monitoring, enforcement unavailable).
    pub warnings: Vec<String>,
    /// Whether enforcement works (not monitor-only, no backend failure).
    pub enforcing: bool,
    /// Whether DNS answers are watched (the `dns` command has data).
    pub dns: bool,
}

fn write_frame(w: &mut impl Write, value: &impl Serialize) -> io::Result<()> {
    let body = serde_json::to_vec(value).map_err(io::Error::other)?;
    let len = u32::try_from(body.len()).map_err(|_| io::Error::other("message too large"))?;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(&body)?;
    w.flush()
}

/// Reads one message; `Ok(None)` at a clean end of the stream.
fn read_frame<T: DeserializeOwned>(r: &mut impl Read, max: u32) -> io::Result<Option<T>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len);
    if len > max {
        return Err(io::Error::other(format!("message of {len} bytes refused (at most {max})")));
    }
    let mut body = vec![0u8; len as usize];
    r.read_exact(&mut body)?;
    serde_json::from_slice(&body).map(Some).map_err(|e| io::Error::other(format!("malformed message: {e}")))
}

// ---------------------------------------------------------------------------
// The account

#[derive(Debug, Clone)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
}

impl Account {
    pub fn lookup(name: &str) -> io::Result<Option<Account>> {
        let c_name = CString::new(name).map_err(|_| io::Error::other("account names can't contain NUL"))?;
        let mut buf = vec![0u8; 16 * 1024];
        // SAFETY: an all-zero passwd is a valid out-parameter.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: valid name, buffer and out-parameters.
        let rc = unsafe {
            libc::getpwnam_r(c_name.as_ptr(), &mut pwd, buf.as_mut_ptr().cast(), buf.len(), &mut result)
        };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        if result.is_null() {
            return Ok(None);
        }
        Ok(Some(Account { name: name.to_string(), uid: pwd.pw_uid, gid: pwd.pw_gid }))
    }
}

// ---------------------------------------------------------------------------
// Handing the state directory to the account

fn cvt(rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

fn open_at(dir: RawFd, name: &std::ffi::CStr, flags: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: valid directory fd and NUL-terminated name; the new fd is owned.
    let fd = cvt(unsafe { libc::openat(dir, name.as_ptr(), flags | libc::O_CLOEXEC) })?;
    // SAFETY: a fresh fd nobody else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn stat_fd(fd: RawFd) -> io::Result<libc::stat> {
    // SAFETY: an all-zero stat is a valid out-parameter; fd is open.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    cvt(unsafe { libc::fstat(fd, &mut st) })?;
    Ok(st)
}

fn chown_fd(fd: RawFd, st: &libc::stat, account: &Account) -> io::Result<()> {
    if st.st_uid == account.uid && st.st_gid == account.gid {
        return Ok(());
    }
    // SAFETY: an O_PATH (or ordinary) fd and an empty path with AT_EMPTY_PATH
    // change the file the fd refers to, nothing else.
    cvt(unsafe { libc::fchownat(fd, c"".as_ptr(), account.uid, account.gid, libc::AT_EMPTY_PATH) })?;
    Ok(())
}

/// Makes `dir` and what is in it belong to `account`, without following
/// symbolic links and without touching anything linked from elsewhere: each
/// entry is opened (`O_PATH | O_NOFOLLOW`) and changed through that handle,
/// directories are descended through handles too, and files with more than
/// one hard link, devices, sockets and links are left alone. State written
/// by an earlier `nwld` running entirely as root becomes the worker's.
pub fn give_tree(dir: &Path, account: &Account) -> io::Result<()> {
    let c_dir = CString::new(dir.as_os_str().as_encoded_bytes()).map_err(io::Error::other)?;
    let fd = open_at(libc::AT_FDCWD, &c_dir, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW)?;
    give_dir(fd, account, 0)
}

fn give_dir(dir: OwnedFd, account: &Account, depth: u32) -> io::Result<()> {
    let st = stat_fd(dir.as_raw_fd())?;
    chown_fd(dir.as_raw_fd(), &st, account)?;
    if depth >= 8 {
        return Ok(());
    }
    // The directory the fd refers to, whatever its path is by now.
    let entries = std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))?;
    for entry in entries {
        let name = entry?.file_name();
        let Ok(c_name) = CString::new(name.as_encoded_bytes()) else { continue };
        let Ok(fd) = open_at(dir.as_raw_fd(), &c_name, libc::O_PATH | libc::O_NOFOLLOW) else { continue };
        let st = stat_fd(fd.as_raw_fd())?;
        match st.st_mode & libc::S_IFMT {
            libc::S_IFDIR => {
                let sub = open_at(fd.as_raw_fd(), c".", libc::O_RDONLY | libc::O_DIRECTORY)?;
                give_dir(sub, account, depth + 1)?;
            }
            libc::S_IFREG if st.st_nlink == 1 => chown_fd(fd.as_raw_fd(), &st, account)?,
            // Old sign-in sockets are replaced by the worker; links are
            // left as they are.
            libc::S_IFSOCK | libc::S_IFLNK => {}
            _ => tracing::warn!("left {:?} as it is (not a plain file with one link)", name),
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The helper (root)

/// Answers DNS lookups the watcher saw, oldest dropped first when full.
type DnsQueue = Arc<Mutex<VecDeque<Answer>>>;

pub struct Helper {
    pub monitor: Box<dyn Monitor>,
    pub enforcer: Box<dyn Enforcer>,
    pub hello: Hello,
    pub dns: Option<DnsQueue>,
}

/// Starts the DNS watcher feeding a queue, if it can be opened.
pub fn watch_dns() -> Option<DnsQueue> {
    let watcher = match nwl_platform::linux::dnswatch::DnsWatcher::open() {
        Ok(w) => w,
        Err(e) => {
            tracing::info!("not watching DNS answers ({e})");
            return None;
        }
    };
    let queue: DnsQueue = Arc::default();
    let sink = queue.clone();
    let spawned = std::thread::Builder::new().name("dns".into()).spawn(move || {
        let err = watcher.run(|answers| {
            let mut q = sink.lock().unwrap_or_else(|p| p.into_inner());
            for a in answers {
                if q.len() >= MAX_DNS_QUEUE {
                    // Claims make room for what name servers said.
                    match q.iter().position(|a| a.claimed) {
                        _ if a.claimed => continue,
                        Some(i) => drop(q.remove(i)),
                        None => drop(q.pop_front()),
                    }
                }
                q.push_back(a);
            }
        });
        tracing::warn!("stopped watching DNS answers: {err}");
    });
    spawned.ok().map(|_| queue)
}

/// Starts the worker: this same program, as `account`, with its end of the
/// socket pair on fd 3.
pub fn spawn_worker(
    account: &Account,
    theirs: &UnixStream,
    auth_dir: &Path,
) -> io::Result<std::process::Child> {
    let fd = theirs.as_raw_fd();
    let parent = std::process::id();
    let mut cmd = std::process::Command::new("/proc/self/exe");
    cmd.arg0("nwld")
        .args(std::env::args_os().skip(1))
        .arg("--privsep-fd")
        .arg(WORKER_FD.to_string())
        .uid(account.uid)
        .gid(account.gid)
        .env("NWL_AUTH_DIR", auth_dir)
        .env("HOME", "/")
        .current_dir("/")
        .stdin(std::process::Stdio::null());
    // SAFETY: only async-signal-safe calls between fork and exec. They run
    // after the uid/gid change (std clears supplementary groups when root
    // sets a uid), so the death signal isn't reset by it.
    unsafe {
        cmd.pre_exec(move || {
            if fd == WORKER_FD {
                cvt(libc::fcntl(fd, libc::F_SETFD, 0))?;
            } else {
                cvt(libc::dup2(fd, WORKER_FD))?;
            }
            cvt(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM))?;
            if libc::getppid() as u32 != parent {
                return Err(io::Error::other("the helper is gone"));
            }
            Ok(())
        });
    }
    cmd.spawn()
}

impl Helper {
    /// Serves the worker until it closes its end (or breaks the protocol).
    pub fn serve(mut self, stream: &mut UnixStream) -> io::Result<()> {
        write_frame(stream, &self.hello)?;
        let mut last = Snapshot::default();
        let no_apps = BTreeSet::new();
        while let Some(request) = read_frame::<Request>(stream, MAX_REQUEST)? {
            let reply = match request {
                Request::Snapshot => Reply::Snapshot(match self.monitor.snapshot() {
                    Ok(snap) => {
                        last = snap.clone();
                        Ok(snap)
                    }
                    Err(e) => Err(e.to_string()),
                }),
                Request::Apply { rules, exhausted } => Reply::Applied(if rules.len() > MAX_APPLY_RULES {
                    Err(format!("{} rules refused (at most {MAX_APPLY_RULES})", rules.len()))
                } else {
                    let rules = RuleSet { rules };
                    let policy = Policy {
                        rules: &rules,
                        exhausted_quotas: &exhausted,
                        snapshot: &last,
                        known_apps: &no_apps,
                        hold: None,
                    };
                    self.enforcer
                        .apply(&policy)
                        .map(|r| Report { changed: r.changed, warnings: r.warnings, gaps: r.gaps })
                        .map_err(|e| e.to_string())
                }),
                Request::Close { key } => Reply::Done(self.monitor.close(&key).map_err(|e| e.to_string())),
                Request::Clear => Reply::Done(self.enforcer.clear().map_err(|e| e.to_string())),
                Request::Dns => Reply::Dns(match &self.dns {
                    Some(q) => q
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .drain(..)
                        .map(|a| DnsAnswer { ip: a.ip, names: a.names, ttl: a.ttl, claimed: a.claimed })
                        .collect(),
                    None => Vec::new(),
                }),
            };
            write_frame(stream, &reply)?;
        }
        Ok(())
    }
}

/// Root's side of `nwld`: prepares the directories, starts the worker and
/// serves it. Returns the worker's exit code.
pub fn run_helper(
    state_dir: &Path,
    account: &Account,
    backends: impl FnOnce() -> anyhow::Result<crate::Backends>,
    monitor_only: bool,
) -> anyhow::Result<i32> {
    std::fs::create_dir_all(state_dir)?;
    // One daemon per state directory, before anything touches the firewall.
    let _instance = store::lock_instance(state_dir)?;
    give_tree(state_dir, account)
        .with_context(|| format!("handing {} to the {} account", state_dir.display(), account.name))?;
    let auth_dir = crate::auth::socket_dir();
    std::fs::create_dir_all(&auth_dir)?;
    give_tree(&auth_dir, account)
        .with_context(|| format!("handing {} to the {} account", auth_dir.display(), account.name))?;

    let (monitor, enforcer, warning) = backends()?;
    let enforcing = !monitor_only && warning.is_none();
    let hello = Hello {
        state_dir: state_dir.to_path_buf(),
        auth_dir: auth_dir.clone(),
        monitor: monitor.name().to_string(),
        enforcer: enforcer.name().to_string(),
        monitoring: monitor.capabilities(),
        enforcement: enforcer.capabilities(),
        warnings: monitor.warnings().into_iter().chain(warning).collect(),
        enforcing,
        dns: false,
    };
    let dns = watch_dns();
    let hello = Hello { dns: dns.is_some(), ..hello };

    let (mut ours, theirs) = UnixStream::pair()?;
    let mut child = spawn_worker(account, &theirs, &auth_dir).context("starting the worker")?;
    drop(theirs);
    tracing::info!(user = %account.name, pid = child.id(), "running the API and rule engine without root");
    // Ctrl+C and SIGTERM are the worker's to handle: it shuts down cleanly
    // (removing the rules) and closes its end, which ends the helper.
    // SAFETY: setting signal dispositions to ignore.
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_IGN);
        libc::signal(libc::SIGTERM, libc::SIG_IGN);
    }
    let helper = Helper { monitor, enforcer, hello, dns };
    if let Err(e) = helper.serve(&mut ours) {
        tracing::error!("worker channel: {e}; stopping it");
        let _ = child.kill();
    }
    drop(ours);
    let status = child.wait()?;
    if !status.success() {
        tracing::error!(
            "the worker exited with {status}; installed rules stay until the next start or `nwld --clear`"
        );
    }
    Ok(status.code().unwrap_or(1))
}

// ---------------------------------------------------------------------------
// The worker (unprivileged)

/// The worker's connection to the helper, shared by the monitor and
/// enforcer stand-ins and the DNS poller.
#[derive(Clone)]
pub struct Channel(Arc<Mutex<UnixStream>>);

impl Channel {
    fn call(&self, request: &Request) -> nwl_platform::Result<Reply> {
        let gone = |e: io::Error| nwl_platform::Error::Other(format!("the privileged helper: {e}"));
        let mut stream = self.0.lock().unwrap_or_else(|p| p.into_inner());
        write_frame(&mut *stream, request).map_err(gone)?;
        read_frame(&mut *stream, MAX_REPLY)
            .map_err(gone)?
            .ok_or_else(|| nwl_platform::Error::Other("the privileged helper is gone".into()))
    }
}

/// Takes over fd `fd` from the helper and reads its hello.
pub fn connect(fd: RawFd) -> anyhow::Result<(Hello, Channel)> {
    if fd != WORKER_FD {
        bail!("--privsep-fd is set by nwld itself");
    }
    // SAFETY: the helper passed this fd for us alone.
    let mut stream = unsafe { UnixStream::from_raw_fd(fd) };
    // Not inherited by anything this process runs.
    // SAFETY: setting a flag on our own fd.
    cvt(unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) })?;
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        bail!("the worker must not run as root");
    }
    // Started through /proc/self/exe, it would show as `exe` in ps and top.
    // SAFETY: PR_SET_NAME reads a NUL-terminated string of up to 16 bytes.
    unsafe { libc::prctl(libc::PR_SET_NAME, c"nwld".as_ptr()) };
    let hello: Hello = read_frame(&mut stream, MAX_REPLY)?.context("the helper closed the channel")?;
    Ok((hello, Channel(Arc::new(Mutex::new(stream)))))
}

fn leak(s: &str) -> &'static str {
    Box::leak(s.to_string().into_boxed_str())
}

fn unexpected() -> nwl_platform::Error {
    nwl_platform::Error::Other("unexpected reply from the privileged helper".into())
}

pub struct RemoteMonitor {
    channel: Channel,
    name: &'static str,
    capabilities: Vec<Capability>,
}

impl RemoteMonitor {
    pub fn new(channel: Channel, hello: &Hello) -> Self {
        Self { channel, name: leak(&hello.monitor), capabilities: hello.monitoring.clone() }
    }
}

impl Monitor for RemoteMonitor {
    fn name(&self) -> &'static str {
        self.name
    }
    fn snapshot(&mut self) -> nwl_platform::Result<Snapshot> {
        match self.channel.call(&Request::Snapshot)? {
            Reply::Snapshot(r) => r.map_err(nwl_platform::Error::Other),
            _ => Err(unexpected()),
        }
    }
    fn capabilities(&self) -> Vec<Capability> {
        self.capabilities.clone()
    }
    fn close(&mut self, key: &ConnKey) -> nwl_platform::Result<()> {
        match self.channel.call(&Request::Close { key: key.clone() })? {
            Reply::Done(r) => r.map_err(nwl_platform::Error::Other),
            _ => Err(unexpected()),
        }
    }
}

pub struct RemoteEnforcer {
    channel: Channel,
    name: &'static str,
    capabilities: Vec<Capability>,
}

impl RemoteEnforcer {
    pub fn new(channel: Channel, hello: &Hello) -> Self {
        Self { channel, name: leak(&hello.enforcer), capabilities: hello.enforcement.clone() }
    }
}

impl Enforcer for RemoteEnforcer {
    fn name(&self) -> &'static str {
        self.name
    }
    fn apply(&mut self, policy: &Policy<'_>) -> nwl_platform::Result<EnforceReport> {
        let request =
            Request::Apply { rules: policy.rules.rules.clone(), exhausted: policy.exhausted_quotas.to_vec() };
        match self.channel.call(&request)? {
            Reply::Applied(r) => r
                .map(|r| EnforceReport { changed: r.changed, warnings: r.warnings, gaps: r.gaps })
                .map_err(nwl_platform::Error::Other),
            _ => Err(unexpected()),
        }
    }
    fn clear(&mut self) -> nwl_platform::Result<()> {
        match self.channel.call(&Request::Clear)? {
            Reply::Done(r) => r.map_err(nwl_platform::Error::Other),
            _ => Err(unexpected()),
        }
    }
    fn capabilities(&self) -> Vec<Capability> {
        self.capabilities.clone()
    }
}

/// DNS answers the helper saw since the last call.
pub fn dns_answers(channel: &Channel) -> nwl_platform::Result<Vec<Answer>> {
    match channel.call(&Request::Dns)? {
        Reply::Dns(answers) => Ok(answers
            .into_iter()
            .map(|a| Answer { ip: a.ip, names: a.names, ttl: a.ttl, claimed: a.claimed })
            .collect()),
        _ => Err(unexpected()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nwl_core::model::{Direction, Protocol};
    use nwl_core::rules::{Action, AppPattern, Matcher};
    use nwl_platform::sim;

    fn key() -> ConnKey {
        ConnKey { protocol: Protocol::Tcp, local: "10.0.0.2:5000".parse().unwrap(), remote: None, cookie: 1 }
    }

    #[test]
    fn frames_are_bounded_and_typed() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        write_frame(&mut a, &Request::Close { key: key() }).unwrap();
        assert!(matches!(read_frame::<Request>(&mut b, MAX_REQUEST).unwrap(), Some(Request::Close { .. })));
        // Too large: refused before reading it.
        a.write_all(&(MAX_REQUEST + 1).to_le_bytes()).unwrap();
        assert!(read_frame::<Request>(&mut b, MAX_REQUEST).unwrap_err().to_string().contains("refused"));
        // Unknown commands and fields are refused.
        for bad in [r#""shell""#, r#"{"close":{"key":{},"extra":1}}"#, r#"{"apply":{"rules":"x"}}"#] {
            let (mut a, mut b) = UnixStream::pair().unwrap();
            a.write_all(&(bad.len() as u32).to_le_bytes()).unwrap();
            a.write_all(bad.as_bytes()).unwrap();
            assert!(read_frame::<Request>(&mut b, MAX_REQUEST).is_err(), "{bad}");
        }
        // A clean end of the stream.
        drop(a);
        assert!(read_frame::<Request>(&mut b, MAX_REQUEST).unwrap().is_none());
    }

    /// Damaged and random frames, as a compromised worker could send: each
    /// is read or refused, never a panic.
    #[test]
    fn hostile_frames_are_refused() {
        let frame = |value: &Request| {
            let mut v = Vec::new();
            write_frame(&mut v, value).unwrap();
            v
        };
        let rule = Rule {
            id: 7,
            name: "no curl".into(),
            enabled: true,
            matcher: Matcher { app: Some(AppPattern("*curl*".into())), ..Matcher::default() },
            action: Action::Block { direction: Direction::Both },
            schedule: None,
            network: None,
            expires_at: None,
            unconfirmed: None,
            owner: None,
        };
        let valid = vec![
            frame(&Request::Close { key: key() }),
            frame(&Request::Apply { rules: vec![rule], exhausted: vec![] }),
            frame(&Request::Dns),
        ];
        let mut read = 0;
        for input in nwl_core::garble::inputs(&valid, 128, 20_000, 0xf8a3) {
            let mut r = &input[..];
            while let Ok(Some(_)) = read_frame::<Request>(&mut r, MAX_REQUEST) {
                read += 1;
            }
        }
        assert!(read > 0, "undamaged frames are read");
    }

    /// The worker's stand-ins drive the helper's real backends (simulated
    /// here) over the socket pair.
    #[test]
    fn the_worker_drives_the_helper() {
        let (monitor, enforcer) = sim::simulated();
        let hello = Hello {
            state_dir: "/x".into(),
            auth_dir: "/y".into(),
            monitor: monitor.name().into(),
            enforcer: enforcer.name().into(),
            monitoring: monitor.capabilities(),
            enforcement: enforcer.capabilities(),
            warnings: vec![],
            enforcing: true,
            dns: true,
        };
        let dns: DnsQueue = Arc::default();
        dns.lock().unwrap().push_back(Answer {
            ip: "1.2.3.4".parse().unwrap(),
            names: vec!["a.example".into()],
            ttl: 60,
            claimed: false,
        });
        let helper =
            Helper { monitor: Box::new(monitor), enforcer: Box::new(enforcer), hello, dns: Some(dns) };
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || helper.serve(&mut ours));

        let mut stream = theirs;
        let hello: Hello = read_frame(&mut stream, MAX_REPLY).unwrap().unwrap();
        let channel = Channel(Arc::new(Mutex::new(stream)));
        let mut monitor = RemoteMonitor::new(channel.clone(), &hello);
        let mut enforcer = RemoteEnforcer::new(channel.clone(), &hello);
        assert_eq!(monitor.name(), hello.monitor);
        let snap = monitor.snapshot().unwrap();
        assert!(!snap.connections.is_empty());

        let rule = Rule {
            id: 7,
            name: "no curl".into(),
            enabled: true,
            matcher: Matcher { app: Some(AppPattern("*curl*".into())), ..Matcher::default() },
            action: Action::Block { direction: Direction::Both },
            schedule: None,
            network: None,
            expires_at: None,
            unconfirmed: None,
            owner: None,
        };
        let rules = RuleSet::new(vec![rule]).unwrap();
        let policy = Policy {
            rules: &rules,
            exhausted_quotas: &[],
            snapshot: &snap,
            known_apps: &BTreeSet::new(),
            hold: None,
        };
        assert!(enforcer.apply(&policy).unwrap().changed);
        assert!(!enforcer.apply(&policy).unwrap().changed, "nothing new the second time");
        enforcer.clear().unwrap();

        assert_eq!(dns_answers(&channel).unwrap().len(), 1);
        assert_eq!(dns_answers(&channel).unwrap().len(), 0, "handed over once");
        // The helper's answer comes back as is.
        assert!(matches!(
            monitor.close(&snap.connections[0].key),
            Ok(()) | Err(nwl_platform::Error::Other(_))
        ));

        drop((monitor, enforcer, channel));
        server.join().unwrap().unwrap();
    }

    #[test]
    fn the_state_directory_is_handed_over_without_following_links() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("skipped: changing owners needs root");
            return;
        }
        let base = std::env::temp_dir().join(format!("nwl-give-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let state = base.join("state");
        let outside = base.join("outside");
        std::fs::create_dir_all(state.join("geoip")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(state.join("rules.json"), "{}").unwrap();
        std::fs::write(state.join("geoip/x.mmdb"), "").unwrap();
        std::fs::write(outside.join("secret"), "").unwrap();
        std::os::unix::fs::symlink(outside.join("secret"), state.join("link")).unwrap();
        std::os::unix::fs::symlink(&outside, state.join("dirlink")).unwrap();
        std::fs::hard_link(outside.join("secret"), state.join("hard")).unwrap();

        let account = Account { name: "test".into(), uid: 4242, gid: 4343 };
        give_tree(&state, &account).unwrap();
        use std::os::unix::fs::MetadataExt;
        let owner = |p: &Path| {
            let m = std::fs::symlink_metadata(p).unwrap();
            (m.uid(), m.gid())
        };
        for p in [state.clone(), state.join("rules.json"), state.join("geoip"), state.join("geoip/x.mmdb")] {
            assert_eq!(owner(&p), (4242, 4343), "{}", p.display());
        }
        for p in [outside.join("secret"), outside.clone(), state.join("link")] {
            assert_eq!(owner(&p), (0, 0), "{} must stay root's", p.display());
        }
        // A link given as the directory itself is refused.
        assert!(give_tree(&state.join("dirlink"), &account).is_err());
        std::fs::remove_dir_all(&base).unwrap();
    }
}
