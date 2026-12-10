//! Who may use the API.
//!
//! nwld changes the system firewall, so the HTTP API needs to know who is
//! calling. Sessions come from a local channel the operating system
//! authenticates (see `nwl_core::local_auth` for the client side):
//!
//! * Unix: sockets in `/run/nattowok-limiter` (or `$XDG_RUNTIME_DIR/...` for a
//!   daemon running as an ordinary user). The kernel reports the connecting
//!   uid (`SO_PEERCRED`).
//! * Windows: named pipes; the connecting process's account is checked.
//!
//! Roles: root/SYSTEM, the daemon's own account, and members of the
//! configured admin groups (Unix) or of Administrators (Windows) get
//! [`Role::Admin`]. Other local accounts get [`Role::Member`] when
//! `local_members` is on (Unix), else [`Role::Viewer`] when `local_viewers`
//! is on, and nothing otherwise.
//!
//! The `session` endpoint returns a bearer token; the `login` endpoint a
//! one-time code that `/login?code=...` exchanges for an `HttpOnly`,
//! `SameSite=Strict` cookie, so a browser can be signed in without the token
//! ever being shown. Sessions live in memory: restarting nwld signs everyone
//! out and clients ask again.

use nwl_core::api::{DaemonSettings, Grant, Role};
use nwl_core::local_auth::Kind;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A session unused this long expires.
pub const IDLE: Duration = Duration::from_secs(12 * 3600);
/// Browser login codes are valid this long, once.
pub const CODE_TTL: Duration = Duration::from_secs(60);
const MAX_SESSIONS: usize = 256;
const MAX_CODES: usize = 32;

/// Cookie holding the browser's session.
pub const COOKIE: &str = "nwl_session";

#[derive(Debug, Clone)]
pub struct Session {
    pub role: Role,
    pub user: String,
    /// The account's uid (Unix): whose traffic a member's rules may cover.
    pub uid: Option<u32>,
    last_used: Instant,
}

#[derive(Default)]
pub struct Sessions {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    sessions: HashMap<String, Session>,
    codes: HashMap<String, (Session, Instant)>,
}

/// 256 random bits, hex.
fn secret() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("the OS random number generator works");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl Sessions {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// A new bearer token.
    pub fn issue(&self, role: Role, user: &str, uid: Option<u32>) -> String {
        let now = Instant::now();
        let mut inner = self.lock();
        inner.sessions.retain(|_, s| now.duration_since(s.last_used) < IDLE);
        while inner.sessions.len() >= MAX_SESSIONS {
            // Drop the least recently used.
            let oldest = inner.sessions.iter().min_by_key(|(_, s)| s.last_used).map(|(k, _)| k.clone());
            match oldest {
                Some(k) => inner.sessions.remove(&k),
                None => break,
            };
        }
        let token = secret();
        inner.sessions.insert(token.clone(), Session { role, user: user.to_string(), uid, last_used: now });
        token
    }

    /// A one-time browser login code.
    pub fn issue_code(&self, role: Role, user: &str, uid: Option<u32>) -> String {
        let now = Instant::now();
        let mut inner = self.lock();
        inner.codes.retain(|_, (_, at)| now.duration_since(*at) < CODE_TTL);
        if inner.codes.len() >= MAX_CODES {
            inner.codes.clear();
        }
        let code = secret();
        let session = Session { role, user: user.to_string(), uid, last_used: now };
        inner.codes.insert(code.clone(), (session, now));
        code
    }

    /// Exchanges a login code for a session token; `None` if it is unknown,
    /// used or expired.
    pub fn redeem(&self, code: &str) -> Option<String> {
        let (session, at) = self.lock().codes.remove(code)?;
        if at.elapsed() >= CODE_TTL {
            return None;
        }
        Some(self.issue(session.role, &session.user, session.uid))
    }

    /// The live session for a token.
    pub fn check(&self, token: &str) -> Option<Session> {
        let mut inner = self.lock();
        let session = inner.sessions.get_mut(token)?;
        let now = Instant::now();
        if now.duration_since(session.last_used) >= IDLE {
            inner.sessions.remove(token);
            return None;
        }
        session.last_used = now;
        Some(session.clone())
    }

    pub fn revoke(&self, token: &str) {
        self.lock().sessions.remove(token);
    }

    /// Signs out sessions whose role no longer holds (settings changed).
    pub fn retain(&self, keep: impl Fn(&Session) -> bool) {
        self.lock().sessions.retain(|_, s| keep(s));
    }
}

/// Who connected on the local channel.
#[derive(Debug, Clone, Default)]
pub struct Identity {
    pub user: String,
    /// The account's uid (Unix).
    pub uid: Option<u32>,
    /// Group names (Unix).
    pub groups: Vec<String>,
    /// root, SYSTEM, or the account nwld itself runs as.
    pub owner: bool,
    /// A Windows account in Administrators (even when not elevated).
    pub windows_admin: bool,
}

/// The role an identity gets, or why it gets none.
pub fn role_for(id: &Identity, settings: &DaemonSettings) -> Result<Role, String> {
    if id.owner || id.windows_admin || id.groups.iter().any(|g| settings.admin_groups.contains(g)) {
        return Ok(Role::Admin);
    }
    if settings.local_members && id.uid.is_some() {
        return Ok(Role::Member);
    }
    if settings.local_viewers {
        return Ok(Role::Viewer);
    }
    Err(if cfg!(windows) {
        format!(
            "The account {} isn't allowed to use NattoWok Limiter: only administrators are, unless an \
             administrator allows every local account to watch (Settings).",
            id.user
        )
    } else {
        format!(
            "The account {user} isn't allowed to use NattoWok Limiter. An administrator can add it to \
             the nattowok-limiter group (sudo usermod -aG nattowok-limiter {user}, then sign in again), \
             or allow every local account to watch (Settings).",
            user = id.user
        )
    })
}

/// The one-line JSON reply for a connection on the `kind` channel.
pub fn reply(sessions: &Sessions, kind: Kind, id: &Identity, settings: &DaemonSettings) -> String {
    let line = match role_for(id, settings) {
        Ok(role) => {
            let secret = match kind {
                Kind::Session => sessions.issue(role, &id.user, id.uid),
                Kind::Login => sessions.issue_code(role, &id.user, id.uid),
            };
            tracing::info!("{} for {} ({role:?})", kind.name(), id.user);
            serde_json::to_string(&Grant { secret, role, user: id.user.clone() })
        }
        Err(e) => {
            tracing::info!("refused a {} for {}", kind.name(), id.user);
            serde_json::to_string(&serde_json::json!({ "error": e }))
        }
    };
    line.unwrap_or_default() + "\n"
}

/// The token in `Authorization: Bearer …` or the session cookie.
pub fn token_from(headers: &axum::http::HeaderMap) -> Option<&str> {
    if let Some(auth) = headers.get(axum::http::header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(token) = auth.strip_prefix("Bearer ") {
            return Some(token.trim());
        }
    }
    headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == COOKIE)
        .map(|(_, v)| v)
}

#[cfg(unix)]
pub use unix::listen;
#[cfg(target_os = "linux")]
pub use unix::socket_dir;
#[cfg(windows)]
pub use windows::listen;

#[cfg(unix)]
mod unix {
    use super::*;
    use std::ffi::CStr;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use tokio::io::AsyncWriteExt;
    use tokio::net::UnixListener;

    /// Where this daemon puts its sockets.
    pub fn socket_dir() -> PathBuf {
        if let Some(dir) = std::env::var_os("NWL_AUTH_DIR") {
            return PathBuf::from(dir);
        }
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return PathBuf::from("/run").join(nwl_core::local_auth::DIR_NAME);
        }
        let runtime =
            std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
        runtime.join(nwl_core::local_auth::DIR_NAME)
    }

    /// Creates the directory (ours, not writable by others) and both sockets.
    fn prepare(dir: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(dir)?;
        let meta = std::fs::symlink_metadata(dir)?;
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        if !meta.is_dir() || meta.uid() != me {
            return Err(std::io::Error::other(format!(
                "{} isn't a directory owned by this account; not using it",
                dir.display()
            )));
        }
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))
    }

    /// Serves both channels until the process ends. `settings` is read for
    /// every connection, so changes apply at once.
    pub fn listen(
        sessions: Arc<Sessions>,
        settings: impl Fn() -> DaemonSettings + Send + Sync + Clone + 'static,
    ) -> std::io::Result<PathBuf> {
        let dir = socket_dir();
        prepare(&dir)?;
        for kind in [Kind::Session, Kind::Login] {
            let path = dir.join(format!("{}.sock", kind.name()));
            let _ = std::fs::remove_file(&path);
            let listener = UnixListener::bind(&path)?;
            // Anyone may ask; the answer depends on who they are.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666))?;
            let sessions = sessions.clone();
            let settings = settings.clone();
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else { continue };
                    let identity = stream.peer_cred().ok().map(|c| identity(c.uid()));
                    let line = match identity {
                        Some(id) => reply(&sessions, kind, &id, &settings()),
                        None => "{\"error\":\"couldn't identify the caller\"}\n".to_string(),
                    };
                    tokio::spawn(async move {
                        let _ =
                            tokio::time::timeout(Duration::from_secs(5), stream.write_all(line.as_bytes()))
                                .await;
                    });
                }
            });
        }
        Ok(dir)
    }

    pub fn identity(uid: u32) -> Identity {
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        let (user, groups) = account(uid).unwrap_or_else(|| (format!("uid {uid}"), Vec::new()));
        Identity { user, uid: Some(uid), groups, owner: uid == 0 || uid == me, windows_admin: false }
    }

    /// The account name and group names of `uid`.
    fn account(uid: u32) -> Option<(String, Vec<String>)> {
        let mut buf = vec![0u8; 16 * 1024];
        // SAFETY: passwd is plain data; getpwuid_r fills it with pointers into
        // `buf`, which outlives every use below.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result = std::ptr::null_mut();
        let rc = unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr().cast(), buf.len(), &mut result) };
        if rc != 0 || result.is_null() {
            return None;
        }
        // SAFETY: pw_name is a NUL-terminated string in `buf`.
        let name = unsafe { CStr::from_ptr(pwd.pw_name) }.to_string_lossy().into_owned();
        let gids = group_ids(&pwd);
        Some((name, gids.into_iter().filter_map(group_name).collect()))
    }

    #[cfg(target_os = "linux")]
    fn group_ids(pwd: &libc::passwd) -> Vec<libc::gid_t> {
        let mut groups: Vec<libc::gid_t> = vec![0; 64];
        for _ in 0..4 {
            let mut count = groups.len() as libc::c_int;
            // SAFETY: `groups` has room for `count` entries; pw_name is valid.
            let rc = unsafe { libc::getgrouplist(pwd.pw_name, pwd.pw_gid, groups.as_mut_ptr(), &mut count) };
            if rc >= 0 {
                groups.truncate(count.max(0) as usize);
                return groups;
            }
            // `count` now holds the number needed.
            let needed = (count.max(0) as usize).clamp(groups.len() * 2, 65_536);
            groups.resize(needed, 0);
        }
        vec![pwd.pw_gid]
    }

    #[cfg(not(target_os = "linux"))]
    fn group_ids(pwd: &libc::passwd) -> Vec<libc::gid_t> {
        vec![pwd.pw_gid]
    }

    fn group_name(gid: libc::gid_t) -> Option<String> {
        let mut buf = vec![0u8; 16 * 1024];
        // SAFETY: as in `account`.
        let mut grp: libc::group = unsafe { std::mem::zeroed() };
        let mut result = std::ptr::null_mut();
        let rc = unsafe { libc::getgrgid_r(gid, &mut grp, buf.as_mut_ptr().cast(), buf.len(), &mut result) };
        if rc != 0 || result.is_null() {
            return None;
        }
        // SAFETY: gr_name is a NUL-terminated string in `buf`.
        Some(unsafe { CStr::from_ptr(grp.gr_name) }.to_string_lossy().into_owned())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn own_account_is_owner() {
            // SAFETY: getuid has no preconditions.
            let id = identity(unsafe { libc::getuid() });
            assert!(id.owner);
            assert!(!id.user.is_empty());
        }

        #[tokio::test]
        async fn socket_hands_out_sessions() {
            let dir = std::env::temp_dir().join(format!("nwl-auth-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            // Only this test reads NWL_AUTH_DIR.
            std::env::set_var("NWL_AUTH_DIR", &dir);
            let sessions = Arc::new(Sessions::default());
            listen(sessions.clone(), DaemonSettings::default).unwrap();
            let grant = tokio::task::spawn_blocking(|| nwl_core::local_auth::request(Kind::Session))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(grant.role, Role::Admin);
            assert_eq!(sessions.check(&grant.secret).unwrap().role, Role::Admin);
            let code = tokio::task::spawn_blocking(|| nwl_core::local_auth::request(Kind::Login))
                .await
                .unwrap()
                .unwrap();
            assert!(sessions.check(&code.secret).is_none(), "a login code is not a session");
            let token = sessions.redeem(&code.secret).unwrap();
            assert!(sessions.check(&token).is_some());
            assert!(sessions.redeem(&code.secret).is_none(), "codes work once");
            let mode = std::fs::metadata(dir.join("session.sock")).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o666);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::os::windows::io::AsRawHandle;
    use std::sync::Arc;
    use tokio::io::AsyncWriteExt;
    use tokio::net::windows::named_pipe::ServerOptions;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{
        CreateWellKnownSid, EqualSid, GetTokenInformation, TokenGroups, TokenUser,
        WinBuiltinAdministratorsSid, WinLocalSystemSid, PSID, TOKEN_GROUPS, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    /// Serves both pipes until the process ends.
    pub fn listen(
        sessions: Arc<Sessions>,
        settings: impl Fn() -> DaemonSettings + Send + Sync + Clone + 'static,
    ) -> std::io::Result<String> {
        for kind in [Kind::Session, Kind::Login] {
            let name = nwl_core::local_auth::pipe_name(kind);
            // First instance: fails if another process already owns the name.
            // Outbound only: clients just read. The default security of a pipe
            // created by SYSTEM lets every local account read it.
            let mut server =
                ServerOptions::new().first_pipe_instance(true).access_inbound(false).create(&name)?;
            let sessions = sessions.clone();
            let settings = settings.clone();
            tokio::spawn(async move {
                loop {
                    if server.connect().await.is_err() {
                        continue;
                    }
                    let next = match ServerOptions::new().access_inbound(false).create(&name) {
                        Ok(next) => next,
                        Err(e) => {
                            tracing::error!("sign-in pipe {name}: {e}");
                            return;
                        }
                    };
                    let mut client = std::mem::replace(&mut server, next);
                    let id = identity(client.as_raw_handle() as HANDLE);
                    let line = match id {
                        Some(id) => reply(&sessions, kind, &id, &settings()),
                        None => "{\"error\":\"couldn't identify the caller\"}\n".to_string(),
                    };
                    tokio::spawn(async move {
                        let _ = tokio::time::timeout(Duration::from_secs(5), async {
                            let _ = client.write_all(line.as_bytes()).await;
                            let _ = client.flush().await;
                        })
                        .await;
                    });
                }
            });
        }
        Ok(r"\\.\pipe\nattowok-limiter-*".into())
    }

    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle was opened by us and is closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    /// A buffer from GetTokenInformation.
    fn token_info(token: HANDLE, class: i32) -> Option<Vec<u64>> {
        let mut len = 0u32;
        // SAFETY: a size query with a null buffer.
        unsafe { GetTokenInformation(token, class, std::ptr::null_mut(), 0, &mut len) };
        if len == 0 {
            return None;
        }
        // u64 elements keep the buffer aligned for the structures it holds.
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        // SAFETY: the buffer has `len` bytes.
        let ok = unsafe { GetTokenInformation(token, class, buf.as_mut_ptr().cast(), len, &mut len) };
        (ok != 0).then_some(buf)
    }

    fn well_known(kind: i32) -> Vec<u8> {
        let mut sid = vec![0u8; 68];
        let mut len = sid.len() as u32;
        // SAFETY: the buffer is SECURITY_MAX_SID_SIZE bytes.
        unsafe { CreateWellKnownSid(kind, std::ptr::null_mut(), sid.as_mut_ptr().cast(), &mut len) };
        sid
    }

    fn sid_string(sid: PSID) -> String {
        let mut out: *mut u16 = std::ptr::null_mut();
        // SAFETY: on success `out` is a LocalAlloc'ed, NUL-terminated string.
        if unsafe { ConvertSidToStringSidW(sid, &mut out) } == 0 || out.is_null() {
            return "unknown account".into();
        }
        let len = (0..).take_while(|&i| unsafe { *out.add(i) } != 0).count();
        // SAFETY: `len` characters precede the NUL.
        let s = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(out, len) });
        unsafe { LocalFree(out.cast()) };
        s
    }

    /// The user SID of a process token, as a string, and whether it's SYSTEM.
    fn token_user(token: HANDLE) -> Option<(String, bool)> {
        let buf = token_info(token, TokenUser)?;
        // SAFETY: the buffer holds a TOKEN_USER.
        let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
        let mut system = well_known(WinLocalSystemSid);
        // SAFETY: both are valid SIDs.
        let is_system = unsafe { EqualSid(user.User.Sid, system.as_mut_ptr().cast()) } != 0;
        Some((sid_string(user.User.Sid), is_system))
    }

    fn open_token(process: HANDLE) -> Option<Handle> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: valid process handle; `token` receives a new handle.
        (unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } != 0).then(|| Handle(token))
    }

    fn identity(pipe: HANDLE) -> Option<Identity> {
        let mut pid = 0u32;
        // SAFETY: a connected pipe handle.
        if unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) } == 0 {
            return None;
        }
        // SAFETY: plain process open; closed by `Handle`.
        let process = Handle(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) });
        if process.0.is_null() {
            return None;
        }
        let token = open_token(process.0)?;
        let (user, system) = token_user(token.0)?;
        // SAFETY: the pseudo-handle of this process needs no closing.
        let own = open_token(unsafe { GetCurrentProcess() }).and_then(|t| token_user(t.0));
        let owner = system || own.is_some_and(|(me, _)| me == user);

        // Administrators appears in the token of an administrator account even
        // when it isn't elevated (as a deny-only group).
        let mut admins = well_known(WinBuiltinAdministratorsSid);
        let windows_admin = token_info(token.0, TokenGroups).is_some_and(|buf| {
            // SAFETY: the buffer holds a TOKEN_GROUPS with GroupCount entries.
            let groups = unsafe { &*(buf.as_ptr() as *const TOKEN_GROUPS) };
            let list =
                unsafe { std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize) };
            list.iter().any(|g| unsafe { EqualSid(g.Sid, admins.as_mut_ptr().cast()) } != 0)
        });
        Some(Identity { user, uid: None, groups: Vec::new(), owner, windows_admin })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(groups: &[&str]) -> Identity {
        Identity {
            user: "ann".into(),
            groups: groups.iter().map(|g| g.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn roles() {
        let settings = DaemonSettings::default();
        assert_eq!(role_for(&id(&["sudo"]), &settings), Ok(Role::Admin));
        assert_eq!(role_for(&id(&["nattowok-limiter", "users"]), &settings), Ok(Role::Admin));
        let refused = role_for(&id(&["users"]), &settings).unwrap_err();
        assert!(refused.contains("isn't allowed to use NattoWok Limiter"), "{refused}");
        if cfg!(unix) {
            assert!(refused.contains("nattowok-limiter group"), "{refused}");
        }
        let owner = Identity { owner: true, ..id(&[]) };
        assert_eq!(role_for(&owner, &settings), Ok(Role::Admin));
        let viewers = DaemonSettings { local_viewers: true, ..DaemonSettings::default() };
        assert_eq!(role_for(&id(&["users"]), &viewers), Ok(Role::Viewer));
        // Members need a uid (Unix accounts), and members' sessions remember it.
        let members = DaemonSettings { local_members: true, ..viewers };
        assert_eq!(role_for(&id(&["users"]), &members), Ok(Role::Viewer), "no uid: watch only");
        let ann = Identity { uid: Some(1000), ..id(&["users"]) };
        assert_eq!(role_for(&ann, &members), Ok(Role::Member));
        assert_eq!(role_for(&Identity { uid: Some(1000), ..id(&["sudo"]) }, &members), Ok(Role::Admin));
        let s = Sessions::default();
        let c = s.issue_code(Role::Member, "ann", Some(1000));
        let t = s.redeem(&c).unwrap();
        assert_eq!(s.check(&t).map(|s| (s.role, s.uid)), Some((Role::Member, Some(1000))));
        let custom = DaemonSettings { admin_groups: vec!["netadmin".into()], ..DaemonSettings::default() };
        assert!(role_for(&id(&["sudo"]), &custom).is_err());
    }

    #[test]
    fn sessions_and_codes() {
        let s = Sessions::default();
        let t = s.issue(Role::Viewer, "ann", None);
        assert_eq!(t.len(), 64);
        assert_eq!(s.check(&t).unwrap().role, Role::Viewer);
        assert!(s.check("nope").is_none());
        s.revoke(&t);
        assert!(s.check(&t).is_none());
        let c = s.issue_code(Role::Admin, "ann", None);
        assert!(s.check(&c).is_none());
        let t2 = s.redeem(&c).unwrap();
        assert_eq!(s.check(&t2).unwrap().user, "ann");
        assert!(s.redeem(&c).is_none());
        for _ in 0..(MAX_SESSIONS + 10) {
            s.issue(Role::Viewer, "x", None);
        }
        assert!(s.lock().sessions.len() <= MAX_SESSIONS);
    }

    #[test]
    fn tokens_from_headers() {
        let mut h = axum::http::HeaderMap::new();
        assert_eq!(token_from(&h), None);
        h.insert("cookie", "a=1; nwl_session=abc; b=2".parse().unwrap());
        assert_eq!(token_from(&h), Some("abc"));
        h.insert("authorization", "Bearer xyz".parse().unwrap());
        assert_eq!(token_from(&h), Some("xyz"));
    }
}
