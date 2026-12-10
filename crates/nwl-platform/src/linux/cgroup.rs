//! Places processes of targeted applications into per-application cgroups so
//! nftables can match their sockets.
//!
//! Each managed cgroup is a child of the process's original cgroup, named
//! `nwl-<app>-<hash>`. Keeping it inside the original cgroup means systemd
//! units and desktop app scopes still own the process (stopping a unit still
//! kills it, resource limits still apply). Releasing moves processes back to
//! the parent and removes the child.

use super::nft::CgroupRef;
use super::procfs;
use crate::{app_scoped_rules, Error, Result, RuleGap};
use nwl_core::model::{AppId, ProcessInfo};
use nwl_core::rules::{RuleId, RuleSet};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const PREFIX: &str = "nwl-";

/// Set on every cgroup nwld creates, so cleanup never touches a cgroup that
/// merely has a similar name. `trusted.` attributes can only be set with
/// CAP_SYS_ADMIN, so an unprivileged user can't mark their own cgroup to
/// make nwld remove or empty it.
const MARK: &str = "trusted.nattowok_limiter";

/// Whether a cgroup folder carries [`MARK`]. `None`: the file system can't
/// tell (no xattr support), so the caller decides by name as before.
fn marked(path: &Path) -> Option<bool> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let name = std::ffi::CString::new(MARK).ok()?;
    // SAFETY: valid C strings; a null buffer of size 0 only asks for the length.
    let n = unsafe { libc::getxattr(path.as_ptr(), name.as_ptr(), std::ptr::null_mut(), 0) };
    if n >= 0 {
        return Some(true);
    }
    match io::Error::last_os_error().raw_os_error() {
        Some(libc::ENODATA) => Some(false),
        Some(libc::ENOTSUP) => None,
        _ => Some(false),
    }
}

fn mark(path: &Path) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let name = std::ffi::CString::new(MARK)?;
    // SAFETY: valid C strings and a one-byte value.
    let r = unsafe { libc::setxattr(path.as_ptr(), name.as_ptr(), b"1".as_ptr().cast(), 1, 0) };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub struct CgroupManager {
    /// Where the cgroup2 hierarchy is mounted.
    mount: PathBuf,
    /// nftables resolves cgroup paths relative to `/sys/fs/cgroup`; on hybrid
    /// hierarchies cgroup2 lives at `/sys/fs/cgroup/unified`.
    nft_prefix: String,
    proc_root: PathBuf,
    /// cgroup paths (relative to the mount, starting with `/`) we created.
    managed: BTreeSet<String>,
}

/// Whether `rule` puts `process` in a cgroup: its app pattern matches, and
/// a rule for one account leaves other accounts' processes alone.
fn places(rule: &nwl_core::rules::Rule, process: &ProcessInfo) -> bool {
    rule.matcher.app.as_ref().is_some_and(|a| a.matches_process(process))
        && rule.matcher.uid.is_none_or(|u| process.uid == Some(u))
}

impl CgroupManager {
    pub fn detect() -> Result<Self> {
        let mountinfo = fs::read_to_string("/proc/self/mountinfo")
            .map_err(|e| Error::io("read /proc/self/mountinfo", e))?;
        let mount = find_cgroup2_mount(&mountinfo)
            .ok_or_else(|| Error::Unsupported("cgroup v2 is not mounted; enforcement needs it".into()))?;
        Self::with_mount(mount, PathBuf::from("/proc"))
    }

    pub fn with_mount(mount: PathBuf, proc_root: PathBuf) -> Result<Self> {
        let nft_prefix = match mount.strip_prefix("/sys/fs/cgroup") {
            Ok(rel) if rel.as_os_str().is_empty() => String::new(),
            Ok(rel) => format!("{}/", rel.display()),
            Err(_) => {
                return Err(Error::Unsupported(format!(
                    "cgroup2 is mounted at {} but nftables only resolves paths under /sys/fs/cgroup",
                    mount.display()
                )))
            }
        };
        Ok(Self { mount, nft_prefix, proc_root, managed: BTreeSet::new() })
    }

    fn fs_path(&self, cg: &str) -> PathBuf {
        self.mount.join(cg.trim_start_matches('/'))
    }

    fn nft_ref(&self, cg: &str) -> CgroupRef {
        let rel = cg.trim_start_matches('/');
        CgroupRef {
            path: format!("{}{}", self.nft_prefix, rel),
            level: rel.split('/').filter(|c| !c.is_empty()).count(),
        }
    }

    /// Whether a cgroup named like ours was made by nwld: created in this
    /// run, or marked by an earlier one.
    fn is_ours(&self, cg: &str) -> bool {
        self.managed.contains(cg) || marked(&self.fs_path(cg)).unwrap_or(true)
    }

    /// Creates an app cgroup and marks it as nwld's. A folder that already
    /// exists without the mark belongs to someone else and is not used.
    fn create(&self, cg: &str) -> io::Result<()> {
        let path = self.fs_path(cg);
        match fs::create_dir(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                if !self.is_ours(cg) {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "a control group with this name exists and wasn't made by nwld",
                    ));
                }
            }
            Err(e) => return Err(e),
        }
        match mark(&path) {
            Ok(()) => Ok(()),
            // Without xattr support cleanup goes by name, as it always did.
            Err(e) if e.raw_os_error() == Some(libc::ENOTSUP) => Ok(()),
            Err(e) => {
                let _ = fs::remove_dir(&path);
                Err(e)
            }
        }
    }

    fn move_pid(&self, pid: u32, cg: &str) -> io::Result<()> {
        fs::write(self.fs_path(cg).join("cgroup.procs"), pid.to_string())
    }

    /// The kernel's id of a cgroup (its inode). nftables resolves cgroup
    /// paths to ids when a ruleset is loaded, so a cgroup removed and created
    /// again under the same path needs the ruleset reloaded.
    pub fn id(&self, cg_ref: &CgroupRef) -> Option<u64> {
        use std::os::unix::fs::MetadataExt;
        let rel = cg_ref.path.strip_prefix(&self.nft_prefix).unwrap_or(&cg_ref.path);
        fs::metadata(self.mount.join(rel)).ok().map(|m| m.ino())
    }

    /// Puts every process of every targeted app into its app cgroup, releases
    /// cgroups no longer needed, and returns the cgroups each rule applies to.
    /// A process that can't be placed is reported in `gaps` for its rules.
    pub fn sync(
        &mut self,
        rules: &RuleSet,
        warnings: &mut Vec<String>,
        gaps: &mut Vec<RuleGap>,
    ) -> BTreeMap<RuleId, Vec<CgroupRef>> {
        let scoped: Vec<_> = app_scoped_rules(rules).collect();
        if scoped.is_empty() && self.managed.is_empty() {
            return BTreeMap::new();
        }
        let mut used = BTreeSet::new();
        let mut per_rule: BTreeMap<RuleId, BTreeSet<String>> = BTreeMap::new();
        // The firewall table covers our own network namespace. Apps whose
        // processes all live in another one (a container) aren't controlled.
        let own_netns = net_namespace(&self.proc_root, "self");
        let mut netns_seen: BTreeMap<(RuleId, AppId), (bool, bool)> = BTreeMap::new();

        for pid in list_pids(&self.proc_root) {
            let Some(current) = read_cgroup(&self.proc_root, pid) else { continue };
            let (parent, in_ours) = split_managed(&current);
            // Without an exe it is a kernel thread or already gone.
            let process = if scoped.is_empty() {
                None
            } else {
                procfs::process_info(&self.proc_root, pid).filter(|p| p.exe.is_some())
            };
            let matched: Vec<RuleId> = process
                .as_ref()
                .map(|p| scoped.iter().filter(|r| places(r, p)).map(|r| r.id).collect())
                .unwrap_or_default();
            let Some(app) = process.filter(|_| !matched.is_empty()).map(|p| p.app_id()) else {
                if in_ours && self.is_ours(&current) {
                    let _ = self.move_pid(pid, &parent);
                }
                continue;
            };
            if let Some(own) = &own_netns {
                let home = net_namespace(&self.proc_root, &pid.to_string()).is_none_or(|ns| &ns == own);
                for &id in &matched {
                    let seen = netns_seen.entry((id, app.clone())).or_default();
                    if home {
                        seen.0 = true;
                    } else {
                        seen.1 = true;
                    }
                }
            }
            // cgroup paths end up inside the nftables script run as root, and
            // users can name cgroups in their delegated subtree freely, so
            // only well-formed paths are used. The process is never moved out
            // of its own cgroup (that would take it away from its systemd unit
            // or container); its traffic is reported as not controlled.
            if !is_safe_cgroup_path(&parent) {
                let shown: String = parent.chars().filter(|c| !c.is_control()).take(120).collect();
                for id in matched {
                    gaps.push(RuleGap {
                        rule: id,
                        reason: format!(
                            "{} (pid {pid}) is in a control group whose name can't be used in a firewall \
                             rule ({shown}); its traffic isn't controlled",
                            app.display_name()
                        ),
                    });
                }
                continue;
            }
            let desired = join_cg(&parent, &app_slug(&app));
            if current != desired {
                if let Err(e) = self.create(&desired).and_then(|_| self.move_pid(pid, &desired)) {
                    // ESRCH: exited meanwhile. Anything else is worth reporting.
                    if e.raw_os_error() != Some(libc::ESRCH) {
                        warnings.push(format!("cannot move pid {pid} ({app}) into {desired}: {e}"));
                    }
                    continue;
                }
            }
            self.managed.insert(desired.clone());
            used.insert(desired.clone());
            for id in matched {
                per_rule.entry(id).or_default().insert(desired.clone());
            }
        }

        for ((id, app), _) in netns_seen.iter().filter(|(_, (home, away))| !home && *away) {
            gaps.push(RuleGap {
                rule: *id,
                reason: format!(
                    "{} runs in another network namespace (a container or sandbox); the firewall \
                     covers this computer's own network, so its traffic isn't controlled",
                    app.display_name()
                ),
            });
        }

        let stale: Vec<String> = self.managed.difference(&used).cloned().collect();
        for cg in stale {
            self.release(&cg);
        }
        per_rule.into_iter().map(|(id, cgs)| (id, cgs.iter().map(|c| self.nft_ref(c)).collect())).collect()
    }

    /// Moves all processes of a managed cgroup back to its parent and removes it.
    fn release(&mut self, cg: &str) {
        let (parent, _) = split_managed(cg);
        if let Ok(procs) = fs::read_to_string(self.fs_path(cg).join("cgroup.procs")) {
            for pid in procs.lines().filter_map(|l| l.parse::<u32>().ok()) {
                let _ = self.move_pid(pid, &parent);
            }
        }
        if fs::remove_dir(self.fs_path(cg)).is_ok() || !self.fs_path(cg).exists() {
            self.managed.remove(cg);
        }
    }

    pub fn release_all(&mut self) {
        for cg in std::mem::take(&mut self.managed) {
            self.release(&cg);
        }
        self.release_stale();
    }

    /// Releases cgroups left behind by a previous run: `nwl-*` folders that
    /// carry nwld's mark (or, where marks aren't supported, by name).
    pub fn release_stale(&mut self) {
        let mut found = Vec::new();
        walk(&self.mount, "/", &mut found);
        for cg in found {
            if self.is_ours(&cg) {
                self.release(&cg);
            }
        }
    }
}

fn walk(mount: &Path, cg: &str, found: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(mount.join(cg.trim_start_matches('/'))) else { return };
    for entry in entries.flatten() {
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let child = join_cg(cg, &name);
        if name.starts_with(PREFIX) {
            found.push(child);
        } else {
            walk(mount, &child, found);
        }
    }
}

/// Characters systemd and container runtimes use in cgroup names, minus
/// anything that could break out of an nftables string. A backslash is
/// allowed only as systemd's `\xNN` escape (`app-gnome-google\x2dchrome-…`),
/// which nftables takes literally.
fn is_safe_cgroup_path(cg: &str) -> bool {
    let b = cg.as_bytes();
    let escape_at = |i: usize| {
        b.get(i + 1) == Some(&b'x')
            && b.get(i + 2..i + 4).is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit))
    };
    cg.starts_with('/')
        && cg.len() < 512
        && b.iter().enumerate().all(|(i, &c)| {
            c.is_ascii_alphanumeric() || b"/-_.@:+".contains(&c) || (c == b'\\' && escape_at(i))
        })
}

fn join_cg(parent: &str, name: &str) -> String {
    if parent == "/" {
        format!("/{name}")
    } else {
        format!("{parent}/{name}")
    }
}

/// Returns the parent of a managed cgroup, or the cgroup itself when it is
/// not one of ours, plus whether it was ours.
fn split_managed(cg: &str) -> (String, bool) {
    match cg.rsplit_once('/') {
        Some((parent, last)) if last.starts_with(PREFIX) => {
            (if parent.is_empty() { "/".to_string() } else { parent.to_string() }, true)
        }
        _ => (cg.to_string(), false),
    }
}

/// `nwl-<name>-<hash>`: readable in `systemd-cgls`, unique per executable.
pub fn app_slug(app: &AppId) -> String {
    let name: String = app
        .display_name()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .take(32)
        .collect();
    format!("{PREFIX}{name}-{:08x}", fnv1a(app.0.as_bytes()))
}

fn fnv1a(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0x811c_9dc5u32, |h, &b| (h ^ b as u32).wrapping_mul(0x0100_0193))
}

fn list_pids(proc_root: &Path) -> Vec<u32> {
    fs::read_dir(proc_root)
        .map(|it| it.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect())
        .unwrap_or_default()
}

/// The process's cgroup v2 path (the `0::` line of `/proc/<pid>/cgroup`).
/// A process's network namespace (`net:[4026531840]`); `who` is a pid or
/// `self`.
fn net_namespace(proc_root: &Path, who: &str) -> Option<String> {
    fs::read_link(proc_root.join(who).join("ns/net")).ok().map(|p| p.to_string_lossy().into_owned())
}

fn read_cgroup(proc_root: &Path, pid: u32) -> Option<String> {
    let text = fs::read_to_string(proc_root.join(pid.to_string()).join("cgroup")).ok()?;
    text.lines().find_map(|l| l.strip_prefix("0::")).map(|s| s.trim().to_string())
}

pub(crate) fn find_cgroup2_mount(mountinfo: &str) -> Option<PathBuf> {
    mountinfo.lines().find_map(|line| {
        let (pre, post) = line.split_once(" - ")?;
        let fstype = post.split_whitespace().next()?;
        let mount_point = pre.split_whitespace().nth(4)?;
        (fstype == "cgroup2").then(|| PathBuf::from(mount_point))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_mounts() {
        let pure = "35 24 0:30 / /sys/fs/cgroup rw,nosuid shared:9 - cgroup2 cgroup2 rw\n";
        assert_eq!(find_cgroup2_mount(pure), Some(PathBuf::from("/sys/fs/cgroup")));
        let hybrid = "30 25 0:26 / /sys/fs/cgroup ro - tmpfs tmpfs ro\n\
                      31 30 0:27 / /sys/fs/cgroup/unified rw - cgroup2 cgroup2 rw\n";
        assert_eq!(find_cgroup2_mount(hybrid), Some(PathBuf::from("/sys/fs/cgroup/unified")));
        assert_eq!(find_cgroup2_mount("1 2 0:1 / / rw - ext4 /dev/sda rw\n"), None);
    }

    #[test]
    fn cleanup_only_touches_cgroups_nwld_made() {
        let root = std::env::temp_dir().join(format!("nwl-cgroup-mark-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("user/nwl-mine-1")).unwrap();
        let manager = || CgroupManager {
            mount: root.clone(),
            nft_prefix: String::new(),
            proc_root: root.join("proc"),
            managed: BTreeSet::new(),
        };
        let first = manager();
        if let Err(e) = first.create("/user/nwl-app-00000001") {
            // trusted.* needs CAP_SYS_ADMIN and a file system with xattrs.
            eprintln!("skipped: can't mark a folder here ({e})");
            let _ = fs::remove_dir_all(&root);
            return;
        }
        assert_eq!(marked(&root.join("user/nwl-app-00000001")), Some(true));
        assert_eq!(marked(&root.join("user/nwl-mine-1")), Some(false));

        // A later run: only the marked folder is cleaned up.
        let mut second = manager();
        assert!(second.create("/user/nwl-mine-1").is_err(), "someone else's folder isn't adopted");
        second.release_stale();
        assert!(!root.join("user/nwl-app-00000001").exists());
        assert!(root.join("user/nwl-mine-1").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn apps_only_in_a_container_are_reported() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!("nwl-netns-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let proc_root = root.join("proc");
        let mount = root.join("cgroup");
        fs::create_dir_all(proc_root.join("self/ns")).unwrap();
        symlink("net:[1]", proc_root.join("self/ns/net")).unwrap();
        // pid, program, cgroup, network namespace
        for (pid, exe, cg, ns) in [
            (100, "/usr/bin/web", "/user.slice", "net:[1]"),
            (200, "/usr/bin/boxed", "/docker/abc", "net:[2]"),
            (300, "/usr/bin/both", "/user.slice", "net:[1]"),
            (301, "/usr/bin/both", "/sandbox", "net:[3]"),
        ] {
            let dir = proc_root.join(pid.to_string());
            fs::create_dir_all(dir.join("ns")).unwrap();
            fs::write(dir.join("comm"), exe.rsplit('/').next().unwrap()).unwrap();
            symlink(exe, dir.join("exe")).unwrap();
            symlink(ns, dir.join("ns/net")).unwrap();
            fs::write(dir.join("cgroup"), format!("0::{cg}\n")).unwrap();
            fs::create_dir_all(mount.join(cg.trim_start_matches('/'))).unwrap();
        }
        let rules = RuleSet::new(
            ["/usr/bin/web", "/usr/bin/boxed", "/usr/bin/both"]
                .iter()
                .enumerate()
                .map(|(i, app)| {
                    serde_json::from_str(&format!(
                        r#"{{"id":{},"match":{{"app":"{app}"}},"action":{{"type":"block"}}}}"#,
                        i + 1
                    ))
                    .unwrap()
                })
                .collect(),
        )
        .unwrap();
        let mut m = CgroupManager {
            mount: mount.clone(),
            nft_prefix: String::new(),
            proc_root,
            managed: BTreeSet::new(),
        };
        let (mut warnings, mut gaps) = (Vec::new(), Vec::new());
        m.sync(&rules, &mut warnings, &mut gaps);
        let reported: Vec<RuleId> =
            gaps.iter().filter(|g| g.reason.contains("another network namespace")).map(|g| g.rule).collect();
        assert_eq!(reported, [2], "only the app with no process on this computer's network: {gaps:?}");

        // A rule limited to one account covers only that account's processes.
        let me =
            fs::metadata(m.proc_root.join("100")).map(|d| std::os::unix::fs::MetadataExt::uid(&d)).unwrap();
        let rules = RuleSet::new(
            [(8, me), (9, me.wrapping_add(1))]
                .iter()
                .map(|(id, uid)| {
                    serde_json::from_str(&format!(
                        r#"{{"id":{id},"match":{{"app":"/usr/bin/web","uid":{uid}}},"action":{{"type":"block"}}}}"#
                    ))
                    .unwrap()
                })
                .collect(),
        )
        .unwrap();
        let placed = m.sync(&rules, &mut warnings, &mut gaps);
        assert!(!placed.contains_key(&9), "{placed:?}");
        // Marking a cgroup as ours needs root, even in this fake tree.
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            assert!(placed.contains_key(&8), "{placed:?} {warnings:?}");
        }
        let web = |uid| ProcessInfo { pid: 1, name: "web".into(), exe: Some("/usr/bin/web".into()), uid };
        assert!(places(&rules.rules[0], &web(Some(me))));
        assert!(!places(&rules.rules[1], &web(Some(me))));
        assert!(!places(&rules.rules[1], &web(None)), "unknown owner: not that account's");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn nft_refs() {
        let m = CgroupManager::with_mount("/sys/fs/cgroup".into(), "/proc".into()).unwrap();
        let r = m.nft_ref("/user.slice/app.scope/nwl-firefox-12345678");
        assert_eq!(r.path, "user.slice/app.scope/nwl-firefox-12345678");
        assert_eq!(r.level, 3);
        let h = CgroupManager::with_mount("/sys/fs/cgroup/unified".into(), "/proc".into()).unwrap();
        let r = h.nft_ref("/nwl-curl-1");
        assert_eq!((r.path.as_str(), r.level), ("unified/nwl-curl-1", 1));
        assert!(CgroupManager::with_mount("/cgroup2".into(), "/proc".into()).is_err());
    }

    #[test]
    fn managed_paths() {
        assert_eq!(split_managed("/a/b/nwl-x-1"), ("/a/b".to_string(), true));
        assert_eq!(split_managed("/nwl-x-1"), ("/".to_string(), true));
        assert_eq!(split_managed("/a/b"), ("/a/b".to_string(), false));
        assert_eq!(join_cg("/", "nwl-x"), "/nwl-x");
        assert_eq!(join_cg("/a", "nwl-x"), "/a/nwl-x");
    }

    #[test]
    fn rejects_unsafe_cgroup_paths() {
        assert!(is_safe_cgroup_path(
            "/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.gnome.Terminal-12.scope"
        ));
        assert!(is_safe_cgroup_path("/"));
        assert!(!is_safe_cgroup_path(r#"/user.slice/x" accept comment ""#));
        assert!(is_safe_cgroup_path(r"/user.slice/app-gnome-google\x2dchrome-4242.scope"));
        assert!(!is_safe_cgroup_path(r"/user.slice/app\foo.scope"));
        assert!(!is_safe_cgroup_path(r"/user.slice/app\x2"));
        assert!(!is_safe_cgroup_path("/user.slice/app\\\"x"));
        assert!(!is_safe_cgroup_path("/a b"));
        assert!(!is_safe_cgroup_path("relative"));
    }

    #[test]
    fn slugs_are_safe_and_distinct() {
        let a = app_slug(&AppId("/usr/bin/my app!".into()));
        assert!(a.starts_with("nwl-my_app_-"), "{a}");
        assert_ne!(a, app_slug(&AppId("/opt/my app!".into())));
    }
}
