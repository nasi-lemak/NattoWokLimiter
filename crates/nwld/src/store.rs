//! Persistent state under the state directory, written atomically as JSON.

use nwl_core::model::AppId;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::PathBuf;

pub struct Store {
    dir: PathBuf,
    /// A hash of what each file last got, so unchanged state isn't
    /// rewritten (and flushed to disk) on every save.
    written: std::sync::Mutex<std::collections::HashMap<String, u64>>,
}

/// Serialized state waiting to be written (see [`Store::encode`]).
pub struct Pending {
    name: String,
    bytes: Vec<u8>,
    hash: u64,
}

fn digest(bytes: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut h);
    h.finish()
}

impl Store {
    pub fn open(dir: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        Ok(Self { dir, written: Default::default() })
    }

    #[cfg(test)]
    pub fn dir(&self) -> &std::path::Path {
        &self.dir
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    pub fn exists(&self, name: &str) -> bool {
        self.path(name).exists()
    }

    /// Loads `name`, returning `None` if it does not exist.
    pub fn load<T: DeserializeOwned>(&self, name: &str) -> anyhow::Result<Option<T>> {
        match fs::read(self.path(name)) {
            Ok(bytes) => Ok(Some(
                serde_json::from_slice(&bytes)
                    .map_err(|e| anyhow::anyhow!("{} is corrupt: {e}", self.path(name).display()))?,
            )),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Writes `name` crash-safely: a private temporary file, flushed to disk,
    /// then renamed over the old one, which is kept as `name.bak` (the
    /// fallback if the new one turns out unreadable). Small files are
    /// pretty-printed so people can read them; large ones are compact.
    pub fn save<T: Serialize>(&self, name: &str, value: &T) -> anyhow::Result<()> {
        match self.encode(name, value)? {
            Some(pending) => self.write(pending),
            None => Ok(()),
        }
    }

    /// The first half of [`save`](Self::save): serializes `value`, or
    /// `None` when the file already holds exactly that. Cheap enough to run
    /// under the engine lock; [`write`](Self::write), which waits for the
    /// disk, isn't.
    pub fn encode<T: Serialize>(&self, name: &str, value: &T) -> anyhow::Result<Option<Pending>> {
        let mut bytes = serde_json::to_vec(value)?;
        if bytes.len() < 64 * 1024 {
            bytes = serde_json::to_vec_pretty(value)?;
        }
        let hash = digest(&bytes);
        let written = self.written.lock().unwrap_or_else(|p| p.into_inner());
        if written.get(name) == Some(&hash) && self.path(name).exists() {
            return Ok(None);
        }
        Ok(Some(Pending { name: name.to_string(), bytes, hash }))
    }

    /// The second half of [`save`](Self::save): writes and flushes the file.
    pub fn write(&self, pending: Pending) -> anyhow::Result<()> {
        let Pending { name, bytes, hash } = pending;
        let name = name.as_str();
        let tmp = self.path(&format!("{name}.tmp"));
        let _ = fs::remove_file(&tmp);
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&tmp)?;
        io::Write::write_all(&mut file, &bytes)?;
        file.sync_all()?;
        drop(file);
        let target = self.path(name);
        if target.exists() {
            let _ = fs::rename(&target, self.path(&format!("{name}.bak")));
        }
        fs::rename(&tmp, &target)?;
        sync_dir(&self.dir);
        self.written.lock().unwrap_or_else(|p| p.into_inner()).insert(name.to_string(), hash);
        Ok(())
    }

    /// Loads `name` for startup without ever failing: a damaged file falls
    /// back to its `.bak`; if that fails too, the damaged file is kept as
    /// `name.corrupt-<time>` and `None` returned. Either way a warning for the
    /// user is added to `warnings`. Nothing is deleted.
    pub fn recover<T: DeserializeOwned>(&self, name: &str, warnings: &mut Vec<String>) -> Option<T> {
        let e = match self.load(name) {
            Ok(v) => return v,
            Err(e) => e,
        };
        let kept = self.quarantine(name);
        match self.load::<T>(&format!("{name}.bak")) {
            Ok(Some(v)) => {
                warnings.push(format!(
                    "{name} was damaged ({e}); restored the previous copy. The damaged file is {kept}."
                ));
                Some(v)
            }
            _ => {
                warnings.push(format!(
                    "{name} couldn't be read ({e}); started without it. The file is kept as {kept}."
                ));
                None
            }
        }
    }

    /// Renames a damaged file aside; returns its new name.
    fn quarantine(&self, name: &str) -> String {
        let kept = format!("{name}.corrupt-{}", chrono::Utc::now().format("%Y%m%dT%H%M%S"));
        match fs::rename(self.path(name), self.path(&kept)) {
            Ok(()) => kept,
            Err(_) => name.to_string(),
        }
    }
}

/// Makes a rename durable (Unix; Windows has no directory handles for this).
fn sync_dir(dir: &std::path::Path) {
    #[cfg(unix)]
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

#[cfg(test)]
mod save_tests {
    use super::*;

    fn store(tag: &str) -> Store {
        let dir = std::env::temp_dir().join(format!("nwld-store-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        Store::open(dir).unwrap()
    }

    #[test]
    fn unchanged_state_is_not_rewritten() {
        let s = store("same");
        s.save("x.json", &vec![1, 2]).unwrap();
        s.save("x.json", &vec![1, 2]).unwrap();
        assert!(!s.path("x.json.bak").exists(), "the second save wrote nothing");
        s.save("x.json", &vec![3]).unwrap();
        assert!(s.path("x.json.bak").exists());
        // A file removed meanwhile is written again.
        fs::remove_file(s.path("x.json")).unwrap();
        s.save("x.json", &vec![3]).unwrap();
        assert_eq!(s.load::<Vec<i32>>("x.json").unwrap(), Some(vec![3]));
    }

    #[test]
    fn damaged_file_falls_back_to_backup() {
        let s = store("bak");
        s.save("x.json", &vec![1, 2]).unwrap();
        s.save("x.json", &vec![3]).unwrap();
        fs::write(s.dir().join("x.json"), b"{trunc").unwrap();
        let mut warnings = Vec::new();
        assert_eq!(s.recover::<Vec<i32>>("x.json", &mut warnings), Some(vec![1, 2]));
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("restored the previous copy"), "{warnings:?}");
        // The damaged file is kept, not deleted.
        let kept = fs::read_dir(s.dir())
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().starts_with("x.json.corrupt-"));
        assert!(kept);
    }

    #[test]
    fn unreadable_without_backup_starts_empty() {
        let s = store("none");
        fs::write(s.dir().join("y.json"), b"").unwrap();
        let mut warnings = Vec::new();
        assert_eq!(s.recover::<Vec<i32>>("y.json", &mut warnings), None);
        assert!(warnings[0].contains("started without it"));
        // Missing files are not a problem.
        assert_eq!(s.recover::<Vec<i32>>("z.json", &mut warnings), None);
        assert_eq!(warnings.len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let s = store("mode");
        s.save("p.json", &1).unwrap();
        let mode = fs::metadata(s.dir().join("p.json")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

/// Default state directory for this platform and privilege level.
///
/// Linux used `nattowok` before the rename to `nattowok-limiter` (which avoids
/// clashing with NattoWokScanner); an existing old directory is moved over, so
/// rules and history carry across.
pub fn default_state_dir() -> PathBuf {
    #[cfg(windows)]
    {
        let base = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
        PathBuf::from(base).join("NattoWokLimiter")
    }
    #[cfg(not(windows))]
    {
        // SAFETY: geteuid has no preconditions.
        let is_root = unsafe { libc::geteuid() } == 0;
        let base = if is_root {
            PathBuf::from("/var/lib")
        } else if let Some(state) = std::env::var_os("XDG_STATE_HOME") {
            PathBuf::from(state)
        } else {
            let home = std::env::var_os("HOME").unwrap_or_else(|| ".".into());
            PathBuf::from(home).join(".local/state")
        };
        migrate_dir(&base.join("nattowok"), &base.join("nattowok-limiter"))
    }
}

/// Moves `old` to `new` when only `old` exists; returns `new` either way.
#[cfg(not(windows))]
fn migrate_dir(old: &std::path::Path, new: &std::path::Path) -> PathBuf {
    if !new.exists() && old.join("rules.json").is_file() {
        match std::fs::rename(old, new) {
            Ok(()) => tracing::info!("moved state from {} to {}", old.display(), new.display()),
            Err(e) => tracing::warn!("couldn't move state from {}: {e}", old.display()),
        }
    }
    new.to_path_buf()
}

/// Bytes per application per local calendar day: the long-term history
/// behind the usage view.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UsageDb {
    /// `YYYY-MM-DD` -> app -> `[up, down]`.
    pub days: BTreeMap<String, BTreeMap<AppId, [u64; 2]>>,
}

impl UsageDb {
    pub const RETAIN_DAYS: usize = 400;

    pub fn record(&mut self, day: &str, app: &AppId, up: u64, down: u64) {
        let entry = self.days.entry(day.to_string()).or_default().entry(app.clone()).or_default();
        entry[0] += up;
        entry[1] += down;
        while self.days.len() > Self::RETAIN_DAYS {
            self.days.pop_first();
        }
    }

    pub fn last_days(&self, n: usize) -> impl Iterator<Item = (&String, &BTreeMap<AppId, [u64; 2]>)> {
        let skip = self.days.len().saturating_sub(n);
        self.days.iter().skip(skip)
    }
}

/// Applications seen at least once, to raise "new application" events.
pub type KnownApps = BTreeSet<AppId>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_missing() {
        let dir = std::env::temp_dir().join(format!("nwl-store-test-{}", std::process::id()));
        let store = Store::open(dir.clone()).unwrap();
        assert!(store.load::<UsageDb>("usage.json").unwrap().is_none());
        let mut db = UsageDb::default();
        db.record("2026-10-12", &AppId("/usr/bin/curl".into()), 1, 2);
        db.record("2026-10-12", &AppId("/usr/bin/curl".into()), 3, 4);
        store.save("usage.json", &db).unwrap();
        let back: UsageDb = store.load("usage.json").unwrap().unwrap();
        assert_eq!(back.days["2026-10-12"][&AppId("/usr/bin/curl".into())], [4, 6]);
        fs::write(dir.join("bad.json"), "{").unwrap();
        assert!(store.load::<UsageDb>("bad.json").is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn usage_retention() {
        let mut db = UsageDb::default();
        for d in 0..(UsageDb::RETAIN_DAYS + 5) {
            db.record(&format!("day{d:05}"), &AppId("a".into()), 1, 1);
        }
        assert_eq!(db.days.len(), UsageDb::RETAIN_DAYS);
        assert_eq!(db.last_days(2).count(), 2);
    }
}

/// Holds an exclusive lock on `<dir>/nwld.lock` while the returned file lives,
/// so two daemons never manage the same state (and firewall) at once.
pub fn lock_instance(dir: &std::path::Path) -> anyhow::Result<fs::File> {
    let path = dir.join("nwld.lock");
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|e| anyhow::anyhow!("opening {}: {e}", path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(fs::TryLockError::WouldBlock) => {
            anyhow::bail!("another nwld is already running with state in {}", dir.display())
        }
        Err(fs::TryLockError::Error(e)) => anyhow::bail!("locking {}: {e}", path.display()),
    }
}

#[cfg(test)]
mod instance_tests {
    #[test]
    fn second_instance_is_refused() {
        let dir = std::env::temp_dir().join(format!("nwld-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let first = super::lock_instance(&dir).unwrap();
        let err = super::lock_instance(&dir).unwrap_err().to_string();
        assert!(err.contains("already running"), "{err}");
        drop(first);
        super::lock_instance(&dir).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Windows: makes the service's state folder private. `ProgramData` lets
/// every user create folders, and a folder's owner can always change its
/// permissions; so a folder that is a link, or owned by anyone but SYSTEM or
/// Administrators, is refused (someone else made it), and the folder gets a
/// protected ACL: SYSTEM and Administrators only, nothing inherited (like
/// `0700` on Linux).
#[cfg(windows)]
pub fn secure_service_dir(dir: &std::path::Path) -> anyhow::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid, ACL,
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID,
    };
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

    let meta = std::fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        anyhow::bail!("{} is a link or not a folder; remove it and start the service again", dir.display());
    }
    let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();

    let mut owner: PSID = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: valid NUL-terminated path; the out pointers are written by the call and the
    // descriptor is freed below.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != ERROR_SUCCESS {
        anyhow::bail!("reading the owner of {}: error {rc}", dir.display());
    }
    // SAFETY: `owner` points into `sd`, which is alive until LocalFree.
    let trusted = unsafe {
        IsWellKnownSid(owner, WinLocalSystemSid) != 0
            || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0
    };
    // SAFETY: allocated by GetNamedSecurityInfoW.
    unsafe { LocalFree(sd) };
    if !trusted {
        anyhow::bail!(
            "{} was created by another account (it isn't owned by SYSTEM or Administrators); \
             remove it and start the service again",
            dir.display()
        );
    }

    // SYSTEM and Administrators: full control, for the folder and what's in it.
    let sddl: Vec<u16> = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)".encode_utf16().chain(Some(0)).collect();
    let mut psd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: valid NUL-terminated SDDL; `psd` is freed below.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut psd,
            std::ptr::null_mut(),
        )
    } == 0
    {
        anyhow::bail!("building the state folder's permissions: {}", io::Error::last_os_error());
    }
    let (mut present, mut defaulted) = (0, 0);
    let mut dacl: *mut ACL = std::ptr::null_mut();
    // SAFETY: `psd` is a valid descriptor; `dacl` points into it.
    let ok = unsafe { GetSecurityDescriptorDacl(psd, &mut present, &mut dacl, &mut defaulted) } != 0;
    let rc = if ok && present != 0 {
        // SAFETY: valid path and DACL; owner, group and SACL are left unchanged.
        unsafe {
            SetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
            )
        }
    } else {
        u32::MAX
    };
    // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
    unsafe { LocalFree(psd) };
    if rc != ERROR_SUCCESS {
        anyhow::bail!("setting the permissions of {}: error {rc}", dir.display());
    }
    Ok(())
}
