//! The packet driver as Windows sees it. There is one for the whole
//! computer: the first program that needs WinDivert registers a service of
//! that name for the driver file it brought along, starts it, and marks the
//! entry to go with the next restart. Other programs use the driver that is
//! loaded. So it is never stopped here, and only an entry for our own file
//! is removed, which would otherwise keep other programs from starting
//! theirs once that file is gone.

use super::divert::{Divert, DLL, SYS};
use crate::winplan::driver_file;
use nwl_core::driver::{DriverError, Fit, OtherDriver};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use windows_sys::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW, VS_FIXEDFILEINFO,
};
use windows_sys::Win32::System::Services::*;

const SERVICE: &str = "WinDivert";
/// The standard right to delete.
const DELETE: u32 = 0x0001_0000;

fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

/// This program's folder, if only administrators can write there: the only
/// place the driver is loaded from.
pub fn protected_folder() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    super::appinfo::may_read(&exe).then(|| exe.parent().map(Path::to_path_buf)).flatten()
}

/// Whether the driver is installed in this folder.
pub fn installed(folder: &Path) -> bool {
    folder.join(DLL).is_file()
}

/// Whether the driver in this folder works: Windows accepts and starts it,
/// or shares the one already loaded.
pub fn probe(folder: &Path) -> Result<(), (DriverError, std::io::Error)> {
    Divert::probe(folder)
}

/// A service handle, closed when dropped.
struct Service(SC_HANDLE);

impl Drop for Service {
    fn drop(&mut self) {
        // SAFETY: opened by `open`, and not used after this.
        unsafe { CloseServiceHandle(self.0) };
    }
}

/// Windows' entry for the driver, whoever made it.
fn open(access: u32) -> Option<Service> {
    // SAFETY: no names: this computer's list of services.
    let manager = unsafe { OpenSCManagerW(null_mut(), null_mut(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        return None;
    }
    let manager = Service(manager);
    // SAFETY: a live manager handle and a NUL-terminated name.
    let service = unsafe { OpenServiceW(manager.0, wide(SERVICE).as_ptr(), access) };
    (!service.is_null()).then_some(Service(service))
}

impl Service {
    /// The driver file it is registered for.
    fn file(&self) -> Option<PathBuf> {
        let mut size = 0;
        // SAFETY: asks for the size needed.
        unsafe { QueryServiceConfigW(self.0, null_mut(), 0, &mut size) };
        // The structure holds pointers: aligned as those.
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let config = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        // SAFETY: a buffer of the size asked for.
        if size == 0 || unsafe { QueryServiceConfigW(self.0, config, size, &mut size) } == 0 {
            return None;
        }
        // SAFETY: filled in above; the path is a NUL-terminated string
        // inside `buf`.
        let path = unsafe {
            let start = (*config).lpBinaryPathName;
            if start.is_null() {
                return None;
            }
            let len = (0..).take_while(|&i| *start.add(i) != 0).count();
            std::ffi::OsString::from_wide(std::slice::from_raw_parts(start, len))
        };
        let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        Some(PathBuf::from(driver_file(&path.to_string_lossy(), &windows)))
    }

    fn running(&self) -> bool {
        // SAFETY: plain data, filled in by the call.
        let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
        // SAFETY: a live handle and a valid out pointer.
        unsafe { QueryServiceStatus(self.0, &mut status) != 0 && status.dwCurrentState != SERVICE_STOPPED }
    }
}

fn is_in(file: &Path, folder: &Path) -> bool {
    file.parent().is_some_and(|p| p.as_os_str().eq_ignore_ascii_case(folder.as_os_str()))
}

/// The version in a file's version information.
fn version(file: &Path) -> Option<(u16, u16)> {
    let path = wide(file);
    // SAFETY: `path` is NUL-terminated; the buffer is sized as the API says,
    // and what it points at is copied before it goes.
    unsafe {
        let size = GetFileVersionInfoSizeW(path.as_ptr(), null_mut());
        let mut data = vec![0u8; size as usize];
        if size == 0 || GetFileVersionInfoW(path.as_ptr(), 0, size, data.as_mut_ptr().cast()) == 0 {
            return None;
        }
        let (mut info, mut len) = (null_mut(), 0);
        if VerQueryValueW(data.as_ptr().cast(), wide("\\").as_ptr(), &mut info, &mut len) == 0
            || (len as usize) < std::mem::size_of::<VS_FIXEDFILEINFO>()
        {
            return None;
        }
        let v = info.cast::<VS_FIXEDFILEINFO>().read_unaligned().dwFileVersionMS;
        Some(((v >> 16) as u16, v as u16))
    }
}

/// WinDivert as another program than the one in `own` brought it along.
pub fn other(own: Option<&Path>) -> Option<OtherDriver> {
    let service = open(SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS)?;
    let file = service.file()?;
    if own.is_some_and(|own| is_in(&file, own)) {
        return None;
    }
    let version = version(&file);
    Some(OtherDriver {
        path: file.display().to_string(),
        version: version.map(|(major, minor)| format!("{major}.{minor}")),
        fit: Fit::of(service.running(), file.is_file(), version),
    })
}

/// Before the driver file in `own` goes: marks Windows' entry for it, if
/// there is one, to be deleted. The driver itself keeps running for whoever
/// uses it. Returns whether there was one.
pub fn forget(own: &Path) -> bool {
    let Some(service) = open(SERVICE_QUERY_CONFIG | DELETE) else { return false };
    if !service.file().is_some_and(|file| is_in(&file, own) && file.ends_with(SYS)) {
        return false;
    }
    // SAFETY: a live handle opened with the right to delete. Already marked
    // is fine too.
    unsafe { DeleteService(service.0) };
    true
}
