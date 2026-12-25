//! Installing and removing the optional packet driver: `nwld
//! --install-driver` and `--remove-driver`. The installer runs them, and so
//! does the desktop app from its settings, as administrator; the running
//! service notices within a second or two.
//!
//! The driver is WinDivert exactly as its author released it. Every file is
//! compared with the hashes in `packaging/windows/windivert.sha256`, whose
//! signatures and license were checked (docs/PACKET-DRIVER.md).

use anyhow::{bail, Context};
use sha2::{Digest, Sha256};
use std::io::Read;

const HASHES: &str = include_str!("../../../packaging/windows/windivert.sha256");
const ZIP: &str = "WinDivert-2.2.2-A.zip";
/// The files taken from it: what they are called there and here.
const FILES: [(&str, &str); 3] = [
    ("WinDivert-2.2.2-A/LICENSE", "WinDivert-LICENSE.txt"),
    ("WinDivert-2.2.2-A/x64/WinDivert64.sys", "WinDivert64.sys"),
    // Last: with it, the service considers the driver installed.
    ("WinDivert-2.2.2-A/x64/WinDivert.dll", "WinDivert.dll"),
];
#[cfg_attr(not(windows), allow(dead_code))]
const MAX_ZIP: usize = 4 << 20;

/// Whether `data` is this file as it was released.
fn genuine(name: &str, data: &[u8]) -> bool {
    let hash: String = Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect();
    HASHES.lines().filter_map(|l| l.split_once("  ")).any(|(h, n)| n == name && h == hash)
}

/// One file out of a zip archive.
fn unzip(zip: &[u8], name: &str) -> anyhow::Result<Vec<u8>> {
    let u16_at = |at: usize| -> Option<usize> {
        Some(u16::from_le_bytes(zip.get(at..at + 2)?.try_into().ok()?).into())
    };
    let u32_at = |at: usize| -> Option<usize> {
        usize::try_from(u32::from_le_bytes(zip.get(at..at + 4)?.try_into().ok()?)).ok()
    };
    let find = || -> Option<(usize, usize, usize, usize)> {
        // The end record names the list of files.
        let end = zip.windows(4).rposition(|w| w == b"PK\x05\x06")?;
        let (count, mut at) = (u16_at(end + 10)?, u32_at(end + 16)?);
        for _ in 0..count {
            if zip.get(at..at + 4)? != b"PK\x01\x02" {
                return None;
            }
            let len = u16_at(at + 28)?;
            if zip.get(at + 46..at + 46 + len)? == name.as_bytes() {
                let local = u32_at(at + 42)?;
                let data = local + 30 + u16_at(local + 26)? + u16_at(local + 28)?;
                return Some((u16_at(at + 10)?, data, u32_at(at + 20)?, u32_at(at + 24)?));
            }
            at += 46 + len + u16_at(at + 30)? + u16_at(at + 32)?;
        }
        None
    };
    let (method, at, packed, size) = find().with_context(|| format!("{name} isn't in the archive"))?;
    let data = at.checked_add(packed).and_then(|end| zip.get(at..end)).context("the archive is cut off")?;
    let mut out = Vec::new();
    match method {
        0 => out.extend_from_slice(data),
        8 => drop(flate2::read::DeflateDecoder::new(data).take(size as u64 + 1).read_to_end(&mut out)?),
        m => bail!("{name} is compressed in an unknown way ({m})"),
    }
    if out.len() != size {
        bail!("{name} is damaged");
    }
    Ok(out)
}

/// What to install, by file name, from the author's archive.
fn unpack(zip: &[u8]) -> anyhow::Result<Vec<(&'static str, Vec<u8>)>> {
    if !genuine(ZIP, zip) {
        bail!("this isn't {ZIP} as it was released");
    }
    let mut out = Vec::new();
    for (inside, name) in FILES {
        let mut data = unzip(zip, inside)?;
        if !genuine(inside.rsplit('/').next().unwrap_or(inside), &data) {
            bail!("{name} isn't what was released");
        }
        if inside.ends_with("LICENSE") {
            data.splice(0..0, notice().into_bytes());
        }
        out.push((name, data));
    }
    Ok(out)
}

/// Put before the license texts.
fn notice() -> String {
    format!(
        "WinDivert 2.2.2, Copyright (C) basil, https://reqrypt.org/windivert.html\r\n\
         WinDivert.dll and WinDivert64.sys are the author's own files, unchanged. NattoWok Limiter uses them \
         under the GNU Lesser General Public License, version 3.\r\n\
         Their source code: WinDivert-2.2.2-Source.zip, next to every release of NattoWok Limiter\r\n\
         ({}/releases) and at https://reqrypt.org/download/WinDivert-2.2.2-Source.zip\r\n\r\n\
         The author's license file:\r\n\r\n",
        nwl_core::SOURCE
    )
}

#[cfg(windows)]
pub use setup::{install, remove};

#[cfg(windows)]
mod setup {
    use super::*;
    use nwl_core::driver::DriverError;
    use nwl_platform::windows::driver;
    use std::ffi::c_void;
    use std::io::ErrorKind;
    use std::path::{Path, PathBuf};
    use std::ptr::{null, null_mut};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Networking::WinHttp::*;
    use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};
    use windows_sys::Win32::UI::Shell::IsUserAnAdmin;

    /// Where the author publishes the archive: host and path.
    const PLACES: [(&str, &str); 2] = [
        ("reqrypt.org", "/download/WinDivert-2.2.2-A.zip"),
        ("github.com", "/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip"),
    ];
    /// Files that were in use when they were removed.
    const REMOVED: &str = "removed";

    type Result<T> = std::result::Result<T, (DriverError, anyhow::Error)>;

    fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        s.as_ref().encode_wide().chain(Some(0)).collect()
    }

    fn folder() -> Result<PathBuf> {
        // SAFETY: no preconditions.
        if unsafe { IsUserAnAdmin() } == 0 {
            return Err((DriverError::Rights, anyhow::anyhow!("not run as administrator")));
        }
        driver::protected_folder()
            .ok_or_else(|| (DriverError::Folder, anyhow::anyhow!("not in Program Files")))
    }

    /// Installs the driver next to this program from the author's archive,
    /// downloaded unless it is given, and checks that it starts.
    pub fn install(archive: Option<&Path>) -> Result<()> {
        let folder = folder()?;
        if let Some(other) = driver::other(Some(&folder)) {
            println!(
                "another program has WinDivert {} too: {} ({:?})",
                other.version.as_deref().unwrap_or("(unknown version)"),
                other.path,
                other.fit
            );
        }
        let had = driver::installed(&folder);
        let zip = match archive {
            Some(path) => std::fs::read(path)
                .with_context(|| format!("reading {}", path.display()))
                .map_err(|e| (DriverError::Files, e))?,
            None => download().map_err(|e| (DriverError::Download, e))?,
        };
        let files = unpack(&zip).map_err(|e| (DriverError::NotGenuine, e))?;
        clean(&folder);
        for (name, data) in &files {
            place(&folder, name, data).map_err(|e| (DriverError::Files, e))?;
        }
        if let Err((why, e)) = driver::probe(&folder) {
            // Not left behind useless. One that was there before stays: it
            // may only be busy now.
            if !had {
                let _ = take_away(&folder);
            }
            return Err((why, anyhow::Error::from(e).context("starting the driver")));
        }
        println!("the packet driver is installed in {}", folder.display());
        Ok(())
    }

    /// Removes the driver's files. What other programs use isn't touched: a
    /// loaded driver stays until the computer restarts.
    pub fn remove() -> Result<()> {
        let folder = folder()?;
        take_away(&folder).map_err(|e| (DriverError::Files, e))?;
        println!("the packet driver's files are removed from {}", folder.display());
        Ok(())
    }

    fn take_away(folder: &Path) -> anyhow::Result<()> {
        driver::forget(folder);
        // The library first: the service lets go of the driver then.
        for (_, name) in FILES.iter().rev() {
            set_aside(folder, name)?;
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while !clean(folder) {
            if Instant::now() > deadline {
                for path in set_aside_files(folder).into_iter().chain([folder.to_path_buf()]) {
                    // Windows deletes a folder then only if it is empty.
                    // SAFETY: a NUL-terminated path; no new name: delete.
                    unsafe { MoveFileExW(wide(&path).as_ptr(), null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
                }
                println!("files in use are deleted when the computer restarts");
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        Ok(())
    }

    /// Frees a file's name, even while the file is in use.
    fn set_aside(folder: &Path, name: &str) -> anyhow::Result<()> {
        let path = folder.join(name);
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != ErrorKind::NotFound => {}
            _ => return Ok(()),
        }
        let stamp = std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_nanos());
        std::fs::rename(&path, folder.join(format!("{name}.{stamp}.{REMOVED}")))
            .with_context(|| format!("removing {}", path.display()))
    }

    fn set_aside_files(folder: &Path) -> Vec<PathBuf> {
        let ours = |p: &PathBuf| {
            let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            name.ends_with(&format!(".{REMOVED}")) && FILES.iter().any(|(_, f)| name.starts_with(f))
        };
        let files = std::fs::read_dir(folder).into_iter().flatten().flatten();
        files.map(|f| f.path()).filter(ours).collect()
    }

    /// Deletes what was set aside; whether nothing is left.
    fn clean(folder: &Path) -> bool {
        set_aside_files(folder).iter().filter(|p| std::fs::remove_file(p).is_err()).count() == 0
    }

    fn place(folder: &Path, name: &str, data: &[u8]) -> anyhow::Result<()> {
        let path = folder.join(name);
        if std::fs::read(&path).is_ok_and(|now| now == data) {
            return Ok(());
        }
        let new = folder.join(format!("{name}.new"));
        std::fs::write(&new, data).with_context(|| format!("writing {}", new.display()))?;
        set_aside(folder, name)?;
        std::fs::rename(&new, &path).with_context(|| format!("writing {}", path.display()))
    }

    fn download() -> anyhow::Result<Vec<u8>> {
        let mut problems = Vec::new();
        for (host, path) in PLACES {
            match get(host, path) {
                Ok(zip) if genuine(ZIP, &zip) => return Ok(zip),
                Ok(_) => problems.push(format!("{host}: not the file that was released")),
                Err(e) => problems.push(format!("{host}: {e}")),
            }
        }
        bail!("{}", problems.join("; "))
    }

    /// A WinHTTP handle, closed when dropped.
    struct Http(*mut c_void);

    impl Http {
        fn new(raw: *mut c_void) -> std::io::Result<Self> {
            if raw.is_null() {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(Self(raw))
            }
        }
    }

    impl Drop for Http {
        fn drop(&mut self) {
            // SAFETY: a live handle, not used after this.
            unsafe { WinHttpCloseHandle(self.0) };
        }
    }

    /// `https://host/path`, with the system's proxy and certificates.
    fn get(host: &str, path: &str) -> std::io::Result<Vec<u8>> {
        let ok = |result: i32| if result == 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) };
        let (host, path, get, agent) = (wide(host), wide(path), wide("GET"), wide("nwld"));
        // SAFETY: NUL-terminated strings and live handles throughout, which
        // close in the reverse order; buffers are as long as said.
        unsafe {
            let session = Http::new(WinHttpOpen(
                agent.as_ptr(),
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                null(),
                null(),
                0,
            ))?;
            ok(WinHttpSetTimeouts(session.0, 10_000, 10_000, 15_000, 15_000))?;
            let server = Http::new(WinHttpConnect(session.0, host.as_ptr(), 443, 0))?;
            let request = Http::new(WinHttpOpenRequest(
                server.0,
                get.as_ptr(),
                path.as_ptr(),
                null(),
                null(),
                null(),
                WINHTTP_FLAG_SECURE,
            ))?;
            ok(WinHttpSendRequest(request.0, null(), 0, null(), 0, 0, 0))?;
            ok(WinHttpReceiveResponse(request.0, null_mut()))?;
            let (mut status, mut size) = (0u32, 4u32);
            ok(WinHttpQueryHeaders(
                request.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                null(),
                (&raw mut status).cast(),
                &mut size,
                null_mut(),
            ))?;
            if status != 200 {
                return Err(std::io::Error::other(format!("the server answered {status}")));
            }
            let (mut out, mut buf) = (Vec::new(), [0u8; 16 * 1024]);
            loop {
                let mut read = 0;
                ok(WinHttpReadData(request.0, buf.as_mut_ptr().cast(), buf.len() as u32, &mut read))?;
                if read == 0 {
                    return Ok(out);
                }
                out.extend_from_slice(&buf[..read as usize]);
                if out.len() > MAX_ZIP {
                    return Err(std::io::Error::other("the file is too large"));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// A zip archive with one stored and one compressed file.
    fn archive(files: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let (mut out, mut list) = (Vec::new(), Vec::new());
        for (name, data, compress) in files {
            let packed = if *compress {
                let mut w = flate2::write::DeflateEncoder::new(Vec::new(), Default::default());
                w.write_all(data).unwrap();
                w.finish().unwrap()
            } else {
                data.to_vec()
            };
            let at = out.len() as u32;
            let mut common = vec![20, 0, 0, 0, if *compress { 8 } else { 0 }, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            common.extend((packed.len() as u32).to_le_bytes());
            common.extend((data.len() as u32).to_le_bytes());
            common.extend((name.len() as u16).to_le_bytes());
            // An extra field, of another length in each place.
            out.extend(
                [b"PK\x03\x04".as_slice(), &common, &[2, 0], name.as_bytes(), &[9, 9], &packed].concat(),
            );
            let rest = [[0; 10].as_slice(), &at.to_le_bytes()].concat();
            list.extend(
                [b"PK\x01\x02".as_slice(), &[20, 0], &common, &[3, 0], &rest, name.as_bytes(), &[7; 3]]
                    .concat(),
            );
        }
        let (at, count) = (out.len() as u32, files.len() as u16);
        out.extend(&list);
        out.extend([b"PK\x05\x06".as_slice(), &[0; 4], &count.to_le_bytes(), &count.to_le_bytes()].concat());
        out.extend([(list.len() as u32).to_le_bytes(), at.to_le_bytes()].concat());
        out.extend([0, 0]);
        out
    }

    #[test]
    fn files_come_out_of_an_archive() {
        let long = b"packet ".repeat(5000);
        let zip = archive(&[("a/stored.txt", b"as it is", false), ("a/long", &long, true)]);
        assert_eq!(unzip(&zip, "a/stored.txt").unwrap(), b"as it is");
        assert_eq!(unzip(&zip, "a/long").unwrap(), long);
        assert!(unzip(&zip, "a/other").is_err());
        assert!(unzip(b"", "a/long").is_err());
        for d in nwl_core::garble::inputs(&[zip], 40_000, 2_000, 0x21) {
            let _ = unzip(&d, "a/long");
        }
    }

    #[test]
    fn only_what_was_released_is_installed() {
        // The names in the list are those of the files used.
        for name in [ZIP].into_iter().chain(FILES.map(|(inside, _)| inside.rsplit('/').next().unwrap())) {
            assert_eq!(HASHES.lines().filter(|l| l.ends_with(&format!("  {name}"))).count(), 1, "{name}");
        }
        assert!(!genuine("WinDivert.dll", b"something else"));
        let zip = archive(&FILES.map(|(name, _)| (name, b"something else".as_slice(), true)));
        assert!(unpack(&zip).unwrap_err().to_string().contains("as it was released"));
        // The real one, where it was downloaded.
        if let Some(path) = std::env::var_os("NWL_DRIVER_ZIP") {
            let files = unpack(&std::fs::read(path).unwrap()).unwrap();
            assert_eq!(files.last().unwrap().0, "WinDivert.dll");
            let license = String::from_utf8_lossy(&files[0].1).into_owned();
            assert!(license.contains("GNU LESSER GENERAL PUBLIC LICENSE") && license.contains("Source.zip"));
        }
    }
}
