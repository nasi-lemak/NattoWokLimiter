//! The service's log file (Windows, where there is no console or journal):
//! kept under a size cap by rotating to one older file.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::PathBuf;

/// When the log reaches this size it moves to `<name>.1`, replacing the
/// previous one, so the two files together stay under twice this.
pub const MAX_BYTES: u64 = 4 << 20;

pub struct RotatingLog {
    path: PathBuf,
    file: File,
    size: u64,
    max: u64,
}

impl RotatingLog {
    pub fn open(path: PathBuf) -> io::Result<Self> {
        Self::with_limit(path, MAX_BYTES)
    }

    fn with_limit(path: PathBuf, max: u64) -> io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let size = file.metadata()?.len();
        let mut log = RotatingLog { path, file, size, max };
        if log.size >= max {
            log.rotate()?;
        }
        Ok(log)
    }

    fn rotate(&mut self) -> io::Result<()> {
        let mut old = self.path.clone().into_os_string();
        old.push(".1");
        // Replace the older file, move this one aside, start a new one.
        let _ = std::fs::remove_file(&old);
        std::fs::rename(&self.path, &old)?;
        self.file = OpenOptions::new().create(true).append(true).open(&self.path)?;
        self.size = 0;
        Ok(())
    }
}

impl Write for RotatingLog {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.size + buf.len() as u64 > self.max && self.size > 0 {
            // A failed rotation keeps appending rather than losing the line.
            let _ = self.rotate();
        }
        let n = self.file.write(buf)?;
        self.size += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stays_under_the_cap() {
        let dir = std::env::temp_dir().join(format!("nwl-log-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nwld.log");
        let mut log = RotatingLog::with_limit(path.clone(), 100).unwrap();
        // The logger writes each event as one buffer, as here.
        for i in 0..50 {
            log.write_all(format!("line {i:04} of the log\n").as_bytes()).unwrap();
        }
        let size = |p: &std::path::Path| std::fs::metadata(p).unwrap().len();
        assert!(size(&path) <= 100);
        let old = dir.join("nwld.log.1");
        assert!(size(&old) <= 100);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.ends_with("line 0049 of the log\n"), "the newest lines are kept");
        drop(log);
        // Reopening a full log rotates it first.
        std::fs::write(&path, vec![b'x'; 150]).unwrap();
        let _log = RotatingLog::with_limit(path.clone(), 100).unwrap();
        assert_eq!(size(&path), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
