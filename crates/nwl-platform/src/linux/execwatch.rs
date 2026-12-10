//! Processes starting programs, as they happen: the kernel's process events
//! connector (`NETLINK_CONNECTOR`, `PROC_EVENT_EXEC`). Lets the enforcer
//! place a program named by an app rule into its cgroup right after
//! `exec`, instead of at the next sample.
//!
//! Needs `CAP_NET_ADMIN`, and the kernel only offers it in the initial
//! network namespace (not inside most containers).

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

const NETLINK_CONNECTOR: libc::c_int = 11;
const CN_IDX_PROC: u32 = 1;
const CN_VAL_PROC: u32 = 1;
const PROC_CN_MCAST_LISTEN: u32 = 1;
const PROC_EVENT_EXEC: u32 = 0x2;
const NLMSG_HDRLEN: usize = 16;
const CN_MSG_LEN: usize = 20;

/// What a read brought.
#[derive(Debug, PartialEq, Eq)]
pub enum Events {
    /// Processes (thread group ids) that started a new program.
    Exec(Vec<u32>),
    /// Nothing within the read timeout.
    Idle,
    /// The kernel dropped events (the socket buffer overflowed): anything
    /// may have started.
    Lost,
}

pub struct ExecWatcher {
    fd: OwnedFd,
}

impl ExecWatcher {
    pub fn open() -> io::Result<Self> {
        // SAFETY: plain socket call; the fd is owned below.
        let fd = unsafe {
            libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, NETLINK_CONNECTOR)
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a fresh fd nobody else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: an all-zero sockaddr_nl is valid; filled in below.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as u16;
        addr.nl_groups = CN_IDX_PROC;
        // SAFETY: valid address of the right length.
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as u32,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        // A larger buffer rides out bursts (builds start many programs).
        let size: libc::c_int = 4 << 20;
        // SAFETY: setting an int option.
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&size as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as u32,
            );
        }
        let watcher = ExecWatcher { fd };
        watcher.set_timeout(Duration::from_secs(1))?;
        // Subscribe: nlmsghdr + cn_msg + the operation.
        let mut msg = Vec::with_capacity(NLMSG_HDRLEN + CN_MSG_LEN + 4);
        let total = (NLMSG_HDRLEN + CN_MSG_LEN + 4) as u32;
        msg.extend(total.to_ne_bytes());
        msg.extend((libc::NLMSG_DONE as u16).to_ne_bytes());
        msg.extend(0u16.to_ne_bytes()); // flags
        msg.extend(0u32.to_ne_bytes()); // seq
        msg.extend(std::process::id().to_ne_bytes());
        msg.extend(CN_IDX_PROC.to_ne_bytes());
        msg.extend(CN_VAL_PROC.to_ne_bytes());
        msg.extend(0u32.to_ne_bytes()); // seq
        msg.extend(0u32.to_ne_bytes()); // ack
        msg.extend(4u16.to_ne_bytes()); // len
        msg.extend(0u16.to_ne_bytes()); // flags
        msg.extend(PROC_CN_MCAST_LISTEN.to_ne_bytes());
        // SAFETY: sending a buffer we own.
        let sent = unsafe { libc::send(watcher.fd.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(watcher)
    }

    fn set_timeout(&self, timeout: Duration) -> io::Result<()> {
        let tv = libc::timeval { tv_sec: timeout.as_secs() as _, tv_usec: timeout.subsec_micros() as _ };
        // SAFETY: setting a timeval option.
        let rc = unsafe {
            libc::setsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as u32,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Waits up to a second for events; `nonblocking` only takes what is
    /// already queued.
    pub fn read(&self, nonblocking: bool) -> io::Result<Events> {
        let mut buf = [0u8; 8192];
        let mut pids = Vec::new();
        loop {
            let flags = if nonblocking || !pids.is_empty() { libc::MSG_DONTWAIT } else { 0 };
            // SAFETY: reading into a buffer we own.
            let n = unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), flags) };
            if n < 0 {
                let e = io::Error::last_os_error();
                return match e.raw_os_error() {
                    Some(libc::EAGAIN) if pids.is_empty() => Ok(Events::Idle),
                    Some(libc::EAGAIN) => Ok(Events::Exec(pids)),
                    Some(libc::EINTR) => continue,
                    Some(libc::ENOBUFS) => Ok(Events::Lost),
                    _ => Err(e),
                };
            }
            pids.extend(parse(&buf[..n as usize]));
        }
    }
}

/// The exec events in one datagram (each nlmsghdr carries a cn_msg and a
/// proc_event: what, cpu, timestamp, then for exec the pid and tgid).
pub fn parse(mut data: &[u8]) -> Vec<u32> {
    let u32_at = |d: &[u8], at: usize| d.get(at..at + 4).map(|b| u32::from_ne_bytes(b.try_into().unwrap()));
    let mut out = Vec::new();
    while data.len() >= NLMSG_HDRLEN {
        let Some(len) = u32_at(data, 0).map(|l| l as usize) else { break };
        if len < NLMSG_HDRLEN || len > data.len() {
            break;
        }
        let msg = &data[NLMSG_HDRLEN..len];
        let event = msg.get(CN_MSG_LEN..).unwrap_or_default();
        let is_proc = u32_at(msg, 0) == Some(CN_IDX_PROC) && u32_at(msg, 4) == Some(CN_VAL_PROC);
        if is_proc && u32_at(event, 0) == Some(PROC_EVENT_EXEC) {
            // what (4), cpu (4), timestamp (8), then process_pid, process_tgid.
            if let Some(tgid) = u32_at(event, 20) {
                out.push(tgid);
            }
        }
        // Messages are 4-byte aligned.
        data = &data[len.next_multiple_of(4).min(data.len())..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(idx: u32, what: u32, pid: u32, tgid: u32) -> Vec<u8> {
        let mut event = Vec::new();
        event.extend(what.to_ne_bytes());
        event.extend(3u32.to_ne_bytes()); // cpu
        event.extend(12345u64.to_ne_bytes());
        event.extend(pid.to_ne_bytes());
        event.extend(tgid.to_ne_bytes());
        let mut cn = Vec::new();
        cn.extend(idx.to_ne_bytes());
        cn.extend(CN_VAL_PROC.to_ne_bytes());
        cn.extend([0u8; 8]);
        cn.extend((event.len() as u16).to_ne_bytes());
        cn.extend(0u16.to_ne_bytes());
        cn.extend(event);
        let mut msg = Vec::new();
        msg.extend(((NLMSG_HDRLEN + cn.len()) as u32).to_ne_bytes());
        msg.extend([0u8; 12]);
        msg.extend(cn);
        msg
    }

    #[test]
    fn exec_events_are_read() {
        let mut data = message(CN_IDX_PROC, PROC_EVENT_EXEC, 101, 100);
        data.extend(message(CN_IDX_PROC, 0x1, 7, 7)); // fork: ignored
        data.extend(message(2, PROC_EVENT_EXEC, 9, 9)); // another connector: ignored
        data.extend(message(CN_IDX_PROC, PROC_EVENT_EXEC, 200, 200));
        assert_eq!(parse(&data), vec![100, 200]);
        // Truncated and nonsense input ends the parse without panicking.
        assert_eq!(parse(&data[..10]), Vec::<u32>::new());
        let mut bad = data.clone();
        bad[0..4].copy_from_slice(&9999u32.to_ne_bytes());
        assert_eq!(parse(&bad), Vec::<u32>::new());
    }

    /// The real kernel: a program started now is reported. Needs root and
    /// the initial network namespace.
    #[test]
    fn a_started_program_is_reported() {
        let watcher = match ExecWatcher::open() {
            Ok(w) => w,
            Err(e) => {
                assert!(std::env::var_os("NWL_E2E").is_none(), "exec events unavailable: {e}");
                eprintln!("skipped: exec events need root in the initial network namespace ({e})");
                return;
            }
        };
        let mut child = std::process::Command::new("/bin/true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if let Events::Exec(pids) = watcher.read(false).unwrap() {
                if pids.contains(&pid) {
                    return;
                }
            }
        }
        panic!("no exec event for pid {pid}");
    }

    /// Damaged and random datagrams: no panic, and never more events than
    /// whole messages could hold.
    #[test]
    fn hostile_datagrams_are_survived() {
        let mut two = message(CN_IDX_PROC, PROC_EVENT_EXEC, 101, 100);
        two.extend(message(CN_IDX_PROC, PROC_EVENT_EXEC, 200, 200));
        let valid = vec![message(CN_IDX_PROC, PROC_EVENT_EXEC, 5, 5), two];
        for d in nwl_core::garble::inputs(&valid, 256, 30_000, 0xe8ec) {
            assert!(parse(&d).len() <= d.len() / NLMSG_HDRLEN);
        }
    }
}
