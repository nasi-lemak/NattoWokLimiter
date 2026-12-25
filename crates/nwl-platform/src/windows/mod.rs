//! Windows backend.
//!
//! * Monitoring: `GetExtendedTcpTable` / `GetExtendedUdpTable` for sockets and
//!   owning pids, TCP extended statistics (`GetPerTcpConnectionEStats`) for
//!   per-connection bytes and an ETW trace of the kernel network provider for
//!   UDP and for TCP connections EStats misses (both need Administrator, see
//!   [`crate::udpetw`] and [`crate::tcpetw`]), `GetIfTable2` for totals.
//! * Enforcement: Windows Filtering Platform filters ([`wfp`]); limits by the
//!   packet driver if it is installed ([`divert`]), otherwise uploads by QoS
//!   policies, see [`crate::winplan`].

pub mod appinfo;
pub mod divert;
pub mod driver;
pub mod etw;
pub mod netcost;
pub mod wfp;

use crate::{tcpetw, udpetw, winplan, EnforceReport, Enforcer, Error, Monitor, Policy, Result};
use nwl_core::model::{
    AppId, ConnKey, Connection, InterfaceCounters, ProcessInfo, Protocol, Snapshot, TcpState,
};
use nwl_core::rules::RuleSet;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0};
use windows_sys::Win32::System::ProcessStatus::EnumProcesses;
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Calls a size-probing IP Helper function until the buffer is large enough.
fn query_table(mut call: impl FnMut(*mut c_void, &mut u32) -> u32) -> Result<Vec<u64>> {
    let mut size = 0u32;
    let mut buf: Vec<u64> = Vec::new();
    for _ in 0..8 {
        let ret = call(buf.as_mut_ptr().cast(), &mut size);
        if ret == NO_ERROR {
            return Ok(buf);
        }
        if ret != ERROR_INSUFFICIENT_BUFFER {
            return Err(Error::io("IP Helper table query", std::io::Error::from_raw_os_error(ret as i32)));
        }
        // u64 elements keep the buffer 8-byte aligned for the row structs.
        buf = vec![0u64; (size as usize).div_ceil(8) + 1];
        size = (buf.len() * 8) as u32;
    }
    Err(Error::Other("socket table kept growing".into()))
}

/// Rows of a `{ dwNumEntries, table[] }` IP Helper table.
///
/// # Safety
/// `buf` must hold a table whose rows are of type `T`, as filled by Windows.
unsafe fn rows<T>(buf: &[u64]) -> &[T] {
    if buf.is_empty() {
        return &[];
    }
    let base = buf.as_ptr() as *const u8;
    let n = *(base as *const u32) as usize;
    // The row array starts at the first offset aligned for T after the count.
    let offset = std::mem::size_of::<u32>().next_multiple_of(std::mem::align_of::<T>());
    std::slice::from_raw_parts(base.add(offset) as *const T, n)
}

fn port(raw: u32) -> u16 {
    u16::from_be((raw & 0xffff) as u16)
}

fn v4(raw: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes()))
}

fn tcp_state(code: u32) -> TcpState {
    match code {
        1 => TcpState::Close,
        2 => TcpState::Listen,
        3 => TcpState::SynSent,
        4 => TcpState::SynRecv,
        5 => TcpState::Established,
        6 => TcpState::FinWait1,
        7 => TcpState::FinWait2,
        8 => TcpState::CloseWait,
        9 => TcpState::Closing,
        10 => TcpState::LastAck,
        11 => TcpState::TimeWait,
        _ => TcpState::Unknown,
    }
}

fn remote_opt(addr: SocketAddr) -> Option<SocketAddr> {
    (!addr.ip().is_unspecified() || addr.port() != 0).then_some(addr)
}

pub struct WindowsMonitor {
    start: Instant,
    /// Connections for which EStats collection was enabled.
    estats_enabled: HashSet<ConnKey>,
    names: HashMap<u32, ProcessInfo>,
    /// Byte counts from the kernel, when the trace could be started.
    trace: Option<etw::TrafficTrace>,
    /// Somebody stopped the trace: when to start it again.
    trace_again: Option<Instant>,
    udp_book: udpetw::Book,
    tcp_book: tcpetw::Book,
    /// The trace's TCP totals, for the sample being taken.
    tcp_totals: tcpetw::Totals,
    /// Trace events Windows dropped, and when that was last asked.
    lost: u64,
    lost_checked: Instant,
}

impl WindowsMonitor {
    pub fn new() -> Result<Self> {
        let trace = etw::TrafficTrace::start()
            .inspect_err(|e| tracing::warn!("UDP and short connections won't be counted per app: {e}"))
            .ok();
        Ok(Self {
            start: Instant::now(),
            estats_enabled: HashSet::new(),
            names: HashMap::new(),
            trace,
            trace_again: None,
            udp_book: udpetw::Book::default(),
            tcp_book: tcpetw::Book::default(),
            tcp_totals: tcpetw::Totals::new(),
            lost: 0,
            lost_checked: Instant::now(),
        })
    }

    /// Starts the trace again if somebody stopped it (any administrator
    /// can), at most twice a minute.
    fn keep_tracing(&mut self) {
        if self.trace.as_ref().is_some_and(|t| t.ended()) {
            tracing::warn!("the network trace was stopped; starting it again");
            self.trace = None;
            // The new one counts from zero.
            self.udp_book = udpetw::Book::default();
            self.tcp_book = tcpetw::Book::default();
            self.trace_again = Some(Instant::now());
        }
        if self.trace_again.is_some_and(|at| Instant::now() >= at) {
            match etw::TrafficTrace::start() {
                Ok(trace) => (self.trace, self.trace_again) = (Some(trace), None),
                Err(e) => {
                    tracing::warn!("starting the network trace again: {e}");
                    self.trace_again = Some(Instant::now() + std::time::Duration::from_secs(30));
                }
            }
        }
    }

    fn process(&mut self, pid: u32) -> ProcessInfo {
        if let Some(p) = self.names.get(&pid) {
            return p.clone();
        }
        let info = match pid {
            0 => ProcessInfo { pid, name: "System Idle Process".into(), exe: None, uid: None },
            4 => ProcessInfo { pid, name: "System".into(), exe: None, uid: None },
            _ => {
                let exe = image_path(pid);
                let name = exe
                    .as_ref()
                    .and_then(|p| p.file_name())
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| format!("pid {pid}"));
                ProcessInfo { pid, name, exe, uid: None }
            }
        };
        self.names.insert(pid, info.clone());
        info
    }

    /// Per-connection byte counters via TCP EStats. Collection must be
    /// enabled per connection (Administrator only) and counts from then on.
    fn estats_v4(&mut self, key: &ConnKey, row: &MIB_TCPROW_OWNER_PID) -> Option<(u64, u64)> {
        let lh = MIB_TCPROW_LH {
            Anonymous: MIB_TCPROW_LH_0 { dwState: row.dwState },
            dwLocalAddr: row.dwLocalAddr,
            dwLocalPort: row.dwLocalPort,
            dwRemoteAddr: row.dwRemoteAddr,
            dwRemotePort: row.dwRemotePort,
        };
        if !self.estats_enabled.contains(key) {
            let rw = TCP_ESTATS_DATA_RW_v0 { EnableCollection: 1 };
            // SAFETY: pointers reference live, correctly typed locals.
            let ret = unsafe {
                SetPerTcpConnectionEStats(
                    &lh,
                    TcpConnectionEstatsData,
                    (&rw as *const TCP_ESTATS_DATA_RW_v0).cast(),
                    0,
                    std::mem::size_of_val(&rw) as u32,
                    0,
                )
            };
            if ret != NO_ERROR {
                return None;
            }
            self.estats_enabled.insert(key.clone());
        }
        // SAFETY: zeroed is a valid value for this plain-data struct.
        let mut rod: TCP_ESTATS_DATA_ROD_v0 = unsafe { std::mem::zeroed() };
        // SAFETY: rod is a live, correctly sized out-parameter.
        let ret = unsafe {
            GetPerTcpConnectionEStats(
                &lh,
                TcpConnectionEstatsData,
                std::ptr::null_mut(),
                0,
                0,
                std::ptr::null_mut(),
                0,
                0,
                (&mut rod as *mut TCP_ESTATS_DATA_ROD_v0).cast(),
                0,
                std::mem::size_of_val(&rod) as u32,
            )
        };
        (ret == NO_ERROR).then_some((rod.DataBytesOut, rod.DataBytesIn))
    }

    fn estats_v6(&mut self, key: &ConnKey, row: &MIB_TCP6ROW_OWNER_PID) -> Option<(u64, u64)> {
        let r6 = MIB_TCP6ROW {
            State: row.dwState as i32,
            LocalAddr: IN6_ADDR { u: IN6_ADDR_0 { Byte: row.ucLocalAddr } },
            dwLocalScopeId: row.dwLocalScopeId,
            dwLocalPort: row.dwLocalPort,
            RemoteAddr: IN6_ADDR { u: IN6_ADDR_0 { Byte: row.ucRemoteAddr } },
            dwRemoteScopeId: row.dwRemoteScopeId,
            dwRemotePort: row.dwRemotePort,
        };
        if !self.estats_enabled.contains(key) {
            let rw = TCP_ESTATS_DATA_RW_v0 { EnableCollection: 1 };
            // SAFETY: pointers reference live, correctly typed locals.
            let ret = unsafe {
                SetPerTcp6ConnectionEStats(
                    &r6,
                    TcpConnectionEstatsData,
                    (&rw as *const TCP_ESTATS_DATA_RW_v0).cast(),
                    0,
                    std::mem::size_of_val(&rw) as u32,
                    0,
                )
            };
            if ret != NO_ERROR {
                return None;
            }
            self.estats_enabled.insert(key.clone());
        }
        // SAFETY: zeroed is a valid value for this plain-data struct.
        let mut rod: TCP_ESTATS_DATA_ROD_v0 = unsafe { std::mem::zeroed() };
        // SAFETY: rod is a live, correctly sized out-parameter.
        let ret = unsafe {
            GetPerTcp6ConnectionEStats(
                &r6,
                TcpConnectionEstatsData,
                std::ptr::null_mut(),
                0,
                0,
                std::ptr::null_mut(),
                0,
                0,
                (&mut rod as *mut TCP_ESTATS_DATA_ROD_v0).cast(),
                0,
                std::mem::size_of_val(&rod) as u32,
            )
        };
        (ret == NO_ERROR).then_some((rod.DataBytesOut, rod.DataBytesIn))
    }
}

fn image_path(pid: u32) -> Option<PathBuf> {
    // SAFETY: plain Win32 calls; the handle is closed before returning.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        (ok != 0).then(|| PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
    }
}

/// The program files of every running process that can be asked.
pub fn running_programs() -> Vec<PathBuf> {
    let mut pids = vec![0u32; 16 * 1024];
    let mut used = 0;
    let size = (pids.len() * 4) as u32;
    // SAFETY: a buffer of the size given.
    if unsafe { EnumProcesses(pids.as_mut_ptr(), size, &mut used) } == 0 {
        return vec![];
    }
    let mut out: Vec<PathBuf> = pids[..used as usize / 4].iter().filter_map(|&p| image_path(p)).collect();
    out.sort();
    out.dedup();
    out
}

fn interfaces() -> Vec<InterfaceCounters> {
    let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
    // SAFETY: GetIfTable2 allocates the table, freed with FreeMibTable.
    unsafe {
        if GetIfTable2(&mut table) != NO_ERROR || table.is_null() {
            return vec![];
        }
        let n = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), n);
        let out = rows
            .iter()
            .filter(|r| {
                let flags = r.InterfaceAndOperStatusFlags._bitfield;
                let hardware = flags & 0x1 != 0;
                let filter = flags & 0x2 != 0;
                hardware && !filter && r.Type != IF_TYPE_SOFTWARE_LOOPBACK && r.OperStatus == IfOperStatusUp
            })
            .map(|r| {
                let end = r.Alias.iter().position(|&c| c == 0).unwrap_or(r.Alias.len());
                InterfaceCounters {
                    name: String::from_utf16_lossy(&r.Alias[..end]),
                    rx_bytes: r.InOctets,
                    tx_bytes: r.OutOctets,
                }
            })
            .collect();
        FreeMibTable(table as *const c_void);
        out
    }
}

impl Monitor for WindowsMonitor {
    fn capabilities(&self) -> Vec<crate::Capability> {
        crate::winplan::monitor_capabilities(self.trace.is_some())
    }

    fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.lost > 0 {
            out.push(format!(
                "Windows dropped {} traffic reports because too much happened at once: UDP and short \
                 connections may be counted too low",
                self.lost
            ));
        }
        if self.trace_again.is_some() {
            out.push(
                "another program stopped the trace of network traffic: UDP and short connections aren't counted \
                 until it can be started again"
                    .into(),
            );
        }
        out
    }

    fn name(&self) -> &'static str {
        "windows (IP Helper, TCP EStats, ETW)"
    }

    /// Resets a TCP connection (`SetTcpEntry` with `DELETE_TCB`). Windows
    /// offers this for IPv4 TCP only; it needs Administrator.
    fn close(&mut self, key: &ConnKey) -> Result<()> {
        let (SocketAddr::V4(local), Some(SocketAddr::V4(remote))) = (key.local, key.remote) else {
            return Err(Error::Unsupported("Windows can only close IPv4 TCP connections".into()));
        };
        if key.protocol != Protocol::Tcp {
            return Err(Error::Unsupported("Windows can only close TCP connections".into()));
        }
        let row = MIB_TCPROW_LH {
            Anonymous: MIB_TCPROW_LH_0 { State: MIB_TCP_STATE_DELETE_TCB },
            dwLocalAddr: u32::from_ne_bytes(local.ip().octets()),
            dwLocalPort: local.port().to_be() as u32,
            dwRemoteAddr: u32::from_ne_bytes(remote.ip().octets()),
            dwRemotePort: remote.port().to_be() as u32,
        };
        // SAFETY: `row` is a valid, initialized MIB_TCPROW for the call.
        match unsafe { SetTcpEntry(&row) } {
            NO_ERROR => Ok(()),
            5 => Err(Error::Other("closing connections needs Administrator".into())), // ERROR_ACCESS_DENIED
            code => Err(Error::Other(format!("closing the connection failed (error {code})"))),
        }
    }

    fn snapshot(&mut self) -> Result<Snapshot> {
        let mut snap = Snapshot { mono_ms: self.start.elapsed().as_millis() as u64, ..Default::default() };
        let mut live = HashSet::new();
        // Process ids are reused quickly on Windows.
        self.names.clear();
        self.keep_tracing();
        // Read before the socket tables: what a connection in them moved
        // meanwhile is counted next time.
        self.tcp_totals = self.trace.as_ref().map(|t| t.tcp()).unwrap_or_default();

        let tcp4 = query_table(|p, s| unsafe {
            GetExtendedTcpTable(p, s, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_ALL, 0)
        })?;
        // SAFETY: the buffer was filled with MIB_TCPTABLE_OWNER_PID.
        for row in unsafe { rows::<MIB_TCPROW_OWNER_PID>(&tcp4) } {
            let state = tcp_state(row.dwState);
            if state == TcpState::TimeWait {
                continue;
            }
            let key = ConnKey {
                protocol: Protocol::Tcp,
                local: SocketAddr::new(v4(row.dwLocalAddr), port(row.dwLocalPort)),
                remote: remote_opt(SocketAddr::new(v4(row.dwRemoteAddr), port(row.dwRemotePort))),
                cookie: row.dwOwningPid as u64,
            };
            let bytes = (state == TcpState::Established).then(|| self.estats_v4(&key, row)).flatten();
            let bytes = self.tcp_book.open(&self.tcp_totals, &key, bytes, snap.mono_ms);
            self.push(&mut snap, key, Some(state), row.dwOwningPid, bytes, &mut live);
        }

        let tcp6 = query_table(|p, s| unsafe {
            GetExtendedTcpTable(p, s, 0, AF_INET6 as u32, TCP_TABLE_OWNER_PID_ALL, 0)
        })?;
        // SAFETY: the buffer was filled with MIB_TCP6TABLE_OWNER_PID.
        for row in unsafe { rows::<MIB_TCP6ROW_OWNER_PID>(&tcp6) } {
            let state = tcp_state(row.dwState);
            if state == TcpState::TimeWait {
                continue;
            }
            let key = ConnKey {
                protocol: Protocol::Tcp,
                local: SocketAddr::new(IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)), port(row.dwLocalPort)),
                remote: remote_opt(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr)),
                    port(row.dwRemotePort),
                )),
                cookie: row.dwOwningPid as u64,
            };
            let bytes = (state == TcpState::Established).then(|| self.estats_v6(&key, row)).flatten();
            let bytes = self.tcp_book.open(&self.tcp_totals, &key, bytes, snap.mono_ms);
            self.push(&mut snap, key, Some(state), row.dwOwningPid, bytes, &mut live);
        }

        let udp4 = query_table(|p, s| unsafe {
            GetExtendedUdpTable(p, s, 0, AF_INET as u32, UDP_TABLE_OWNER_PID, 0)
        })?;
        // SAFETY: the buffer was filled with MIB_UDPTABLE_OWNER_PID.
        let mut udp_rows = Vec::new();
        for row in unsafe { rows::<MIB_UDPROW_OWNER_PID>(&udp4) } {
            let key = ConnKey {
                protocol: Protocol::Udp,
                local: SocketAddr::new(v4(row.dwLocalAddr), port(row.dwLocalPort)),
                remote: None,
                cookie: row.dwOwningPid as u64,
            };
            udp_rows.push((key, row.dwOwningPid));
        }

        let udp6 = query_table(|p, s| unsafe {
            GetExtendedUdpTable(p, s, 0, AF_INET6 as u32, UDP_TABLE_OWNER_PID, 0)
        })?;
        // SAFETY: the buffer was filled with MIB_UDP6TABLE_OWNER_PID.
        for row in unsafe { rows::<MIB_UDP6ROW_OWNER_PID>(&udp6) } {
            let key = ConnKey {
                protocol: Protocol::Udp,
                local: SocketAddr::new(IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)), port(row.dwLocalPort)),
                remote: None,
                cookie: row.dwOwningPid as u64,
            };
            udp_rows.push((key, row.dwOwningPid));
        }
        self.udp_rows(&mut snap, udp_rows, &mut live);
        self.gone_tcp(&mut snap, &live);
        held_rows(&mut snap, wfp::take_attempts());

        self.estats_enabled.retain(|k| live.contains(k));
        snap.interfaces = interfaces();
        Ok(snap)
    }
}

impl WindowsMonitor {
    /// UDP sockets, with their byte counts when the trace runs; then the
    /// sockets that moved bytes but aren't open any more.
    fn udp_rows(&mut self, snap: &mut Snapshot, rows: Vec<(ConnKey, u32)>, live: &mut HashSet<ConnKey>) {
        let Some(totals) = self.trace.as_ref().map(|t| t.udp()) else {
            for (key, pid) in rows {
                self.push(snap, key, None, pid, None, live);
            }
            return;
        };
        let counts = self.udp_book.open(&totals, &rows, snap.mono_ms);
        let open: HashSet<udpetw::Socket> =
            rows.iter().map(|(key, pid)| udpetw::Socket { pid: *pid, port: key.local.port() }).collect();
        for ((key, pid), bytes) in rows.into_iter().zip(counts) {
            self.push(snap, key, None, pid, Some(bytes), live);
        }
        let (gone, forget) = self.udp_book.gone(&totals, &open, snap.mono_ms);
        if let Some(trace) = &self.trace {
            trace.forget(&forget, &[]);
        }
        for g in gone {
            let pid = self.gone_owner(snap, g.socket.pid, g.exe.as_deref());
            snap.connections.push(Connection {
                key: g.key,
                state: None,
                pid,
                uid: None,
                bytes_sent: Some(g.sent),
                bytes_recv: Some(g.recv),
                rtt_us: None,
                closed: true,
            });
        }
    }

    /// TCP connections that moved bytes but aren't open any more, short ones
    /// that no sample saw included.
    fn gone_tcp(&mut self, snap: &mut Snapshot, live: &HashSet<ConnKey>) {
        let totals = std::mem::take(&mut self.tcp_totals);
        let (gone, forget) = self.tcp_book.gone(&totals, live, snap.mono_ms);
        if let Some(trace) = &self.trace {
            trace.forget(&[], &forget);
        }
        for g in gone {
            let pid = self.gone_owner(snap, g.flow.pid, g.exe.as_deref());
            snap.connections.push(Connection {
                key: g.flow.key(),
                state: None,
                pid,
                uid: None,
                bytes_sent: Some(g.sent),
                bytes_recv: Some(g.recv),
                rtt_us: None,
                closed: true,
            });
        }
        if self.lost_checked.elapsed() >= std::time::Duration::from_secs(10) {
            self.lost_checked = Instant::now();
            self.lost = self.trace.as_ref().map_or(0, |t| t.lost());
        }
    }

    /// Who a socket that is gone belonged to: its process if that is still
    /// the same program, or the program it was first seen with if the
    /// process has exited. A pid now used by another program: nobody.
    fn gone_owner(&mut self, snap: &mut Snapshot, pid: u32, exe: Option<&std::path::Path>) -> Option<u32> {
        if pid == 0 || pid == 4 {
            snap.processes.entry(pid).or_insert_with(|| self.process(pid));
            return Some(pid);
        }
        let exe = exe?;
        let now = self.process(pid);
        match &now.exe {
            Some(current) if current == exe => {}
            Some(_) => return None,
            None => {
                let name = exe.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                let info = ProcessInfo { pid, name, exe: Some(exe.to_path_buf()), uid: None };
                self.names.insert(pid, info.clone());
                snap.processes.insert(pid, info);
                return Some(pid);
            }
        }
        snap.processes.entry(pid).or_insert(now);
        Some(pid)
    }

    fn push(
        &mut self,
        snap: &mut Snapshot,
        key: ConnKey,
        state: Option<TcpState>,
        pid: u32,
        bytes: Option<(u64, u64)>,
        live: &mut HashSet<ConnKey>,
    ) {
        snap.processes.entry(pid).or_insert_with(|| self.process(pid));
        live.insert(key.clone());
        snap.connections.push(Connection {
            key,
            state,
            pid: Some(pid),
            uid: None,
            bytes_sent: bytes.map(|b| b.0),
            bytes_recv: bytes.map(|b| b.1),
            rtt_us: None,
            closed: false,
        });
    }
}

/// Programs held before their first packet: Windows says which file it was
/// but not which process, so each gets a process number no process has
/// (Windows' own are multiples of four).
fn held_rows(snap: &mut Snapshot, attempts: Vec<wfp::Attempt>) {
    for (i, a) in attempts.into_iter().enumerate() {
        let running = snap.processes.values().find(|p| p.exe.as_deref() == Some(&a.exe)).map(|p| p.pid);
        let pid = running.unwrap_or(u32::MAX - 4 * i as u32);
        let name = a.exe.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        snap.processes.entry(pid).or_insert(ProcessInfo { pid, name, exe: Some(a.exe), uid: None });
        snap.connections.push(Connection {
            key: a.key,
            state: None,
            pid: Some(pid),
            uid: None,
            bytes_sent: Some(0),
            bytes_recv: Some(0),
            rtt_us: None,
            closed: true,
        });
    }
}

/// Bound on programs remembered by the enforcer itself.
const MAX_SEEN_PROGRAMS: usize = 100_000;
/// How often the installed filters are checked to still be there.
const CHECK_EVERY: std::time::Duration = std::time::Duration::from_secs(10);

/// Waits longer after each failure in a row: 2, 4, 8 … up to 60 seconds.
#[derive(Default)]
struct Backoff {
    retry_at: Option<Instant>,
    failures: u32,
    error: String,
}

impl Backoff {
    /// The last error, while it is too early to try again.
    fn waiting(&self) -> Option<&str> {
        self.retry_at.is_some_and(|t| Instant::now() < t).then_some(self.error.as_str())
    }

    fn failed(&mut self, e: &Error) {
        self.failures += 1;
        let wait = 2u64.saturating_pow(self.failures.min(6)).min(60);
        self.retry_at = Some(Instant::now() + std::time::Duration::from_secs(wait));
        self.error = e.to_string().chars().take(500).collect();
    }
}

pub struct WindowsEnforcer {
    options: winplan::Options,
    /// Every executable seen so far, so app rules keep applying to programs
    /// that are not running right now (filters are by path); at most
    /// [`MAX_SEEN_PROGRAMS`] beyond the engine's own list.
    known_apps: BTreeSet<AppId>,
    wfp: Option<wfp::Wfp>,
    /// The filters in force, rules and hold; `None`: unknown (at start).
    rules: Option<Vec<winplan::Filter>>,
    hold: Vec<winplan::Filter>,
    /// What the last filter update couldn't express.
    skipped: wfp::Skipped,
    filters_backoff: Backoff,
    /// Of its own: holding new programs must not delay the rules.
    hold_backoff: Backoff,
    checked_at: Instant,
    /// The QoS policies installed last (without their generation).
    qos: Option<String>,
    qos_backoff: Backoff,
    /// The packet driver, if it is installed. It can come and go while this
    /// runs, unless its folder was given.
    divert: Option<divert::Divert>,
    divert_backoff: Backoff,
    driver_given: bool,
    /// The only folder the driver is loaded from by itself.
    own_folder: Option<PathBuf>,
    /// The driver another program brought along, looked up at the time given.
    other_driver: (Instant, Option<nwl_core::driver::OtherDriver>),
    /// Programs that belong to Windows, which are never asked about.
    system_programs: Vec<AppId>,
}

impl WindowsEnforcer {
    pub fn new(options: crate::EnforcerOptions) -> Result<Self> {
        let own_folder = driver::protected_folder();
        let driver_given = options.driver_folder.is_some();
        let divert = match &options.driver_folder {
            Some(folder) => Some(divert::Divert::load(folder, options.include_loopback)?),
            None => None,
        };
        let mut enforcer = Self {
            options: winplan::Options {
                include_loopback: options.include_loopback,
                api_port: options.api_port,
                packet_driver: divert.is_some(),
            },
            known_apps: BTreeSet::new(),
            wfp: None,
            rules: None,
            hold: Vec::new(),
            skipped: wfp::Skipped::default(),
            filters_backoff: Backoff::default(),
            hold_backoff: Backoff::default(),
            checked_at: Instant::now(),
            qos: None,
            qos_backoff: Backoff::default(),
            divert,
            divert_backoff: Backoff::default(),
            driver_given,
            other_driver: (Instant::now(), driver::other(own_folder.as_deref())),
            own_folder,
            system_programs: Vec::new(),
        };
        enforcer.find_driver();
        Ok(enforcer)
    }

    /// Loads the packet driver once it is installed, and lets go of it when
    /// it is removed. Returns whether anything changed.
    fn find_driver(&mut self) -> bool {
        if self.other_driver.0.elapsed() >= CHECK_EVERY {
            self.other_driver = (Instant::now(), driver::other(self.own_folder.as_deref()));
        }
        if self.driver_given {
            return false;
        }
        let folder = self.own_folder.as_deref().filter(|f| driver::installed(f));
        match (folder, &self.divert) {
            (Some(folder), None) if self.divert_backoff.waiting().is_none() => {
                match divert::Divert::load(folder, self.options.include_loopback) {
                    Ok(divert) => {
                        tracing::info!("limits go through the packet driver in {}", folder.display());
                        self.divert = Some(divert);
                        self.divert_backoff = Backoff::default();
                    }
                    Err(e) => {
                        tracing::error!("downloads can't be limited: {e}");
                        self.divert_backoff.failed(&e);
                    }
                }
            }
            (None, Some(_)) => {
                tracing::info!("the packet driver was removed");
                self.divert = None;
                self.divert_backoff = Backoff::default();
            }
            (None, None) => {
                self.divert_backoff = Backoff::default();
                return false;
            }
            _ => return false,
        }
        let there = self.divert.is_some();
        std::mem::replace(&mut self.options.packet_driver, there) != there
    }

    /// Brings the filters in line with the plan. Returns whether anything
    /// changed, and whether someone else had removed some.
    fn update_filters(&mut self, plan: &winplan::Plan) -> Result<(bool, bool)> {
        let (rules, hold) = (&plan.filters[..], &plan.hold[..]);
        let mut tampered = false;
        if self.checked_at.elapsed() >= CHECK_EVERY {
            self.checked_at = Instant::now();
            if let Some(wfp) = self.wfp.as_mut().filter(|_| self.rules.is_some()) {
                tampered = !wfp.intact();
                // Also when a program's file is somewhere else for Windows
                // now (a drive was plugged in).
                if wfp.moved() || tampered {
                    self.rules = None;
                    self.hold.clear();
                }
            }
        }
        let rules_differ = self.rules.as_deref() != Some(rules);
        let hold_differs = self.hold != hold && self.hold_backoff.waiting().is_none();
        if !rules_differ && !hold_differs {
            return Ok((false, tampered));
        }
        if self.wfp.is_none() {
            self.wfp = Some(wfp::Wfp::open()?);
        }
        let wfp = self.wfp.as_mut().expect("just opened");
        if rules_differ {
            match wfp.set_rules(rules.iter()) {
                Ok(skipped) => {
                    self.skipped = skipped;
                    self.rules = Some(rules.to_vec());
                }
                Err(e) => {
                    // The filtering service may have restarted: open it again
                    // next time. Rules already in force stay (they outlive
                    // the session), but which they are isn't known any more.
                    self.wfp = None;
                    self.rules = None;
                    self.hold.clear();
                    return Err(e);
                }
            }
        }
        if hold_differs {
            match wfp.set_hold(hold.iter()) {
                Ok(()) => {
                    self.hold = hold.to_vec();
                    self.hold_backoff = Backoff::default();
                }
                Err(e) => {
                    // Better not to hold than to hold by an old list.
                    tracing::error!("holding new programs failed: {e}");
                    wfp.release();
                    self.hold.clear();
                    self.hold_backoff.failed(&e);
                }
            }
        }
        Ok((true, tampered))
    }

    /// What the packet driver did, for tests.
    #[doc(hidden)]
    pub fn describe_limits(&self) -> Option<String> {
        self.divert.as_ref().map(divert::Divert::describe)
    }

    /// Limits by the packet driver. Without it, or while it fails, uploads
    /// are limited by QoS policies and downloads aren't (the plan says so).
    fn update_divert(&mut self, rules: &RuleSet, report: &mut EnforceReport) {
        report.changed |= self.find_driver();
        if let Some(divert) = self.divert.as_mut().filter(|_| self.divert_backoff.waiting().is_none()) {
            match divert.set_limits(rules) {
                Ok(changed) => {
                    report.changed |= changed;
                    self.divert_backoff = Backoff::default();
                }
                Err(e) => {
                    tracing::error!("the packet driver failed: {e}");
                    self.divert_backoff.failed(&e);
                }
            }
        }
        let failed = self.divert_backoff.waiting();
        self.options.packet_driver = self.divert.is_some() && failed.is_none();
        if let Some(e) = failed {
            report.warnings.push(format!(
                "downloads aren't limited: the packet driver failed ({e}); trying again shortly"
            ));
        }
    }

    /// QoS policies, installed by PowerShell. A failure is reported for the
    /// limits it concerns; blocking doesn't depend on it.
    fn update_qos(&mut self, plan: &winplan::Plan, report: &mut EnforceReport) {
        let payload = plan.payload().to_string();
        if self.qos.as_deref() == Some(payload.as_str()) {
            return;
        }
        let error = match self.qos_backoff.waiting() {
            Some(e) => e.to_string(),
            None => match run_powershell(winplan::APPLY_SCRIPT, &winplan::apply_input(plan, &generation())) {
                Ok(()) => {
                    self.qos = Some(payload);
                    self.qos_backoff = Backoff::default();
                    report.changed = true;
                    return;
                }
                Err(e) => {
                    tracing::error!("upload limits couldn't be installed: {e}");
                    self.qos_backoff.failed(&e);
                    self.qos_backoff.error.clone()
                }
            },
        };
        let limits: BTreeSet<_> = plan.qos.iter().map(|q| q.rule).collect();
        report.gaps.extend(limits.into_iter().map(|rule| crate::RuleGap {
            rule,
            reason: format!("the upload limit couldn't be installed, trying again shortly: {error}"),
        }));
    }

    /// Programs that come with Windows. They aren't asked about, so they
    /// must not fail the first time they are used either.
    fn system_programs(&mut self) -> &[AppId] {
        if self.system_programs.is_empty() {
            let root = PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()));
            self.system_programs = programs_under(root);
        }
        &self.system_programs
    }
}

/// The programs in a folder and those in it, a few levels down. Not spare
/// copies of system files and drivers, of which there are tens of thousands,
/// nor `Temp`, where anybody can put files.
fn programs_under(root: PathBuf) -> Vec<AppId> {
    const SKIP: [&str; 6] =
        ["winsxs", "driverstore", "installer", "softwaredistribution", "servicing", "temp"];
    let mut out = Vec::new();
    let mut folders = vec![(root, 0)];
    while let Some((folder, depth)) = folders.pop() {
        for entry in std::fs::read_dir(folder).into_iter().flatten().flatten() {
            let (path, name) = (entry.path(), entry.file_name().to_string_lossy().to_ascii_lowercase());
            // A link to a folder isn't one here.
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                if depth < 4 && !SKIP.contains(&name.as_str()) {
                    folders.push((path, depth + 1));
                }
            } else if name.ends_with(".exe") {
                out.push(AppId(path.to_string_lossy().into_owned()));
            }
        }
    }
    out
}

/// How long PowerShell may take before it is stopped.
const POWERSHELL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// Runs a fixed script (`-EncodedCommand`, so the console code page doesn't
/// matter) with `input` on standard input. stderr is read on its own thread
/// so a chatty failure can't deadlock the pipes; a hung PowerShell is killed.
fn run_powershell(script: &str, input: &str) -> Result<()> {
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand"])
        .arg(winplan::encoded_command(script))
        .creation_flags(CREATE_NO_WINDOW);
    crate::run_piped(cmd, input.as_bytes(), POWERSHELL_TIMEOUT, "PowerShell")
}

/// A generation tag that differs from every earlier one, also across
/// restarts.
fn generation() -> String {
    let ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis());
    format!("g{ms}")
}

impl Enforcer for WindowsEnforcer {
    fn capabilities(&self) -> Vec<crate::Capability> {
        crate::winplan::enforcer_capabilities(self.options.packet_driver)
    }

    fn packet_driver(&self) -> Option<nwl_core::driver::PacketDriver> {
        use nwl_core::driver::DriverState::*;
        let problem = self.divert_backoff.waiting().unwrap_or_default().to_string();
        let state = match &self.divert {
            _ if !problem.is_empty() => Failed,
            None => NotInstalled,
            Some(d) if d.running() => Running,
            Some(_) => Ready,
        };
        let can_install = self.own_folder.is_some();
        Some(nwl_core::driver::PacketDriver {
            state,
            problem,
            can_install,
            other: self.other_driver.1.clone(),
        })
    }

    fn name(&self) -> &'static str {
        if self.options.packet_driver {
            "windows (Windows Filtering Platform + packet driver)"
        } else {
            "windows (Windows Filtering Platform + QoS policies)"
        }
    }

    fn apply(&mut self, policy: &Policy<'_>) -> Result<EnforceReport> {
        // The engine's list is bounded; programs only this set has seen are
        // dropped when it grows past the same bound, keeping what is
        // running now.
        if self.known_apps.len() > MAX_SEEN_PROGRAMS {
            self.known_apps.clear();
        }
        self.known_apps
            .extend(policy.snapshot.processes.values().filter(|p| p.exe.is_some()).map(|p| p.app_id()));
        self.known_apps.extend(policy.known_apps.iter().cloned());
        let mut report = EnforceReport::default();
        self.update_divert(policy.rules, &mut report);
        let mut plan = winplan::plan(policy.rules, policy.exhausted_quotas, &self.known_apps, &self.options);
        if let Some(mut hold) = policy.hold.clone() {
            if !hold.system_too {
                hold.allowed.extend_from_slice(self.system_programs());
            }
            // Only what the engine knows: programs seen here may be waiting.
            winplan::add_hold(&mut plan, &hold, policy.known_apps, &self.options);
            if plan.hold.is_empty() {
                report.warnings.push(format!(
                    "new apps are only noticed once they are connected: more than {} programs are known, too \
                     many to let through one by one",
                    winplan::MAX_HOLD_PROGRAMS
                ));
            }
        }
        report
            .gaps
            .extend(plan.gaps.iter().map(|g| crate::RuleGap { rule: g.rule, reason: g.reason.clone() }));
        if let Some(e) = self.filters_backoff.waiting() {
            return Err(Error::Other(format!(
                "the last {} attempt(s) to update the filters failed ({e}); the previous rules stay in force, \
                 retrying shortly",
                self.filters_backoff.failures
            )));
        }
        match self.update_filters(&plan) {
            Ok((changed, tampered)) => {
                self.filters_backoff = Backoff::default();
                report.changed |= changed;
                if tampered {
                    report.warnings.push(
                        "another program had removed filters of this one; they have been put back".into(),
                    );
                }
            }
            Err(e) => {
                self.filters_backoff.failed(&e);
                return Err(e);
            }
        }
        if let Some(e) = self.hold_backoff.waiting().filter(|_| !plan.hold.is_empty()) {
            report.warnings.push(format!(
                "new apps are only noticed once they are connected: holding them back failed ({e}); trying again \
                 shortly"
            ));
        }
        for (rule, program) in &self.skipped.programs {
            if let Some(rule) = *rule {
                report.gaps.push(crate::RuleGap {
                    rule,
                    reason: format!("Windows can't match the program {program}"),
                });
            }
        }
        self.update_qos(&plan, &mut report);
        Ok(report)
    }

    fn clear(&mut self) -> Result<()> {
        self.rules = None;
        self.hold.clear();
        self.qos = None;
        if let Some(divert) = &mut self.divert {
            divert.set_limits(&RuleSet::default())?;
        }
        let mut wfp = match self.wfp.take() {
            Some(w) => w,
            None => wfp::Wfp::open()?,
        };
        let filters = wfp.clear();
        run_powershell(winplan::CLEAR_SCRIPT, "").and(filters)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    use std::time::Duration;

    /// Real UDP traffic on loopback is counted for this process, per port,
    /// including a socket that is closed before any sample sees it open.
    /// Needs Administrator (the CI runner is one; NWL_E2E=1 makes a skip a
    /// failure).
    #[test]
    fn udp_bytes_are_counted_per_process() {
        let mut monitor = WindowsMonitor::new().unwrap();
        let Some(trace) = &monitor.trace else {
            assert!(std::env::var_os("NWL_E2E").is_none(), "the UDP trace didn't start");
            eprintln!("skipped: the UDP trace needs Administrator");
            return;
        };
        let shared = trace.shared().clone();
        let me = std::process::id();
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (rx_port, tx_port) = (rx.local_addr().unwrap().port(), tx.local_addr().unwrap().port());
        monitor.snapshot().unwrap();

        let mut buf = [0u8; 2048];
        for _ in 0..50 {
            tx.send_to(&[7u8; 1000], rx.local_addr().unwrap()).unwrap();
            assert_eq!(rx.recv(&mut buf).unwrap(), 1000);
        }
        let brief_port = {
            let brief = UdpSocket::bind("127.0.0.1:0").unwrap();
            for _ in 0..10 {
                brief.send_to(&[1u8; 500], rx.local_addr().unwrap()).unwrap();
                assert_eq!(rx.recv(&mut buf).unwrap(), 500);
            }
            brief.local_addr().unwrap().port()
        };

        // Events arrive within the session's flush interval (a second).
        let deadline = Instant::now() + Duration::from_secs(15);
        let (mut sent, mut recv, mut brief) = (None, None, None);
        loop {
            let snap = monitor.snapshot().unwrap();
            let mine = |port: u16, closed: bool| {
                snap.connections.iter().find(|c| {
                    c.pid == Some(me)
                        && c.key.protocol == Protocol::Udp
                        && c.key.local.port() == port
                        && c.closed == closed
                })
            };
            sent = mine(tx_port, false).and_then(|c| c.bytes_sent).or(sent);
            recv = mine(rx_port, false).and_then(|c| c.bytes_recv).or(recv);
            if let Some(c) = mine(brief_port, true) {
                brief = Some((c.bytes_sent, c.bytes_recv));
            }
            if (sent, recv, brief) == (Some(50_000), Some(55_000), Some((Some(5000), Some(0)))) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "sent {sent:?} recv {recv:?} brief {brief:?}; {} UDP events in all",
                shared.events.load(std::sync::atomic::Ordering::Relaxed)
            );
            std::thread::sleep(Duration::from_millis(500));
        }
        assert!(monitor
            .capabilities()
            .iter()
            .any(|c| c.id == "udp_bytes" && c.support != crate::Support::No));
    }

    /// TCP connections count whole: ones that close before any sample sees
    /// them, and the first bytes of others. IPv4 and IPv6.
    #[test]
    fn short_tcp_connections_are_counted() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        let mut monitor = WindowsMonitor::new().unwrap();
        let Some(trace) = &monitor.trace else {
            assert!(std::env::var_os("NWL_E2E").is_none(), "the trace didn't start");
            eprintln!("skipped: the trace needs Administrator");
            return;
        };
        let shared = trace.shared().clone();
        let me = std::process::id();
        monitor.snapshot().unwrap();
        let mut ends = Vec::new();
        for at in ["127.0.0.1:0", "[::1]:0"] {
            let server = TcpListener::bind(at).unwrap();
            let mut out = TcpStream::connect(server.local_addr().unwrap()).unwrap();
            let (mut inn, _) = server.accept().unwrap();
            let mut buf = vec![0u8; 100_000];
            out.write_all(&buf).unwrap();
            inn.read_exact(&mut buf).unwrap();
            inn.write_all(&[1; 3000]).unwrap();
            out.read_exact(&mut buf[..3000]).unwrap();
            ends.push(Flow4 { local: out.local_addr().unwrap(), remote: server.local_addr().unwrap() });
        }
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut seen: HashMap<(SocketAddr, SocketAddr), (u64, u64)> = HashMap::new();
        loop {
            let snap = monitor.snapshot().unwrap();
            for c in snap.connections.iter().filter(|c| c.pid == Some(me) && c.closed) {
                if let (Some(remote), Some(s), Some(r)) = (c.key.remote, c.bytes_sent, c.bytes_recv) {
                    seen.insert((c.key.local, remote), (s, r));
                }
            }
            let right = |e: &Flow4| {
                seen.get(&(e.local, e.remote)) == Some(&(100_000, 3000))
                    && seen.get(&(e.remote, e.local)) == Some(&(3000, 100_000))
            };
            if ends.iter().all(right) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "wanted {ends:?}, saw {seen:?}; traced: {:?}",
                shared.tcp.lock().unwrap().iter().filter(|(f, _)| f.pid == me).collect::<Vec<_>>()
            );
            std::thread::sleep(Duration::from_millis(300));
        }
    }

    /// Any administrator can stop a trace: it is noticed and started again.
    #[test]
    fn a_stopped_trace_starts_again() {
        let mut monitor = WindowsMonitor::new().unwrap();
        let Some(trace) = &monitor.trace else {
            assert!(std::env::var_os("NWL_E2E").is_none(), "the trace didn't start");
            return;
        };
        trace.interrupt();
        let deadline = Instant::now() + Duration::from_secs(20);
        while !monitor.trace.as_ref().unwrap().ended() {
            assert!(Instant::now() < deadline, "the end isn't noticed");
            std::thread::sleep(Duration::from_millis(50));
        }
        monitor.snapshot().unwrap();
        assert!(monitor.warnings().is_empty(), "{:?}", monitor.warnings());
        let shared = monitor.trace.as_ref().unwrap().shared().clone();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        while shared.events.load(std::sync::atomic::Ordering::Relaxed) == 0 {
            assert!(Instant::now() < deadline, "nothing traced");
            tx.send_to(&[7u8; 100], tx.local_addr().unwrap()).unwrap();
            std::thread::sleep(Duration::from_millis(100));
        }

        let watcher = etw::DnsWatcher::open().unwrap();
        watcher.interrupt();
        // Ends (this would wait forever otherwise), after what was waiting.
        while watcher.next().is_some() {}
    }

    /// Programs that come with Windows are let through from the start, the
    /// ones in folders of their own too.
    #[test]
    fn programs_of_windows_are_found() {
        let found = programs_under(PathBuf::from(std::env::var_os("SystemRoot").unwrap()));
        eprintln!("{} programs", found.len());
        assert!(found.len() < winplan::MAX_HOLD_PROGRAMS / 2, "{}", found.len());
        for name in [r"\system32\curl.exe", r"\windowspowershell\v1.0\powershell.exe"] {
            assert!(found.iter().any(|p| p.0.to_lowercase().ends_with(name)), "{name}");
        }
    }

    #[derive(Debug)]
    struct Flow4 {
        local: SocketAddr,
        remote: SocketAddr,
    }

    /// What tracing every send and receive costs at full speed on loopback.
    #[test]
    fn counting_keeps_up_with_fast_transfers() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        if std::env::var_os("NWL_E2E").is_none() {
            return;
        }
        let transfer = |secs: f64| {
            let server = TcpListener::bind("127.0.0.1:0").unwrap();
            let mut out = TcpStream::connect(server.local_addr().unwrap()).unwrap();
            let (mut inn, _) = server.accept().unwrap();
            let port = out.local_addr().unwrap().port();
            let sender = std::thread::spawn(move || {
                let (buf, start) = (vec![0u8; 16 * 1024], Instant::now());
                while start.elapsed().as_secs_f64() < secs {
                    out.write_all(&buf).unwrap();
                }
            });
            let (mut buf, mut total) = (vec![0u8; 64 * 1024], 0u64);
            while let Ok(n @ 1..) = inn.read(&mut buf) {
                total += n as u64;
            }
            sender.join().unwrap();
            (port, total)
        };
        let (_, before) = transfer(2.0);
        let mut monitor = WindowsMonitor::new().unwrap();
        monitor.snapshot().unwrap();
        let (port, traced) = transfer(2.0);
        std::thread::sleep(Duration::from_secs(3));
        let snap = monitor.snapshot().unwrap();
        let sent = snap.connections.iter().find(|c| c.key.local.port() == port).and_then(|c| c.bytes_sent);
        let lost = monitor.trace.as_ref().unwrap().lost();
        println!(
            "loopback: {} MB/s untraced, {} MB/s traced; counted {sent:?} of {traced}, {lost} events lost",
            before / 2_000_000,
            traced / 2_000_000
        );
        assert!(lost > 0 || sent == Some(traced), "nothing was lost, so the count is exact");
    }

    /// A lookup by any program through Windows' resolver names the address,
    /// a subdomain included.
    #[test]
    fn lookups_are_seen() {
        use std::net::ToSocketAddrs;
        if std::env::var_os("NWL_E2E").is_none() {
            return;
        }
        let watcher = etw::DnsWatcher::open().unwrap();
        // The session needs a moment to reach every process.
        std::thread::sleep(Duration::from_secs(1));
        let name = "api.github.com";
        let look_up = || -> Vec<IpAddr> { (name, 443).to_socket_addrs().unwrap().map(|a| a.ip()).collect() };
        let mut ips = look_up();
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut seen = Vec::new();
        while Instant::now() < deadline {
            let Some(answers) = watcher.next_within(Duration::from_secs(1)) else {
                assert!(!watcher.ended(), "the trace was stopped");
                ips.extend(look_up());
                continue;
            };
            if answers.iter().any(|a| a.names[0] == name && ips.contains(&a.ip)) {
                return;
            }
            seen.push(answers);
        }
        panic!("{name} ({ips:?}) wasn't seen; {seen:?}");
    }
}
