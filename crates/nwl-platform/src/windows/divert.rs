//! Limits in both directions through the WinDivert packet driver.
//!
//! WinDivert (<https://reqrypt.org/windivert.html>, LGPL-3.0 or GPL-2.0) is
//! a signed driver that hands packets to a program and sends on what the
//! program gives back. It is optional and only used while there are limits:
//! then every TCP and UDP packet that isn't loopback passes through
//! [`crate::shaper`]. Windows removes the diversion when this process ends,
//! however it ends, so a crash never leaves the computer offline.
//!
//! `WinDivert.dll` is loaded from this program's own folder, and only if
//! that is a folder only administrators can write to: this runs as
//! LocalSystem. Windows runs one WinDivert driver for all programs, so one
//! that another program loaded is shared, and never stopped
//! ([`super::driver`]).

use super::{image_path, query_table, rows};
use crate::shaper::{classes, classes_in, headers, packet_len, Class, Headers, Shaper};
use crate::{Error, Result};
use nwl_core::driver::{fits, DriverError};
use nwl_core::model::{ConnKey, Connection, Direction, ProcessInfo, Protocol, TcpState};
use nwl_core::rules::{Action, MatchCtx, RuleSet};
use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{FreeLibrary, HANDLE, HMODULE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_ABOVE_NORMAL,
};

pub const DLL: &str = "WinDivert.dll";
pub const SYS: &str = "WinDivert64.sys";

/// `WINDIVERT_ADDRESS` of WinDivert 2.2: where a packet was, given back
/// unchanged when it is sent on.
#[repr(C)]
#[derive(Clone, Copy)]
struct Address {
    timestamp: i64,
    /// Layer: 8 bits, event: 8 bits, then one bit each for sniffed,
    /// outbound, loopback, …
    bits: u32,
    reserved: u32,
    data: [u64; 8],
}

const _: () = assert!(std::mem::size_of::<Address>() == 80);

impl Address {
    const ZERO: Address = Address { timestamp: 0, bits: 0, reserved: 0, data: [0; 8] };

    fn outbound(&self) -> bool {
        self.bits & 1 << 17 != 0
    }

    fn loopback(&self) -> bool {
        self.bits & 1 << 18 != 0
    }
}

const LAYER_NETWORK: i32 = 0;
const SHUTDOWN_RECV: i32 = 1;
const PARAM_QUEUE_LENGTH: i32 = 0;
const PARAM_QUEUE_SIZE: i32 = 2;
const PARAM_VERSION_MAJOR: i32 = 3;
const PARAM_VERSION_MINOR: i32 = 4;
/// The most packets handed over at once.
const BATCH: usize = 64;
/// Room for a batch; one packet can take 64 KiB.
const BUFFER: usize = 512 * 1024;

type Open = unsafe extern "system" fn(*const u8, i32, i16, u64) -> HANDLE;
type Recv = unsafe extern "system" fn(
    HANDLE,
    *mut u8,
    u32,
    *mut u32,
    u64,
    *mut Address,
    *mut u32,
    *mut c_void,
) -> i32;
type Send =
    unsafe extern "system" fn(HANDLE, *const u8, u32, *mut u32, u64, *const Address, u32, *mut c_void) -> i32;
type Shutdown = unsafe extern "system" fn(HANDLE, i32) -> i32;
type SetParam = unsafe extern "system" fn(HANDLE, i32, u64) -> i32;
type GetParam = unsafe extern "system" fn(HANDLE, i32, *mut u64) -> i32;
type Close = unsafe extern "system" fn(HANDLE) -> i32;

/// The library's functions. It is unloaded with the last user of it, so
/// that its file can be removed while this runs.
struct Api {
    lib: HMODULE,
    open: Open,
    recv: Recv,
    send: Send,
    shutdown: Shutdown,
    set_param: SetParam,
    get_param: GetParam,
    close: Close,
}

// SAFETY: a module handle and functions, valid in every thread.
unsafe impl std::marker::Send for Api {}
// SAFETY: as above.
unsafe impl Sync for Api {}

impl Drop for Api {
    fn drop(&mut self) {
        // SAFETY: loaded by `load`. Every handle keeps an `Arc<Api>`, so
        // nothing of the library is in use.
        unsafe { FreeLibrary(self.lib) };
    }
}

impl Api {
    fn load(dll: &Path) -> std::io::Result<Arc<Self>> {
        let path: Vec<u16> = dll.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: a NUL-terminated absolute path. What the library itself
        // needs is only looked for next to it and in System32.
        let lib = unsafe {
            LoadLibraryExW(
                path.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if lib.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        macro_rules! function {
            ($name:literal, $type:ty) => {{
                // SAFETY: a loaded library and a NUL-terminated name.
                let f = unsafe { GetProcAddress(lib, concat!($name, "\0").as_ptr()) };
                let f = f.ok_or_else(|| std::io::Error::other(concat!($name, " is missing")))?;
                // SAFETY: the signature documented for WinDivert 2.2.
                unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, $type>(f) }
            }};
        }
        Ok(Arc::new(Api {
            lib,
            open: function!("WinDivertOpen", Open),
            recv: function!("WinDivertRecvEx", Recv),
            send: function!("WinDivertSendEx", Send),
            shutdown: function!("WinDivertShutdown", Shutdown),
            set_param: function!("WinDivertSetParam", SetParam),
            get_param: function!("WinDivertGetParam", GetParam),
            close: function!("WinDivertClose", Close),
        }))
    }

    /// Diverts what `filter` (NUL-terminated) matches. Starts the driver if
    /// no program has yet; else the one that is loaded is shared.
    fn open(self: &Arc<Self>, filter: &[u8]) -> std::result::Result<Handle, (DriverError, std::io::Error)> {
        assert_eq!(filter.last(), Some(&0));
        // SAFETY: a NUL-terminated filter; the result is checked.
        let raw = unsafe { (self.open)(filter.as_ptr(), LAYER_NETWORK, 0, 0) };
        if raw == INVALID_HANDLE_VALUE || raw.is_null() {
            let e = std::io::Error::last_os_error();
            let what = match e.raw_os_error() {
                Some(577) => DriverError::Signature,
                Some(5 | 1275) => DriverError::Refused,
                Some(654) => DriverError::TooOld,
                _ => DriverError::Start,
            };
            return Err((what, e));
        }
        let handle = Handle { api: self.clone(), raw };
        let version = [PARAM_VERSION_MAJOR, PARAM_VERSION_MINOR].map(|param| {
            let mut value = 0u64;
            // SAFETY: a live handle and a valid out pointer.
            unsafe { (self.get_param)(raw, param, &mut value) };
            value as u16
        });
        if !fits(version.into()) {
            let [major, minor] = version;
            let e = std::io::Error::other(format!(
                "another program loaded WinDivert {major}.{minor}, which is too old"
            ));
            return Err((DriverError::TooOld, e));
        }
        Ok(handle)
    }
}

/// An open diversion; closed when the last thread using it is done.
struct Handle {
    api: Arc<Api>,
    raw: HANDLE,
}

// SAFETY: WinDivert handles may be used from several threads at once.
unsafe impl std::marker::Send for Handle {}
// SAFETY: as above.
unsafe impl Sync for Handle {}

impl Handle {
    fn send(&self, packets: &[u8], addresses: &[Address]) {
        if addresses.is_empty() {
            return;
        }
        let bytes = std::mem::size_of_val(addresses) as u32;
        // SAFETY: both buffers are valid for the sizes given. A packet
        // Windows won't take (its connection is gone) is lost, as on a wire.
        unsafe {
            (self.api.send)(
                self.raw,
                packets.as_ptr(),
                packets.len() as u32,
                std::ptr::null_mut(),
                0,
                addresses.as_ptr(),
                bytes,
                std::ptr::null_mut(),
            );
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: opened by `Api::open`, and not used after this.
        unsafe { (self.api.close)(self.raw) };
    }
}

struct Packet {
    data: Box<[u8]>,
    address: Address,
}

/// What the threads share with the enforcer.
struct Shared {
    start: Instant,
    shaper: Mutex<Shaper<Packet>>,
    /// Packets started waiting, limits changed, or it is over.
    wake: Condvar,
    limits: Mutex<Arc<Limits>>,
    changed: AtomicBool,
    stop: AtomicBool,
    /// Why receiving ended, if it wasn't asked to.
    failed: Mutex<Option<std::io::Error>>,
}

struct Limits {
    rules: RuleSet,
    rates: HashMap<Class, u64>,
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Shared {
    fn now(&self) -> u64 {
        self.start.elapsed().as_nanos() as u64
    }
}

struct Running {
    handle: Arc<Handle>,
    shared: Arc<Shared>,
    receiver: Option<JoinHandle<()>>,
    sender: Option<JoinHandle<()>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        // SAFETY: a live handle. Nothing new is diverted from here on; the
        // receiver passes on what was, then ends.
        unsafe { (self.handle.api.shutdown)(self.handle.raw, SHUTDOWN_RECV) };
        if let Some(t) = self.receiver.take() {
            let _ = t.join();
        }
        self.shared.stop.store(true, Ordering::SeqCst);
        drop(locked(&self.shared.shaper));
        self.shared.wake.notify_all();
        if let Some(t) = self.sender.take() {
            let _ = t.join();
        }
    }
}

pub struct Divert {
    api: Arc<Api>,
    include_loopback: bool,
    running: Option<Running>,
}

impl Divert {
    /// Whether the driver works: starts it, unless it is already loaded.
    pub fn probe(folder: &Path) -> std::result::Result<(), (DriverError, std::io::Error)> {
        let api = Api::load(&folder.join(DLL)).map_err(|e| (DriverError::Refused, e))?;
        api.open(b"false\0").map(drop)
    }

    pub fn running(&self) -> bool {
        self.running.is_some()
    }

    pub fn load(folder: &Path, include_loopback: bool) -> Result<Self> {
        let api = Api::load(&folder.join(DLL)).map_err(|e| Error::io("loading the packet driver", e))?;
        Ok(Self { api, include_loopback, running: None })
    }

    /// Enforces the limits among `rules`; without any, packets are left
    /// alone. Returns whether anything changed.
    pub fn set_limits(&mut self, rules: &RuleSet) -> Result<bool> {
        let limit = |r: &&nwl_core::rules::Rule| matches!(r.action, Action::Limit { .. });
        let rules = RuleSet { rules: rules.enabled().filter(limit).cloned().collect() };
        let rates = classes(&rules);
        if rates.is_empty() {
            return Ok(self.running.take().is_some());
        }
        let failed = self.running.as_ref().and_then(|r| locked(&r.shared.failed).take());
        if let Some(e) = failed {
            self.running = None;
            return Err(Error::io("receiving packets from the packet driver", e));
        }
        let started = self.running.is_none();
        if started {
            self.running = Some(self.start()?);
        }
        let shared = &self.running.as_ref().expect("just started").shared;
        if !started && locked(&shared.limits).rules == rules {
            return Ok(false);
        }
        locked(&shared.shaper).set_classes(&rates, shared.now());
        *locked(&shared.limits) = Arc::new(Limits { rules, rates });
        shared.changed.store(true, Ordering::SeqCst);
        shared.wake.notify_all();
        Ok(true)
    }

    /// What the limits did since they began, for tests.
    pub fn describe(&self) -> String {
        let Some(r) = &self.running else { return "no limits".into() };
        let s = locked(&r.shared.shaper);
        format!("{} packets queued, {} dropped, largest {} bytes", s.passed, s.dropped, s.largest)
    }

    fn start(&self) -> Result<Running> {
        let filter: &[u8] = if self.include_loopback {
            b"(tcp or udp) and !impostor\0"
        } else {
            b"(tcp or udp) and !impostor and !loopback\0"
        };
        let handle = self.api.open(filter).map_err(|(why, e)| {
            let what = match why {
                DriverError::Signature => "starting the packet driver (Windows doesn't accept its signature)",
                DriverError::Refused => "starting the packet driver (Windows or security software blocks it)",
                DriverError::TooOld => {
                    "sharing the packet driver (close the program that loaded it and restart the computer)"
                }
                _ => "starting the packet driver",
            };
            Error::io(what, e)
        })?;
        let (raw, handle) = (handle.raw, Arc::new(handle));
        // As much waiting room as the driver has, for bursts while busy.
        for (param, value) in [(PARAM_QUEUE_LENGTH, 16384), (PARAM_QUEUE_SIZE, 32 << 20)] {
            // SAFETY: a live handle and values in the documented range.
            unsafe { (self.api.set_param)(raw, param, value) };
        }
        let shared = Arc::new(Shared {
            start: Instant::now(),
            shaper: Mutex::default(),
            wake: Condvar::new(),
            limits: Mutex::new(Arc::new(Limits { rules: RuleSet::default(), rates: HashMap::new() })),
            changed: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            failed: Mutex::new(None),
        });
        let mut running = Running { handle, shared, receiver: None, sender: None };
        let spawn = |name: &str, work: fn(&Handle, &Shared)| {
            let (handle, shared) = (running.handle.clone(), running.shared.clone());
            std::thread::Builder::new()
                .name(name.into())
                .spawn(move || {
                    // Every packet waits for these threads.
                    // SAFETY: the current thread's pseudo handle.
                    unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL) };
                    work(&handle, &shared);
                })
                .map_err(|e| Error::io("starting a packet thread", e))
        };
        let sender = spawn("packets-out", send_loop)?;
        let receiver = spawn("packets-in", receive_loop);
        running.sender = Some(sender);
        running.receiver = Some(receiver?);
        Ok(running)
    }
}

/// Sends packets on when their limits let them.
fn send_loop(handle: &Handle, shared: &Shared) {
    let mut shaper = locked(&shared.shaper);
    let (mut data, mut addresses) = (Vec::new(), Vec::new());
    loop {
        let stop = shared.stop.load(Ordering::SeqCst);
        let mut take = |p: Packet| {
            data.extend_from_slice(&p.data);
            addresses.push(p.address);
            addresses.len() >= BATCH || data.len() >= BUFFER
        };
        if stop {
            for p in shaper.drain() {
                handle.send(&p.data, &[p.address]);
            }
            return;
        }
        let now = shared.now();
        while let Some(p) = shaper.pop(now) {
            if take(p) {
                break;
            }
        }
        if !addresses.is_empty() {
            drop(shaper);
            handle.send(&data, &addresses);
            data.clear();
            addresses.clear();
            shaper = locked(&shared.shaper);
            continue;
        }
        let wait = shaper.next_at(now).map_or(Duration::from_secs(1), |at| {
            Duration::from_nanos(at.saturating_sub(now)).max(Duration::from_micros(500))
        });
        shaper = shared.wake.wait_timeout(shaper, wait).unwrap_or_else(|e| e.into_inner()).0;
    }
}

/// Receives packets, passing on at once those no limit holds back.
fn receive_loop(handle: &Handle, shared: &Shared) {
    let mut buf = vec![0u8; BUFFER];
    let mut addresses = vec![Address::ZERO; BATCH];
    let mut flows = Flows::default();
    let (mut pass, mut pass_addresses) = (Vec::with_capacity(BUFFER), Vec::with_capacity(BATCH));
    loop {
        let mut received = 0u32;
        let mut address_bytes = std::mem::size_of_val(&addresses[..]) as u32;
        // SAFETY: buffers valid for the sizes given.
        let ok = unsafe {
            (handle.api.recv)(
                handle.raw,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut received,
                0,
                addresses.as_mut_ptr(),
                &mut address_bytes,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let e = std::io::Error::last_os_error();
            // ERROR_NO_DATA: shut down, and everything was handed over.
            if e.raw_os_error() != Some(232) {
                tracing::error!("the packet driver stopped: {e}");
                *locked(&shared.failed) = Some(e);
            }
            return;
        }
        if shared.changed.swap(false, Ordering::SeqCst) {
            flows = Flows { sockets: flows.sockets, ..Default::default() };
            flows.limits = Some(locked(&shared.limits).clone());
        }
        let mut data = &buf[..received as usize];
        let count = address_bytes as usize / std::mem::size_of::<Address>();
        let mut waiting = false;
        for address in &addresses[..count] {
            let Some(len) = packet_len(data) else { break };
            let (packet, rest) = data.split_at(len);
            data = rest;
            let classes = headers(packet).map(|h| flows.classes(&h, address)).unwrap_or_default();
            if classes.is_empty() {
                pass.extend_from_slice(packet);
                pass_addresses.push(*address);
                continue;
            }
            let p = Packet { data: packet.into(), address: *address };
            let back = locked(&shared.shaper).push(&classes, len, p);
            match back {
                Some(p) => {
                    pass.extend_from_slice(&p.data);
                    pass_addresses.push(p.address);
                }
                None => waiting = true,
            }
        }
        handle.send(&pass, &pass_addresses);
        pass.clear();
        pass_addresses.clear();
        if waiting {
            shared.wake.notify_one();
        }
    }
}

/// How long to believe which limits a connection falls under: ports are
/// used again by other programs.
const FLOW_AGE: Duration = Duration::from_secs(5);
/// The socket tables are read again for the first packet of a connection (a
/// fast one could move megabytes before the next look) ...
const NEW_READS_PER_SECOND: u32 = 200;
/// ... but past that many a second, and while its owner isn't found, only
/// this often ...
const TABLE_AGE_NEW: Duration = Duration::from_millis(20);
/// ... and for connections that are being checked again, this often.
const TABLE_AGE_OLD: Duration = Duration::from_secs(1);
const MAX_FLOWS: usize = 65_536;

/// Protocol, source, destination, and whether it is on its way out.
type Flow = (Protocol, SocketAddr, SocketAddr, bool);

/// Which limits each connection falls under.
#[derive(Default)]
struct Flows {
    limits: Option<Arc<Limits>>,
    /// Since when, whether the owner was found, and the limits.
    known: HashMap<Flow, (Instant, bool, Arc<[Class]>)>,
    sockets: Option<(Instant, Sockets)>,
    /// Reads for first packets: in the second since, how many.
    first_reads: Option<(Instant, u32)>,
}

impl Flows {
    fn classes(&mut self, h: &Headers, address: &Address) -> Arc<[Class]> {
        let Some(limits) = self.limits.clone() else { return Arc::default() };
        let (out, now) = (address.outbound(), Instant::now());
        let flow = (h.protocol, h.src, h.dst, out);
        let max_age = match self.known.get(&flow) {
            Some((at, sure, classes)) => {
                let life = if *sure { FLOW_AGE } else { TABLE_AGE_NEW };
                if now.duration_since(*at) < life {
                    return classes.clone();
                }
                if *sure {
                    TABLE_AGE_OLD
                } else {
                    TABLE_AGE_NEW
                }
            }
            None => {
                if self.first_read(now) {
                    self.sockets = None;
                }
                TABLE_AGE_NEW
            }
        };
        // Loopback packets are seen once, on their way out: they are the
        // sender's upload and the receiver's download.
        let mut ends = Vec::new();
        if out {
            ends.push((h.src, h.dst, Direction::Out));
        }
        if !out || address.loopback() {
            ends.push((h.dst, h.src, Direction::In));
        }
        let (mut classes, mut sure) = (Vec::new(), true);
        for (local, remote, direction) in ends {
            let pid = self.owner(h.protocol, local, remote, now, max_age);
            sure &= pid.is_some();
            classes.extend(limits.apply(h.protocol, local, remote, direction, pid));
        }
        classes.sort();
        classes.dedup();
        let classes: Arc<[Class]> = classes.into();
        if self.known.len() >= MAX_FLOWS {
            self.known.clear();
        }
        self.known.insert(flow, (now, sure, classes.clone()));
        classes
    }

    /// Whether the tables may be read right away for a new connection.
    fn first_read(&mut self, now: Instant) -> bool {
        let (since, count) = self.first_reads.get_or_insert((now, 0));
        if now.duration_since(*since) >= Duration::from_secs(1) {
            (*since, *count) = (now, 0);
        }
        *count += 1;
        *count <= NEW_READS_PER_SECOND
    }

    fn owner(
        &mut self,
        protocol: Protocol,
        local: SocketAddr,
        remote: SocketAddr,
        now: Instant,
        max_age: Duration,
    ) -> Option<u32> {
        let age = self.sockets.as_ref().map(|(at, _)| now.duration_since(*at));
        if age.is_none_or(|a| a >= max_age) {
            self.sockets = Some((now, Sockets::read()));
        }
        self.sockets.as_ref().and_then(|(_, s)| s.owner(protocol, local, remote))
    }
}

impl Limits {
    fn apply(
        &self,
        protocol: Protocol,
        local: SocketAddr,
        remote: SocketAddr,
        direction: Direction,
        pid: Option<u32>,
    ) -> Vec<Class> {
        let process = pid.map(|pid| {
            let exe = image_path(pid);
            let name = match (&exe, pid) {
                (Some(exe), _) => {
                    exe.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
                }
                (None, 4) => "System".into(),
                _ => format!("pid {pid}"),
            };
            ProcessInfo { pid, name, exe, uid: None }
        });
        let conn = Connection {
            key: ConnKey { protocol, local, remote: Some(remote), cookie: 0 },
            state: (protocol == Protocol::Tcp).then_some(TcpState::Established),
            pid,
            uid: None,
            bytes_sent: None,
            bytes_recv: None,
            rtt_us: None,
            closed: false,
        };
        let decision = self.rules.decide(&MatchCtx { conn: &conn, process: process.as_ref() }, &[]);
        classes_in(&decision.limits, &self.rates, direction)
    }
}

/// Who owns each open socket.
#[derive(Default)]
struct Sockets(HashMap<(Protocol, SocketAddr, Option<SocketAddr>), u32>);

impl Sockets {
    fn read() -> Self {
        let mut out = HashMap::new();
        let v4 = |raw: u32| IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes()));
        let v6 = |raw: [u8; 16]| IpAddr::V6(Ipv6Addr::from(raw));
        let port = super::port;
        // Which of an address's connections it is; `None`: any (listening).
        let peer = |state: u32, ip: IpAddr, port: u16| {
            (super::tcp_state(state) != TcpState::Listen).then_some(SocketAddr::new(ip, port))
        };
        for family in [AF_INET, AF_INET6] {
            let family = u32::from(family);
            // SAFETY: the pointer and size come from `query_table`.
            let tcp = query_table(|p, s| unsafe {
                GetExtendedTcpTable(p, s, 0, family, TCP_TABLE_OWNER_PID_ALL, 0)
            })
            .unwrap_or_default();
            // SAFETY: as above.
            let udp =
                query_table(|p, s| unsafe { GetExtendedUdpTable(p, s, 0, family, UDP_TABLE_OWNER_PID, 0) })
                    .unwrap_or_default();
            // SAFETY: the rows are of the type asked for with the family.
            unsafe {
                if family == u32::from(AF_INET) {
                    for r in rows::<MIB_TCPROW_OWNER_PID>(&tcp) {
                        let local = SocketAddr::new(v4(r.dwLocalAddr), port(r.dwLocalPort));
                        let remote = peer(r.dwState, v4(r.dwRemoteAddr), port(r.dwRemotePort));
                        out.insert((Protocol::Tcp, local, remote), r.dwOwningPid);
                    }
                    for r in rows::<MIB_UDPROW_OWNER_PID>(&udp) {
                        let local = SocketAddr::new(v4(r.dwLocalAddr), port(r.dwLocalPort));
                        out.insert((Protocol::Udp, local, None), r.dwOwningPid);
                    }
                } else {
                    for r in rows::<MIB_TCP6ROW_OWNER_PID>(&tcp) {
                        let local = SocketAddr::new(v6(r.ucLocalAddr), port(r.dwLocalPort));
                        let remote = peer(r.dwState, v6(r.ucRemoteAddr), port(r.dwRemotePort));
                        out.insert((Protocol::Tcp, local, remote), r.dwOwningPid);
                    }
                    for r in rows::<MIB_UDP6ROW_OWNER_PID>(&udp) {
                        let local = SocketAddr::new(v6(r.ucLocalAddr), port(r.dwLocalPort));
                        out.insert((Protocol::Udp, local, None), r.dwOwningPid);
                    }
                }
            }
        }
        Sockets(out)
    }

    /// The connection's own socket, or the one listening on the port, on
    /// this address, on all, or (for IPv4) on a socket for both families.
    fn owner(&self, protocol: Protocol, local: SocketAddr, remote: SocketAddr) -> Option<u32> {
        let any4 = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), local.port());
        let any6 = SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), local.port());
        let any = if local.is_ipv4() { any4 } else { any6 };
        [(local, Some(remote)), (local, None), (any, None), (any6, None)]
            .into_iter()
            // An owner of 0: closed, waiting for stray packets.
            .find_map(|(l, r)| self.0.get(&(protocol, l, r)).copied().filter(|&pid| pid != 0))
    }
}
