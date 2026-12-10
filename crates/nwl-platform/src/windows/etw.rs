//! A real-time ETW session on `Microsoft-Windows-Kernel-Network` that keeps
//! per-process UDP totals (see [`crate::udpetw`]). Needs Administrator.

use crate::udpetw::{self, Totals};
use crate::{Error, Result};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SUCCESS};
use windows_sys::Win32::System::Diagnostics::Etw::*;

/// Sessions are named with this, the owning process id and a number, so
/// two monitors (the service and a test, say) don't stop each other's.
const PREFIX: &str = "NattoWokLimiter-UDP-";
/// Room for a session name or log file name, in UTF-16 units.
const NAME_ROOM: usize = 1024;

/// What the event callback writes and the monitor reads.
#[derive(Default)]
pub struct Shared {
    pub totals: Mutex<Totals>,
    pub events: AtomicU64,
}

pub struct UdpTrace {
    pub(super) shared: Arc<Shared>,
    control: CONTROLTRACE_HANDLE,
    consumer: PROCESSTRACE_HANDLE,
    thread: Option<JoinHandle<()>>,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// `EVENT_TRACE_PROPERTIES` followed by room for the session and log file
/// names, as the API wants it. u64 elements keep it aligned.
fn properties() -> Vec<u64> {
    let head = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
    let mut buf = vec![0u64; (head + 2 * 2 * NAME_ROOM).div_ceil(8)];
    // SAFETY: the buffer is large enough and aligned for the struct; all
    // zeros is a valid value for it.
    let p = unsafe { &mut *(buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) };
    p.Wnode.BufferSize = (buf.len() * 8) as u32;
    p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    p.Wnode.ClientContext = 1; // QueryPerformanceCounter timestamps
    p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    p.FlushTimer = 1; // deliver at least every second
    p.LoggerNameOffset = head as u32;
    p.LogFileNameOffset = (head + 2 * NAME_ROOM) as u32;
    buf
}

fn props_ptr(buf: &mut [u64]) -> *mut EVENT_TRACE_PROPERTIES {
    buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES
}

fn stop(name: &[u16]) {
    let mut props = properties();
    // SAFETY: valid properties buffer and NUL-terminated name.
    unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            name.as_ptr(),
            props_ptr(&mut props),
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

/// Stops sessions of ours whose process is gone (a monitor that didn't exit
/// cleanly; Windows allows only 64 sessions in all), or whose process id
/// is now another program's.
fn stop_stale() {
    const MAX: usize = 64;
    let mut bufs: Vec<Vec<u64>> = (0..MAX).map(|_| properties()).collect();
    let mut ptrs: Vec<*mut EVENT_TRACE_PROPERTIES> = bufs.iter_mut().map(|b| props_ptr(b)).collect();
    let mut count = 0u32;
    // SAFETY: MAX valid properties buffers, each with room for both names.
    if unsafe { QueryAllTracesW(ptrs.as_mut_ptr(), MAX as u32, &mut count) } != ERROR_SUCCESS {
        return;
    }
    let me = std::process::id();
    let my_exe = super::image_path(me);
    for buf in bufs.iter().take(count as usize) {
        // SAFETY: the buffer holds the properties and, at LoggerNameOffset,
        // a NUL-terminated name within it.
        let name = unsafe {
            let p = &*(buf.as_ptr() as *const EVENT_TRACE_PROPERTIES);
            let at = (p.LoggerNameOffset as usize).min(buf.len() * 8 - 2) / 2;
            let units = std::slice::from_raw_parts(buf.as_ptr() as *const u16, buf.len() * 4);
            let len = units[at..].iter().position(|&c| c == 0).unwrap_or(0);
            String::from_utf16_lossy(&units[at..at + len])
        };
        let Some(pid) = name.strip_prefix(PREFIX).and_then(|p| p.split('-').next()?.parse::<u32>().ok())
        else {
            continue;
        };
        let theirs = super::image_path(pid);
        let stale = pid != me
            && (theirs.is_none()
                || theirs.as_deref().map(Path::file_name) != my_exe.as_deref().map(Path::file_name));
        if stale {
            stop(&wide(&name));
        }
    }
}

fn win_error(what: &str, code: u32) -> Error {
    if code == ERROR_ACCESS_DENIED {
        return Error::Other(format!("{what}: needs Administrator"));
    }
    Error::io(what, std::io::Error::from_raw_os_error(code as i32))
}

unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    // SAFETY: ETW passes a valid record for the duration of the call, and
    // UserContext is the `Shared` kept alive by `UdpTrace` until
    // ProcessTrace has returned.
    let (record, shared) = unsafe {
        let record = &*record;
        (record, &*(record.UserContext as *const Shared))
    };
    let id = record.EventHeader.EventDescriptor.Id;
    if record.UserData.is_null() {
        return;
    }
    // SAFETY: UserData holds UserDataLength bytes.
    let data =
        unsafe { std::slice::from_raw_parts(record.UserData as *const u8, record.UserDataLength as usize) };
    let Some(d) = udpetw::parse(id, data) else { return };
    shared.events.fetch_add(1, Ordering::Relaxed);
    let mut totals = shared.totals.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(t) = totals.get_mut(&d.socket) {
        t.add(&d);
        return;
    }
    // A new socket: note its program now, while the process surely exists
    // (once per socket, outside the lock).
    drop(totals);
    let exe: Option<Arc<Path>> = super::image_path(d.socket.pid).map(Arc::from);
    let mut totals = shared.totals.lock().unwrap_or_else(|e| e.into_inner());
    let t = totals.entry(d.socket).or_default();
    if t.exe.is_none() {
        t.exe = exe;
    }
    t.add(&d);
}

impl UdpTrace {
    pub fn start() -> Result<Self> {
        stop_stale();
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = wide(&format!("{PREFIX}{}-{n}", std::process::id()));
        let mut props = properties();
        let mut control = CONTROLTRACE_HANDLE { Value: 0 };
        // SAFETY: valid buffers; the name is NUL-terminated.
        let status = unsafe { StartTraceW(&mut control, name.as_ptr(), props_ptr(&mut props)) };
        if status != ERROR_SUCCESS {
            return Err(win_error("starting the UDP trace", status));
        }
        let mut trace = UdpTrace {
            shared: Arc::new(Shared::default()),
            control,
            consumer: PROCESSTRACE_HANDLE { Value: u64::MAX },
            thread: None,
        };

        // Only the UDP events: the provider's TCP events are far busier.
        let mut filter_ids = vec![0u8; 4 + 2 * udpetw::UDP_EVENTS.len()];
        filter_ids[0] = 1; // FilterIn
        filter_ids[2..4].copy_from_slice(&(udpetw::UDP_EVENTS.len() as u16).to_ne_bytes());
        for (i, id) in udpetw::UDP_EVENTS.iter().enumerate() {
            filter_ids[4 + 2 * i..6 + 2 * i].copy_from_slice(&id.to_ne_bytes());
        }
        let mut filter = EVENT_FILTER_DESCRIPTOR {
            Ptr: filter_ids.as_ptr() as u64,
            Size: filter_ids.len() as u32,
            Type: EVENT_FILTER_TYPE_EVENT_ID,
        };
        // SAFETY: plain data; all zeros is valid.
        let mut params: ENABLE_TRACE_PARAMETERS = unsafe { std::mem::zeroed() };
        params.Version = ENABLE_TRACE_PARAMETERS_VERSION_2;
        params.EnableFilterDesc = &mut filter;
        params.FilterDescCount = 1;
        let provider = GUID::from_u128(udpetw::PROVIDER);
        let enable = |params: *const ENABLE_TRACE_PARAMETERS| {
            // SAFETY: the provider GUID, filter and its id list outlive the call.
            unsafe {
                EnableTraceEx2(
                    control,
                    &provider,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    TRACE_LEVEL_INFORMATION as u8,
                    udpetw::KEYWORDS,
                    0,
                    0,
                    params,
                )
            }
        };
        let mut status = enable(&params);
        if status != ERROR_SUCCESS {
            // Older systems without event id filters: take every event of
            // the keywords; the callback ignores what isn't UDP.
            status = enable(std::ptr::null());
        }
        if status != ERROR_SUCCESS {
            return Err(win_error("enabling the kernel network provider", status));
        }

        // SAFETY: plain data; all zeros is valid.
        let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { std::mem::zeroed() };
        let mut name_mut = name.clone();
        logfile.LoggerName = name_mut.as_mut_ptr();
        logfile.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.Anonymous2.EventRecordCallback = Some(on_event);
        logfile.Context = Arc::as_ptr(&trace.shared) as *mut _;
        // SAFETY: the logfile struct is valid for the call.
        let consumer = unsafe { OpenTraceW(&mut logfile) };
        // INVALID_PROCESSTRACE_HANDLE is all ones in the pointer's width.
        if consumer.Value == u64::MAX || consumer.Value == u64::from(u32::MAX) {
            return Err(Error::io("opening the UDP trace", std::io::Error::last_os_error()));
        }
        trace.consumer = consumer;
        let shared = trace.shared.clone();
        trace.thread = Some(
            std::thread::Builder::new()
                .name("udp-trace".into())
                .spawn(move || {
                    // SAFETY: a valid consumer handle; `shared` (the
                    // callback's context) lives as long as this thread.
                    unsafe { ProcessTrace(&consumer, 1, std::ptr::null(), std::ptr::null()) };
                    drop(shared);
                })
                .map_err(|e| Error::io("starting the UDP trace thread", e))?,
        );
        Ok(trace)
    }

    pub fn shared(&self) -> &Shared {
        &self.shared
    }

    /// Drops the totals of sockets that are forgotten, unless they moved
    /// again since they were last read.
    pub fn forget(&self, sockets: &[udpetw::Forget]) {
        let mut totals = self.shared.totals.lock().unwrap_or_else(|e| e.into_inner());
        for (socket, seen) in sockets {
            if totals.get(socket).is_some_and(|t| (t.sent, t.recv) == *seen) {
                totals.remove(socket);
            }
        }
    }
}

impl Drop for UdpTrace {
    fn drop(&mut self) {
        let mut props = properties();
        // SAFETY: handles from StartTraceW / OpenTraceW. Stopping the
        // session ends ProcessTrace; the thread is joined before `shared`
        // could be freed.
        unsafe {
            ControlTraceW(self.control, std::ptr::null(), props_ptr(&mut props), EVENT_TRACE_CONTROL_STOP);
            if self.consumer.Value != u64::MAX {
                CloseTrace(self.consumer);
            }
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
