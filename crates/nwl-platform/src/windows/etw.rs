//! Real-time ETW sessions: one on `Microsoft-Windows-Kernel-Network` that
//! keeps per-process UDP and per-connection TCP totals (see
//! [`crate::udpetw`], [`crate::tcpetw`]), one on the DNS client that names
//! addresses (see [`crate::dnsetw`]). Need Administrator.

use crate::{dnsetw, tcpetw, udpetw};
use crate::{Error, Result};
use nwl_core::dns::Answer;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SUCCESS};
use windows_sys::Win32::System::Diagnostics::Etw::*;

/// Sessions are named with this, what they are for, the owning process id
/// and a number, so two monitors (the service and a test, say) don't stop
/// each other's.
const PREFIX: &str = "NattoWokLimiter-";
/// Room for a session name or log file name, in UTF-16 units.
const NAME_ROOM: usize = 1024;

/// Takes the events of a session, on its thread.
trait Sink: Send + Sync + 'static {
    /// `data`: the event's payload.
    fn event(&self, id: u16, data: &[u8]);
    /// The session is over: nothing more will come. Somebody else may have
    /// stopped it.
    fn ended(&self);
}

/// A provider and the events wanted from it.
struct Source<'a> {
    provider: u128,
    events: &'a [u16],
    /// 0: all.
    keywords: u64,
    /// Only accounts allowed to log to sessions may write to it. Not for
    /// what programs log themselves, as themselves.
    secure: bool,
}

/// A running trace; stopped when dropped.
struct Session<S: Sink> {
    sink: Arc<S>,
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
                      // Up to 8 MiB of events between deliveries: busy TCP transfers log one
                      // per send and receive.
    p.BufferSize = 64;
    p.MinimumBuffers = 16;
    p.MaximumBuffers = 128;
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
        let Some(pid) = name.strip_prefix(PREFIX).and_then(|p| p.split('-').nth(1)?.parse::<u32>().ok())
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

unsafe extern "system" fn on_event<S: Sink>(record: *mut EVENT_RECORD) {
    // SAFETY: ETW passes a valid record for the duration of the call, and
    // UserContext is the sink kept alive by `Session` until ProcessTrace
    // has returned.
    let (record, sink) = unsafe {
        let record = &*record;
        (record, &*(record.UserContext as *const S))
    };
    if record.UserData.is_null() {
        return;
    }
    // SAFETY: UserData holds UserDataLength bytes.
    let data =
        unsafe { std::slice::from_raw_parts(record.UserData as *const u8, record.UserDataLength as usize) };
    sink.event(record.EventHeader.EventDescriptor.Id, data);
}

impl<S: Sink> Session<S> {
    fn start(what: &str, sink: S, source: &Source<'_>) -> Result<Self> {
        stop_stale();
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = wide(&format!("{PREFIX}{what}-{}-{n}", std::process::id()));
        let mut props = properties();
        if source.secure {
            // SAFETY: a valid properties buffer.
            unsafe { (*props_ptr(&mut props)).LogFileMode |= EVENT_TRACE_SECURE_MODE };
        }
        let mut control = CONTROLTRACE_HANDLE { Value: 0 };
        // SAFETY: valid buffers; the name is NUL-terminated.
        let status = unsafe { StartTraceW(&mut control, name.as_ptr(), props_ptr(&mut props)) };
        if status != ERROR_SUCCESS {
            return Err(win_error(&format!("starting the {what} trace"), status));
        }
        let mut trace = Session {
            sink: Arc::new(sink),
            control,
            consumer: PROCESSTRACE_HANDLE { Value: u64::MAX },
            thread: None,
        };

        // Only the events wanted: the providers log many others.
        let mut filter_ids = vec![0u8; 4 + 2 * source.events.len()];
        filter_ids[0] = 1; // FilterIn
        filter_ids[2..4].copy_from_slice(&(source.events.len() as u16).to_ne_bytes());
        for (i, id) in source.events.iter().enumerate() {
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
        let provider = GUID::from_u128(source.provider);
        let enable = |params: *const ENABLE_TRACE_PARAMETERS| {
            // SAFETY: the provider GUID, filter and its id list outlive the call.
            unsafe {
                EnableTraceEx2(
                    control,
                    &provider,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    TRACE_LEVEL_INFORMATION as u8,
                    source.keywords,
                    0,
                    0,
                    params,
                )
            }
        };
        let mut status = enable(&params);
        if status != ERROR_SUCCESS {
            // Older systems without event id filters: take every event; the
            // sink ignores the others.
            status = enable(std::ptr::null());
        }
        if status != ERROR_SUCCESS {
            return Err(win_error(&format!("enabling the {what} provider"), status));
        }

        // SAFETY: plain data; all zeros is valid.
        let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { std::mem::zeroed() };
        let mut name_mut = name.clone();
        logfile.LoggerName = name_mut.as_mut_ptr();
        logfile.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.Anonymous2.EventRecordCallback = Some(on_event::<S>);
        logfile.Context = Arc::as_ptr(&trace.sink) as *mut _;
        // SAFETY: the logfile struct is valid for the call.
        let consumer = unsafe { OpenTraceW(&mut logfile) };
        // INVALID_PROCESSTRACE_HANDLE is all ones in the pointer's width.
        if consumer.Value == u64::MAX || consumer.Value == u64::from(u32::MAX) {
            return Err(Error::io(format!("opening the {what} trace"), std::io::Error::last_os_error()));
        }
        trace.consumer = consumer;
        let sink = trace.sink.clone();
        trace.thread = Some(
            std::thread::Builder::new()
                .name(format!("{what}-trace"))
                .spawn(move || {
                    // SAFETY: a valid consumer handle; `sink` (the callback's
                    // context) lives as long as this thread.
                    unsafe { ProcessTrace(&consumer, 1, std::ptr::null(), std::ptr::null()) };
                    sink.ended();
                })
                .map_err(|e| Error::io(format!("starting the {what} trace thread"), e))?,
        );
        Ok(trace)
    }

    /// How many events Windows had to drop because we were too slow.
    fn lost(&self) -> u64 {
        let mut props = properties();
        // SAFETY: a valid session handle and properties buffer.
        unsafe {
            let p = props_ptr(&mut props);
            let status = ControlTraceW(self.control, std::ptr::null(), p, EVENT_TRACE_CONTROL_QUERY);
            if status != ERROR_SUCCESS {
                return 0;
            }
            u64::from((*p).EventsLost) + u64::from((*p).RealTimeBuffersLost)
        }
    }
}

#[cfg(test)]
impl<S: Sink> Session<S> {
    fn interrupt(&self) {
        let mut props = properties();
        // SAFETY: a valid session handle and properties buffer.
        unsafe {
            ControlTraceW(self.control, std::ptr::null(), props_ptr(&mut props), EVENT_TRACE_CONTROL_STOP);
        }
    }
}

impl<S: Sink> Drop for Session<S> {
    fn drop(&mut self) {
        let mut props = properties();
        // SAFETY: handles from StartTraceW / OpenTraceW. Stopping the
        // session ends ProcessTrace; the thread is joined before `sink`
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

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// What the network trace writes and the monitor reads.
#[derive(Default)]
pub struct Traffic {
    pub udp: Mutex<udpetw::Totals>,
    pub tcp: Mutex<tcpetw::Totals>,
    pub events: AtomicU64,
    pub ended: AtomicBool,
}

/// The program of a process, noted while it surely exists.
fn program(pid: u32) -> Option<Arc<Path>> {
    super::image_path(pid).map(Arc::from)
}

impl Sink for Traffic {
    fn event(&self, id: u16, data: &[u8]) {
        if let Some((flow, sent, bytes)) = tcpetw::parse(id, data) {
            self.events.fetch_add(1, Ordering::Relaxed);
            let mut totals = locked(&self.tcp);
            if !totals.contains_key(&flow) {
                // A new connection: its program is looked up once, outside
                // the lock.
                if totals.len() >= tcpetw::MAX_FLOWS {
                    return;
                }
                drop(totals);
                let exe = program(flow.pid);
                totals = locked(&self.tcp);
                totals.insert(flow, tcpetw::Tally { exe, ..Default::default() });
            }
            let Some(t) = totals.get_mut(&flow) else { return };
            let side = if sent { &mut t.sent } else { &mut t.recv };
            *side = side.saturating_add(u64::from(bytes));
        } else if let Some(d) = udpetw::parse(id, data) {
            self.events.fetch_add(1, Ordering::Relaxed);
            let mut totals = locked(&self.udp);
            if !totals.contains_key(&d.socket) {
                if totals.len() >= udpetw::MAX_SOCKETS {
                    return;
                }
                drop(totals);
                let exe = program(d.socket.pid);
                totals = locked(&self.udp);
                totals.entry(d.socket).or_default().exe = exe;
            }
            if let Some(t) = totals.get_mut(&d.socket) {
                t.add(&d);
            }
        }
    }

    fn ended(&self) {
        self.ended.store(true, Ordering::SeqCst);
    }
}

/// Counts what processes send and receive.
pub struct TrafficTrace(Session<Traffic>);

impl TrafficTrace {
    pub fn start() -> Result<Self> {
        let events = [udpetw::UDP_EVENTS, tcpetw::TCP_EVENTS].concat();
        // The kernel logs these; no program may make them up.
        let (provider, keywords) = (udpetw::PROVIDER, udpetw::KEYWORDS);
        let source = Source { provider, events: &events, keywords, secure: true };
        Ok(Self(Session::start("traffic", Traffic::default(), &source)?))
    }

    pub fn shared(&self) -> &Arc<Traffic> {
        &self.0.sink
    }

    pub fn udp(&self) -> udpetw::Totals {
        locked(&self.0.sink.udp).clone()
    }

    pub fn tcp(&self) -> tcpetw::Totals {
        locked(&self.0.sink.tcp).clone()
    }

    pub fn lost(&self) -> u64 {
        self.0.lost()
    }

    /// Stops the session as somebody else could, for tests.
    #[cfg(test)]
    pub fn interrupt(&self) {
        self.0.interrupt();
    }

    /// Whether it stopped by itself (somebody else stopped it).
    pub fn ended(&self) -> bool {
        self.0.sink.ended.load(Ordering::SeqCst)
    }

    /// Drops the totals of sockets that are forgotten, unless they moved
    /// again since they were last read.
    pub fn forget(&self, sockets: &[udpetw::Forget], flows: &[(tcpetw::Flow, (u64, u64))]) {
        let mut totals = locked(&self.0.sink.udp);
        for (socket, seen) in sockets {
            if totals.get(socket).is_some_and(|t| (t.sent, t.recv) == *seen) {
                totals.remove(socket);
            }
        }
        drop(totals);
        let mut totals = locked(&self.0.sink.tcp);
        for (flow, seen) in flows {
            if totals.get(flow).is_some_and(|t| (t.sent, t.recv) == *seen) {
                totals.remove(flow);
            }
        }
    }
}

/// `None` once the session is over, which ends the reader.
struct Lookups(Mutex<Option<mpsc::SyncSender<Vec<Answer>>>>);

impl Sink for Lookups {
    fn event(&self, id: u16, data: &[u8]) {
        if id != dnsetw::COMPLETED {
            return;
        }
        if let Some(answers) = dnsetw::parse(data).filter(|a| !a.is_empty()) {
            // Full: the reader is stuck; a name less is better than waiting.
            if let Some(to) = &*locked(&self.0) {
                let _ = to.try_send(answers);
            }
        }
    }

    fn ended(&self) {
        locked(&self.0).take();
    }
}

/// Lookups through Windows' resolver, as programs make them. The programs
/// themselves report them, so a program can also make them up: good enough
/// to show names and to block, not to make an exception to a block.
pub struct DnsWatcher {
    _session: Session<Lookups>,
    answers: mpsc::Receiver<Vec<Answer>>,
}

impl DnsWatcher {
    pub fn open() -> Result<Self> {
        let (tx, answers) = mpsc::sync_channel(4096);
        let (provider, events) = (dnsetw::PROVIDER, &[dnsetw::COMPLETED][..]);
        let source = Source { provider, events, keywords: 0, secure: false };
        Ok(Self { _session: Session::start("dns", Lookups(Mutex::new(Some(tx))), &source)?, answers })
    }

    /// The answers of the next lookup; `None` once the trace has ended.
    pub fn next(&self) -> Option<Vec<Answer>> {
        self.answers.recv().ok()
    }

    /// Stops the session as somebody else could, for tests.
    #[cfg(test)]
    pub fn interrupt(&self) {
        self._session.interrupt();
    }

    /// Like [`next`](Self::next), waiting at most `for_`.
    pub fn next_within(&self, for_: std::time::Duration) -> Option<Vec<Answer>> {
        self.answers.recv_timeout(for_).ok()
    }
}
