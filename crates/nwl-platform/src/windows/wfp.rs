//! Installs the filters of a [`Plan`](crate::winplan::Plan) with the Windows
//! Filtering Platform, from user mode (no driver). Needs Administrator.
//!
//! * **Rules** go into a persistent sublayer of our own in one transaction:
//!   connections see either the old set or the new one. They outlive the
//!   daemon until it clears them (so a restart leaves no gap); the next start
//!   replaces whatever an earlier run left.
//! * **Holding new programs** is done by a separate *dynamic* session, whose
//!   filters Windows removes when the daemon ends, however it ends: nobody
//!   would be there to ask.
//!
//! Windows checks open connections again when filters change, so a block also
//! stops connections and UDP flows that were open before it.

use crate::winplan::{device_name, device_path, Filter, Loopback};
use crate::{Error, Result};
use ipnet::IpNet;
use nwl_core::model::{ConnKey, Protocol};
use std::any::Any;
use std::collections::{BTreeSet, HashMap};
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    LocalFree, ERROR_ACCESS_DENIED, ERROR_SUCCESS, FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, HANDLE,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

/// Everything we install belongs to this provider and sublayer.
const PROVIDER: GUID = GUID::from_u128(0x5c1b3f0e_7a52_4d1c_9b1e_6f2d8a4e4e57);
const SUBLAYER: GUID = GUID::from_u128(0x0f6d2c7b_31c4_4b0a_8d9f_93c57a1e4e57);

/// Rules weigh more than the filters that hold new programs, so a rule
/// decides first. Within each, the first filter weighs the most.
const RULES_TOP: u64 = 1 << 40;
const HOLD_TOP: u64 = 1 << 32;

/// Who counts as signed in: the token group of interactive logons. The
/// access bit is the one WFP checks for.
const SIGNED_IN: &str = "O:SYG:SYD:(A;;CCRC;;;IU)";

const NAME: &str = "NattoWokLimiter";
/// Attempts of held programs remembered until the monitor takes them.
const MAX_ATTEMPTS: usize = 256;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn check(what: &str, code: u32) -> Result<()> {
    match code {
        ERROR_SUCCESS => Ok(()),
        ERROR_ACCESS_DENIED => Err(Error::Other(format!("{what}: needs Administrator"))),
        code => Err(Error::io(what, std::io::Error::from_raw_os_error(code as i32))),
    }
}

/// An open filter engine session.
struct Engine(HANDLE);

// SAFETY: the handle may be used from any thread.
unsafe impl Send for Engine {}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: a handle from FwpmEngineOpen0, closed once. An open
        // transaction is aborted; a dynamic session's objects are removed.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

impl Engine {
    fn open(dynamic: bool) -> Result<Self> {
        let mut name = wide(NAME);
        // SAFETY: plain data; all zeros is valid.
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.displayData.name = name.as_mut_ptr();
        session.txnWaitTimeoutInMSec = 10_000;
        if dynamic {
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        }
        let mut handle: HANDLE = null_mut();
        // SAFETY: `session` and `name` outlive the call.
        let code = unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut handle) };
        check("opening the Windows Filtering Platform", code)?;
        Ok(Engine(handle))
    }

    /// Runs `work` in a transaction: all of it takes effect, or nothing.
    fn transaction<T>(&self, work: impl FnOnce() -> Result<T>) -> Result<T> {
        // SAFETY: a valid engine handle (also below).
        check("starting a filter update", unsafe { FwpmTransactionBegin0(self.0, 0) })?;
        let done = work().and_then(|v| {
            check("committing the filters", unsafe { FwpmTransactionCommit0(self.0) })?;
            Ok(v)
        });
        if done.is_err() {
            unsafe { FwpmTransactionAbort0(self.0) };
        }
        done
    }

    /// Our provider and sublayer, which outlive the session and a reboot.
    fn add_sublayer(&self) -> Result<()> {
        let mut name = wide(NAME);
        let mut key = PROVIDER;
        // SAFETY: plain data; all zeros is valid. Pointers outlive the calls.
        unsafe {
            let mut provider: FWPM_PROVIDER0 = std::mem::zeroed();
            provider.providerKey = PROVIDER;
            provider.displayData.name = name.as_mut_ptr();
            provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
            let code = FwpmProviderAdd0(self.0, &provider, null_mut());
            if code != FWP_E_ALREADY_EXISTS as u32 {
                check("adding the filter provider", code)?;
            }
            let mut sublayer: FWPM_SUBLAYER0 = std::mem::zeroed();
            sublayer.subLayerKey = SUBLAYER;
            sublayer.displayData.name = name.as_mut_ptr();
            sublayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
            sublayer.providerKey = &mut key;
            sublayer.weight = 0x8000;
            let code = FwpmSubLayerAdd0(self.0, &sublayer, null_mut());
            if code != FWP_E_ALREADY_EXISTS as u32 {
                check("adding the filter sublayer", code)?;
            }
        }
        Ok(())
    }

    /// The ids of our persistent filters, whoever installed them.
    fn ours(&self) -> Result<Vec<u64>> {
        const PAGE: u32 = 512;
        let mut out = Vec::new();
        let mut handle: HANDLE = null_mut();
        // SAFETY: valid handles; each page is freed after it is read, and
        // holds `n` valid pointers.
        unsafe {
            check("listing filters", FwpmFilterCreateEnumHandle0(self.0, null(), &mut handle))?;
            let result = loop {
                let mut page: *mut *mut FWPM_FILTER0 = null_mut();
                let mut n = 0;
                if let Err(e) =
                    check("listing filters", FwpmFilterEnum0(self.0, handle, PAGE, &mut page, &mut n))
                {
                    break Err(e);
                }
                if n > 0 {
                    for &f in std::slice::from_raw_parts(page, n as usize) {
                        let f = &*f;
                        let mine = !f.providerKey.is_null() && same(&*f.providerKey, &PROVIDER);
                        if mine && f.flags & FWPM_FILTER_FLAG_PERSISTENT != 0 {
                            out.push(f.filterId);
                        }
                    }
                }
                if !page.is_null() {
                    FwpmFreeMemory0((&mut page as *mut *mut *mut FWPM_FILTER0).cast());
                }
                if n < PAGE {
                    break Ok(());
                }
            };
            FwpmFilterDestroyEnumHandle0(self.0, handle);
            result?;
        }
        Ok(out)
    }

    fn delete(&self, ids: &[u64]) -> Result<()> {
        for &id in ids {
            // SAFETY: a valid engine handle.
            let code = unsafe { FwpmFilterDeleteById0(self.0, id) };
            if code != FWP_E_FILTER_NOT_FOUND as u32 {
                check("removing a filter", code)?;
            }
        }
        Ok(())
    }

    fn exists(&self, id: u64) -> bool {
        let mut filter: *mut FWPM_FILTER0 = null_mut();
        // SAFETY: valid handle and out-pointer; the filter is freed.
        unsafe {
            let code = FwpmFilterGetById0(self.0, id, &mut filter);
            if !filter.is_null() {
                FwpmFreeMemory0((&mut filter as *mut *mut FWPM_FILTER0).cast());
            }
            code == ERROR_SUCCESS
        }
    }

    /// Adds one filter. `apps`: the filter's programs as WFP names them.
    fn add(&self, f: &Filter, apps: &[Arc<[u8]>], weight: u64, persistent: bool) -> Result<u64> {
        let mut name = wide(&f.name);
        let mut description = wide(NAME);
        let mut provider = PROVIDER;
        let mut weight = weight;
        let mut c = Conditions::default();
        for app in apps {
            c.app(app);
        }
        for &p in &f.protocols {
            c.push(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_MATCH_EQUAL,
                FWP_UINT8,
                FWP_CONDITION_VALUE0_0 { uint8: p },
            );
        }
        for net in &f.remote {
            c.network(net);
        }
        for r in &f.remote_ports {
            c.ports(FWPM_CONDITION_IP_REMOTE_PORT, r.start, r.end);
        }
        for r in &f.local_ports {
            c.ports(FWPM_CONDITION_IP_LOCAL_PORT, r.start, r.end);
        }
        let loopback = FWP_CONDITION_VALUE0_0 { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK };
        match f.loopback {
            Loopback::Except => c.push(FWPM_CONDITION_FLAGS, FWP_MATCH_FLAGS_NONE_SET, FWP_UINT32, loopback),
            Loopback::Only => c.push(FWPM_CONDITION_FLAGS, FWP_MATCH_FLAGS_ALL_SET, FWP_UINT32, loopback),
            Loopback::Included => {}
        }
        if f.signed_in_only {
            c.descriptor(SIGNED_IN)?;
        }
        // SAFETY: plain data; all zeros is valid.
        let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
        filter.displayData.name = name.as_mut_ptr();
        filter.displayData.description = description.as_mut_ptr();
        filter.flags = if persistent { FWPM_FILTER_FLAG_PERSISTENT } else { FWPM_FILTER_FLAG_NONE };
        filter.providerKey = &mut provider;
        filter.layerKey = match (f.outbound, f.v6) {
            (true, false) => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            (true, true) => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            (false, false) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            (false, true) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        };
        filter.subLayerKey = SUBLAYER;
        filter.weight.r#type = FWP_UINT64;
        filter.weight.Anonymous.uint64 = &mut weight;
        filter.numFilterConditions = c.list.len() as u32;
        filter.filterCondition = c.list.as_mut_ptr();
        filter.action.r#type = if f.permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK };
        let mut id = 0;
        // SAFETY: every pointer in `filter` is to a local or into `c`,
        // which outlive the call.
        let code = unsafe { FwpmFilterAdd0(self.0, &filter, null_mut(), &mut id) };
        check(&format!("adding the filter \"{}\"", f.name), code)?;
        Ok(id)
    }
}

fn same(a: &GUID, b: &GUID) -> bool {
    (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
}

/// Filter conditions and what they point to.
#[derive(Default)]
struct Conditions {
    list: Vec<FWPM_FILTER_CONDITION0>,
    /// Keeps the values where they are until the filter is added.
    kept: Vec<Rc<dyn Any>>,
}

impl Conditions {
    fn push(&mut self, field: GUID, how: FWP_MATCH_TYPE, kind: FWP_DATA_TYPE, value: FWP_CONDITION_VALUE0_0) {
        self.list.push(FWPM_FILTER_CONDITION0 {
            fieldKey: field,
            matchType: how,
            conditionValue: FWP_CONDITION_VALUE0 { r#type: kind, Anonymous: value },
        });
    }

    /// Keeps `value`; Windows only reads through the pointer.
    fn keep<T: 'static>(&mut self, value: T) -> *mut T {
        let value = Rc::new(value);
        let ptr = Rc::as_ptr(&value).cast_mut();
        self.kept.push(value);
        ptr
    }

    /// Keeps `bytes` and a blob that points to them.
    fn blob(&mut self, bytes: Arc<[u8]>) -> *mut FWP_BYTE_BLOB {
        let blob = FWP_BYTE_BLOB { size: bytes.len() as u32, data: bytes.as_ptr().cast_mut() };
        self.keep(bytes);
        self.keep(blob)
    }

    fn app(&mut self, id: &Arc<[u8]>) {
        let blob = self.blob(id.clone());
        self.push(
            FWPM_CONDITION_ALE_APP_ID,
            FWP_MATCH_EQUAL,
            FWP_BYTE_BLOB_TYPE,
            FWP_CONDITION_VALUE0_0 { byteBlob: blob },
        );
    }

    fn network(&mut self, net: &IpNet) {
        match net {
            IpNet::V4(n) => {
                let v = self.keep(FWP_V4_ADDR_AND_MASK {
                    addr: u32::from(n.network()),
                    mask: u32::from(n.netmask()),
                });
                let value = FWP_CONDITION_VALUE0_0 { v4AddrMask: v };
                self.push(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, FWP_V4_ADDR_MASK, value);
            }
            IpNet::V6(n) => {
                let v = self
                    .keep(FWP_V6_ADDR_AND_MASK { addr: n.network().octets(), prefixLength: n.prefix_len() });
                let value = FWP_CONDITION_VALUE0_0 { v6AddrMask: v };
                self.push(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, FWP_V6_ADDR_MASK, value);
            }
        }
    }

    fn ports(&mut self, field: GUID, start: u16, end: u16) {
        if start == end {
            return self.push(field, FWP_MATCH_EQUAL, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: start });
        }
        let port = |p: u16| FWP_VALUE0 { r#type: FWP_UINT16, Anonymous: FWP_VALUE0_0 { uint16: p } };
        let range = self.keep(FWP_RANGE0 { valueLow: port(start), valueHigh: port(end) });
        let value = FWP_CONDITION_VALUE0_0 { rangeValue: range };
        self.push(field, FWP_MATCH_RANGE, FWP_RANGE_TYPE, value);
    }

    /// Users a security descriptor grants access to.
    fn descriptor(&mut self, sddl: &str) -> Result<()> {
        let text = wide(sddl);
        let mut sd: *mut c_void = null_mut();
        let mut size = 0;
        // SAFETY: valid pointers; the descriptor is self-relative, `size`
        // bytes long, copied and freed.
        let bytes: Arc<[u8]> = unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                &mut size,
            ) == 0
            {
                return Err(Error::io("reading a security descriptor", std::io::Error::last_os_error()));
            }
            let bytes = std::slice::from_raw_parts(sd as *const u8, size as usize).into();
            LocalFree(sd);
            bytes
        };
        let sd = self.blob(bytes);
        self.push(
            FWPM_CONDITION_ALE_USER_ID,
            FWP_MATCH_EQUAL,
            FWP_SECURITY_DESCRIPTOR_TYPE,
            FWP_CONDITION_VALUE0_0 { sd },
        );
        Ok(())
    }
}

/// The device a drive letter stands for (`\Device\HarddiskVolume3`).
fn device_of(letter: char) -> Option<String> {
    let name = wide(&format!("{letter}:"));
    let mut buf = [0u16; 1024];
    // SAFETY: a NUL-terminated name and a buffer of the length given.
    let n = unsafe { QueryDosDeviceW(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    let end = buf.iter().take(n as usize).position(|&c| c == 0)?;
    (end > 0).then(|| String::from_utf16_lossy(&buf[..end]))
}

/// A program as WFP names it: its path on the device, in lower case.
fn app_id(path: &str) -> Option<(Arc<[u8]>, bool)> {
    let bytes = |s: &str| -> Arc<[u8]> { wide(s).into_iter().flat_map(u16::to_ne_bytes).collect() };
    if !path.contains(['\\', '/']) {
        return Some((bytes(path), true)); // the kernel: "System"
    }
    let name = wide(path);
    let mut blob: *mut FWP_BYTE_BLOB = null_mut();
    // SAFETY: valid pointers; the blob is copied and freed.
    unsafe {
        if FwpmGetAppIdFromFileName0(name.as_ptr(), &mut blob) == ERROR_SUCCESS && !blob.is_null() {
            let id = std::slice::from_raw_parts((*blob).data, (*blob).size as usize).into();
            FwpmFreeMemory0((&mut blob as *mut *mut FWP_BYTE_BLOB).cast());
            return Some((id, true));
        }
    }
    if let Some(name) = device_name(path) {
        return Some((bytes(&name), true));
    }
    // No such file (yet): what its name will be.
    let mut chars = path.chars();
    let (letter, colon) = (chars.next()?, chars.next()?);
    if !letter.is_ascii_alphabetic() || colon != ':' {
        return None;
    }
    // (Drives are looked at again when one appears, see `Wfp::moved`.)
    let rest = chars.as_str().replace('/', "\\");
    Some((bytes(&format!("{}{rest}", device_of(letter)?).to_lowercase()), false))
}

/// The file a WFP program name stands for, spelled as on disk.
fn app_path(id: &[u8]) -> Option<PathBuf> {
    let units: Vec<u16> = id.as_chunks::<2>().0.iter().map(|b| u16::from_ne_bytes(*b)).collect();
    let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    let name = String::from_utf16(&units[..end]).ok()?;
    let on_drive = ('A'..='Z').find_map(|letter| {
        let device = device_of(letter)?.to_lowercase();
        let rest = name.to_lowercase().strip_prefix(&device).filter(|r| r.starts_with('\\'))?.to_string();
        let path = PathBuf::from(format!("{letter}:{rest}"));
        // The name is in lower case; the file system knows the real one.
        let real = std::fs::canonicalize(&path).ok();
        let real = real.as_ref().and_then(|p| p.to_str()?.strip_prefix(r"\\?\").map(PathBuf::from));
        Some(real.unwrap_or(path))
    });
    // On a network share, or a volume without a drive letter.
    on_drive.or_else(|| device_path(&name).map(PathBuf::from))
}

/// Which device each drive letter stands for.
fn drives() -> Vec<Option<String>> {
    ('A'..='Z').map(device_of).collect()
}

/// A held program tried to use the network.
#[derive(Debug, Clone, PartialEq)]
pub struct Attempt {
    pub exe: PathBuf,
    pub key: ConnKey,
}

/// Attempts since they were last taken, by program (as WFP names it).
static ATTEMPTS: Mutex<Vec<(Vec<u8>, ConnKey)>> = Mutex::new(Vec::new());

/// The attempts of held programs since the last call.
pub fn take_attempts() -> Vec<Attempt> {
    let raw = std::mem::take(&mut *ATTEMPTS.lock().unwrap_or_else(|e| e.into_inner()));
    raw.into_iter().filter_map(|(id, key)| Some(Attempt { exe: app_path(&id)?, key })).collect()
}

/// Called by Windows for each connection a filter stops.
unsafe extern "system" fn on_drop(context: *mut c_void, event: *const FWPM_NET_EVENT1) {
    // SAFETY: Windows passes a valid event; `context` is the id list owned
    // by `Holder`, which unsubscribes before it is freed.
    let (event, ids) = unsafe { (&*event, &*(context as *const Mutex<Vec<u64>>)) };
    let h = &event.header;
    let needed = FWPM_NET_EVENT_FLAG_APP_ID_SET
        | FWPM_NET_EVENT_FLAG_IP_VERSION_SET
        | FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET;
    if event.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP || h.flags & needed != needed {
        return;
    }
    // SAFETY: the union member that goes with the type and IP version; the
    // app id is `size` bytes long.
    let (filter, app, local, remote) = unsafe {
        let drop = event.Anonymous.classifyDrop;
        if drop.is_null() || h.appId.data.is_null() {
            return;
        }
        let ip = |v4: u32, v6: [u8; 16]| {
            if h.ipVersion == FWP_IP_VERSION_V6 {
                IpAddr::V6(Ipv6Addr::from(v6))
            } else {
                IpAddr::V4(Ipv4Addr::from(v4))
            }
        };
        (
            (*drop).filterId,
            std::slice::from_raw_parts(h.appId.data, h.appId.size as usize),
            ip(h.Anonymous1.localAddrV4, h.Anonymous1.localAddrV6.byteArray16),
            ip(h.Anonymous2.remoteAddrV4, h.Anonymous2.remoteAddrV6.byteArray16),
        )
    };
    if !ids.lock().unwrap_or_else(|e| e.into_inner()).contains(&filter) {
        return;
    }
    let key = ConnKey {
        protocol: if h.ipProtocol == 17 { Protocol::Udp } else { Protocol::Tcp },
        local: SocketAddr::new(local, h.localPort),
        remote: Some(SocketAddr::new(remote, h.remotePort)),
        cookie: 0,
    };
    let mut attempts = ATTEMPTS.lock().unwrap_or_else(|e| e.into_inner());
    // One per program is enough to ask about it.
    if attempts.len() < MAX_ATTEMPTS && !attempts.iter().any(|(id, _)| id == app) {
        attempts.push((app.to_vec(), key));
    }
}

/// The dynamic session that holds new programs, and its listener.
struct Holder {
    /// Declared before `engine`: filters go when the session closes.
    ids: Box<Mutex<Vec<u64>>>,
    events: HANDLE,
    engine: Engine,
}

// SAFETY: the handles may be used from any thread.
unsafe impl Send for Holder {}

impl Holder {
    fn start() -> Result<Self> {
        let engine = Engine::open(true)?;
        let on = FWP_VALUE0 { r#type: FWP_UINT32, Anonymous: FWP_VALUE0_0 { uint32: 1 } };
        // SAFETY: valid pointers for the calls; the context lives until the
        // subscription ends (see Drop).
        unsafe {
            // Not allowed from within a dynamic session.
            check(
                "turning on reports of stopped connections",
                FwpmEngineSetOption0(Engine::open(false)?.0, FWPM_ENGINE_COLLECT_NET_EVENTS, &on),
            )?;
            let ids: Box<Mutex<Vec<u64>>> = Box::default();
            let subscription: FWPM_NET_EVENT_SUBSCRIPTION0 = std::mem::zeroed();
            let mut events: HANDLE = null_mut();
            check(
                "listening for stopped connections",
                FwpmNetEventSubscribe0(
                    engine.0,
                    &subscription,
                    Some(on_drop),
                    (&*ids as *const Mutex<Vec<u64>>).cast(),
                    &mut events,
                ),
            )?;
            Ok(Holder { ids, events, engine })
        }
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        // SAFETY: a subscription of this engine. Waits for running callbacks,
        // so `ids` isn't used afterwards.
        unsafe { FwpmNetEventUnsubscribe0(self.engine.0, self.events) };
    }
}

/// What an update couldn't express.
#[derive(Debug, Default, PartialEq)]
pub struct Skipped {
    /// Programs of filters that couldn't be named to WFP, with the rule.
    pub programs: Vec<(Option<nwl_core::rules::RuleId>, String)>,
}

/// The filters in force.
pub struct Wfp {
    engine: Engine,
    holder: Option<Holder>,
    /// The persistent filters installed last.
    ids: Vec<u64>,
    /// WFP names of programs that exist.
    names: HashMap<String, Arc<[u8]>>,
    /// Programs whose file isn't there, or that have no name; at most
    /// [`MAX_MISSING`].
    missing: BTreeSet<String>,
    drives: Vec<Option<String>>,
}

/// Programs whose files are looked for again.
const MAX_MISSING: usize = 1000;

impl Wfp {
    pub fn open() -> Result<Self> {
        Ok(Wfp {
            engine: Engine::open(false)?,
            holder: None,
            ids: Vec::new(),
            names: HashMap::new(),
            missing: BTreeSet::new(),
            drives: drives(),
        })
    }

    /// Whether programs are named differently than when they were looked up:
    /// a drive came, went or changed, or a missing file is there now. If so,
    /// the filters must be set again.
    pub fn moved(&mut self) -> bool {
        let drives = drives();
        let changed = drives != self.drives;
        if !changed && !self.missing.iter().any(|p| app_id(p).is_some_and(|(_, exists)| exists)) {
            return false;
        }
        self.drives = drives;
        self.names.clear();
        self.missing.clear();
        true
    }

    /// The filter's programs as WFP names them; `None` if it had programs
    /// but none can be named (without any it would match every program).
    fn programs(&mut self, f: &Filter, skipped: &mut Skipped) -> Option<Vec<Arc<[u8]>>> {
        if self.names.len() > 4 * crate::winplan::MAX_HOLD_PROGRAMS {
            self.names.clear();
        }
        let mut out = Vec::new();
        for p in &f.programs {
            if let Some(id) = self.names.get(p) {
                out.push(id.clone());
                continue;
            }
            let id = app_id(p);
            if !matches!(id, Some((_, true))) && self.missing.len() < MAX_MISSING {
                self.missing.insert(p.clone());
            }
            match id {
                Some((id, exists)) => {
                    if exists {
                        self.names.insert(p.clone(), id.clone());
                    }
                    out.push(id);
                }
                None => {
                    let entry = (f.rule, p.clone());
                    if !f.permit && !skipped.programs.contains(&entry) {
                        skipped.programs.push(entry);
                    }
                }
            }
        }
        (f.programs.is_empty() || !out.is_empty()).then_some(out)
    }

    fn resolve<'a>(
        &mut self,
        filters: impl Iterator<Item = &'a Filter>,
        skipped: &mut Skipped,
    ) -> Vec<(&'a Filter, Vec<Arc<[u8]>>)> {
        filters.filter_map(|f| self.programs(f, skipped).map(|apps| (f, apps))).collect()
    }

    /// Replaces the rules' filters, all at once.
    pub fn set_rules<'a>(&mut self, filters: impl Iterator<Item = &'a Filter>) -> Result<Skipped> {
        let mut skipped = Skipped::default();
        let list = self.resolve(filters, &mut skipped);
        let engine = &self.engine;
        self.ids = engine.transaction(|| {
            engine.add_sublayer()?;
            // Also what an earlier run (or an earlier crash) left.
            engine.delete(&engine.ours()?)?;
            list.iter()
                .enumerate()
                .map(|(i, (f, apps))| engine.add(f, apps, RULES_TOP - i as u64, true))
                .collect()
        })?;
        Ok(skipped)
    }

    /// Replaces the filters that hold new programs; none: stops holding.
    pub fn set_hold<'a>(&mut self, filters: impl Iterator<Item = &'a Filter>) -> Result<()> {
        let list = self.resolve(filters, &mut Skipped::default());
        if list.is_empty() {
            self.holder = None;
            return Ok(());
        }
        if self.holder.is_none() {
            self.holder = Some(Holder::start()?);
        }
        let holder = self.holder.as_ref().expect("just started");
        let engine = &holder.engine;
        let old = holder.ids.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let ids: Vec<u64> = engine.transaction(|| {
            engine.add_sublayer()?;
            engine.delete(&old)?;
            list.iter()
                .enumerate()
                .map(|(i, (f, apps))| engine.add(f, apps, HOLD_TOP - i as u64, false))
                .collect()
        })?;
        *holder.ids.lock().unwrap_or_else(|e| e.into_inner()) = ids;
        Ok(())
    }

    /// Stops holding new programs.
    pub fn release(&mut self) {
        self.holder = None;
    }

    /// Whether every filter installed is still there.
    pub fn intact(&self) -> bool {
        self.ids.iter().all(|&id| self.engine.exists(id))
            && self.holder.as_ref().is_none_or(|h| {
                h.ids.lock().unwrap_or_else(|e| e.into_inner()).iter().all(|&id| h.engine.exists(id))
            })
    }

    /// Removes everything, whoever installed it.
    pub fn clear(&mut self) -> Result<()> {
        self.holder = None;
        self.ids.clear();
        let engine = &self.engine;
        engine.transaction(|| engine.delete(&engine.ours()?))?;
        // In use by another session (a running daemon that holds new
        // programs) or never added: both fine.
        // SAFETY: valid handle and keys.
        unsafe {
            FwpmSubLayerDeleteByKey0(engine.0, &SUBLAYER);
            FwpmProviderDeleteByKey0(engine.0, &PROVIDER);
        }
        Ok(())
    }

    /// Our persistent filters, for tests.
    #[doc(hidden)]
    pub fn installed(&self) -> Result<Vec<u64>> {
        self.engine.ours()
    }

    /// Removes one filter as another program could, for tests.
    #[doc(hidden)]
    pub fn sabotage(id: u64) -> Result<()> {
        Engine::open(false)?.delete(&[id])
    }
}
