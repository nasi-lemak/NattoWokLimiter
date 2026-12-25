//! Per-connection TCP byte counts on Windows, from the same
//! `Microsoft-Windows-Kernel-Network` ETW provider as [`crate::udpetw`].
//!
//! TCP extended statistics (EStats) are exact, but only for connections that
//! are open when a sample is taken, and only from then on. The trace also
//! sees connections that open and close between samples, and the first bytes
//! of the others. Data that had to be sent again counts in EStats but not in
//! the trace, and the trace loses events when too much happens at once, so
//! for an open connection the larger of the two readings is the better one.
//! EStats end before the connection does, so a reading never falls below the
//! last one: a lower one would look like a new connection and count twice.
//!
//! Pure and platform-independent; the session is in `windows/etw.rs`.

use nwl_core::model::{ConnKey, Protocol};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

/// TCP data sent / received over IPv4 (10, 11) and IPv6 (26, 27).
pub const TCP_EVENTS: [u16; 4] = [10, 11, 26, 27];

/// How long a connection that is no longer open is remembered while quiet.
pub const CLOSED_RETAIN_MS: u64 = 60_000;
/// Connections counted at once, open or just closed. Past it, new ones are
/// left to EStats.
pub const MAX_FLOWS: usize = 100_000;

/// A process's connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Flow {
    pub pid: u32,
    pub local: SocketAddr,
    pub remote: SocketAddr,
}

impl Flow {
    /// The key the socket tables give the same connection.
    pub fn key(&self) -> ConnKey {
        ConnKey {
            protocol: Protocol::Tcp,
            local: self.local,
            remote: Some(self.remote),
            cookie: u64::from(self.pid),
        }
    }

    pub fn of(key: &ConnKey) -> Option<Flow> {
        Some(Flow { pid: key.cookie as u32, local: key.local, remote: key.remote? })
    }
}

/// Reads a TCP data event: `PID, size, daddr, saddr, dport, sport`, where
/// for TCP the "source" is this computer's end in both directions (checked
/// by the Windows CI test). Returns the flow, whether it was sent, and the
/// payload bytes.
pub fn parse(id: u16, data: &[u8]) -> Option<(Flow, bool, u32)> {
    let (sent, v6) = match id {
        10 => (true, false),
        11 => (false, false),
        26 => (true, true),
        27 => (false, true),
        _ => return None,
    };
    let len = if v6 { 16 } else { 4 };
    if data.len() < 8 + 2 * len + 4 {
        return None;
    }
    let field = |at: usize| u32::from_le_bytes(data[at..at + 4].try_into().expect("4 bytes"));
    let ip = |at: usize| -> IpAddr {
        if v6 {
            IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&data[at..at + 16]).expect("16 bytes")))
        } else {
            IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&data[at..at + 4]).expect("4 bytes")))
        }
    };
    let port = |at: usize| u16::from_be_bytes([data[at], data[at + 1]]);
    let ports = 8 + 2 * len;
    let flow = Flow {
        pid: field(0),
        local: SocketAddr::new(ip(8 + len), port(ports + 2)),
        remote: SocketAddr::new(ip(8), port(ports)),
    };
    Some((flow, sent, field(4)))
}

/// Running totals of one connection since the trace started.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Tally {
    pub sent: u64,
    pub recv: u64,
    /// The program that owned it when it was first seen.
    pub exe: Option<Arc<Path>>,
}

pub type Totals = HashMap<Flow, Tally>;

/// A connection that moved bytes and isn't open any more.
#[derive(Clone, Debug, PartialEq)]
pub struct Gone {
    pub flow: Flow,
    pub sent: u64,
    pub recv: u64,
    pub exe: Option<Arc<Path>>,
}

struct Seen {
    /// The trace's totals.
    traced: (u64, u64),
    /// The reading handed out.
    given: (u64, u64),
    changed_ms: u64,
}

fn larger(a: (u64, u64), b: (u64, u64)) -> (u64, u64) {
    (a.0.max(b.0), a.1.max(b.1))
}

/// What was reported of each connection.
#[derive(Default)]
pub struct Book {
    seen: HashMap<Flow, Seen>,
}

impl Book {
    /// The reading for an open connection: the largest of EStats, the trace
    /// and the last reading, in each direction.
    pub fn open(
        &mut self,
        totals: &Totals,
        key: &ConnKey,
        estats: Option<(u64, u64)>,
        mono_ms: u64,
    ) -> Option<(u64, u64)> {
        let Some(flow) = Flow::of(key) else { return estats };
        let traced = totals.get(&flow).map(|t| (t.sent, t.recv));
        let now = match (estats, traced) {
            (Some(e), Some(t)) => larger(e, t),
            (e, t) => e.or(t)?,
        };
        let new = Seen { traced: (0, 0), given: (0, 0), changed_ms: mono_ms };
        let seen = self.seen.entry(flow).or_insert(new);
        // Without a trace a lower reading is another connection with the
        // same addresses. The trace's totals go on over both.
        let given = if traced.is_some() { larger(now, seen.given) } else { now };
        let traced = traced.unwrap_or(seen.traced);
        if (seen.traced, seen.given) != (traced, given) {
            *seen = Seen { traced, given, changed_ms: mono_ms };
        }
        Some(given)
    }

    /// Connections that moved bytes since they were last reported but
    /// aren't in `open`; and ones to forget, with the totals they had.
    #[allow(clippy::type_complexity)]
    pub fn gone(
        &mut self,
        totals: &Totals,
        open: &HashSet<ConnKey>,
        mono_ms: u64,
    ) -> (Vec<Gone>, Vec<(Flow, (u64, u64))>) {
        let mut gone = Vec::new();
        for (flow, t) in totals {
            let total = (t.sent, t.recv);
            let seen = self.seen.get(flow);
            if seen.is_some_and(|s| s.traced == total) || open.contains(&flow.key()) {
                continue;
            }
            let given = seen.map_or(total, |s| larger(total, s.given));
            self.seen.insert(*flow, Seen { traced: total, given, changed_ms: mono_ms });
            gone.push(Gone { flow: *flow, sent: given.0, recv: given.1, exe: t.exe.clone() });
        }
        gone.sort_by_key(|g| (g.flow.pid, g.flow.local, g.flow.remote));
        let mut forget = Vec::new();
        self.seen.retain(|flow, s| {
            let keep = mono_ms.saturating_sub(s.changed_ms) <= CLOSED_RETAIN_MS || open.contains(&flow.key());
            if !keep {
                forget.push((*flow, s.traced));
            }
            keep
        });
        (gone, forget)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(pid: u32, size: u32, remote: [u8; 4], local: [u8; 4], rport: u16, lport: u16) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend(pid.to_le_bytes());
        v.extend(size.to_le_bytes());
        v.extend(remote);
        v.extend(local);
        v.extend(rport.to_be_bytes());
        v.extend(lport.to_be_bytes());
        v.extend([0u8; 16]);
        v
    }

    fn flow(pid: u32, local: &str, remote: &str) -> Flow {
        Flow { pid, local: local.parse().unwrap(), remote: remote.parse().unwrap() }
    }

    #[test]
    fn tcp_events_are_read() {
        let e = event(77, 1400, [1, 2, 3, 4], [10, 0, 0, 2], 443, 50000);
        let f = flow(77, "10.0.0.2:50000", "1.2.3.4:443");
        assert_eq!(parse(10, &e), Some((f, true, 1400)));
        assert_eq!(parse(11, &e), Some((f, false, 1400)));
        assert_eq!(Flow::of(&f.key()), Some(f));
        let mut v6 = vec![0u8; 8 + 32 + 4];
        v6[0] = 9;
        v6[4] = 100;
        v6[23] = 1; // ::1, remote
        v6[39] = 2; // ::2, local
        v6[40..44].copy_from_slice(&[0, 80, 0xc3, 0x50]);
        assert_eq!(parse(27, &v6), Some((flow(9, "[::2]:50000", "[::1]:80"), false, 100)));
        assert_eq!(parse(26, &e), None, "too short");
        assert_eq!(parse(42, &e), None, "not TCP");
        for (i, d) in nwl_core::garble::inputs(&[e, v6], 64, 10_000, 0x7c).iter().enumerate() {
            parse(TCP_EVENTS[i % 4], d);
        }
    }

    #[test]
    fn the_better_reading_wins_and_short_connections_count() {
        let f = flow(5, "10.0.0.2:50000", "1.2.3.4:443");
        let brief = flow(6, "10.0.0.2:50001", "1.2.3.4:443");
        let mut totals = Totals::new();
        let mut book = Book::default();
        // Nothing traced: EStats, or no reading.
        assert_eq!(book.open(&totals, &f.key(), Some((5, 6)), 0), Some((5, 6)));
        assert_eq!(book.open(&totals, &f.key(), None, 0), None);
        totals.insert(f, Tally { sent: 100, recv: 50, exe: None });
        assert_eq!(book.open(&totals, &f.key(), Some((20, 80)), 0), Some((100, 80)));
        // EStats end with the connection: the reading doesn't fall.
        assert_eq!(book.open(&totals, &f.key(), None, 0), Some((100, 80)));

        // One that came and went between samples is reported once.
        totals.insert(brief, Tally { sent: 7, recv: 8, exe: None });
        let open = HashSet::from([f.key()]);
        let (gone, forget) = book.gone(&totals, &open, 1000);
        assert_eq!(gone, [Gone { flow: brief, sent: 7, recv: 8, exe: None }]);
        assert!(forget.is_empty());
        assert!(book.gone(&totals, &open, 2000).0.is_empty());

        // Closed after moving more: its whole count, under the same key.
        totals.get_mut(&f).unwrap().sent = 130;
        let (gone, _) = book.gone(&totals, &HashSet::new(), 3000);
        assert_eq!((gone.len(), gone[0].sent, gone[0].recv), (1, 130, 80));
        // Closed without moving more: nothing new.
        assert!(book.gone(&totals, &HashSet::new(), 4000).0.is_empty());

        // Quiet for long: forgotten, unless it is open.
        let late = 3000 + CLOSED_RETAIN_MS + 1;
        let (_, forget) = book.gone(&totals, &HashSet::from([brief.key()]), late);
        assert_eq!(forget, [(f, (130, 50))]);
    }

    #[test]
    fn a_trace_behind_estats_counts_nothing_twice() {
        use nwl_core::accounting::Accountant;
        use nwl_core::model::{Connection, ProcessInfo, Snapshot};
        let f = flow(5, "10.0.0.2:50000", "1.2.3.4:443");
        let (mut book, mut totals, mut accounts) =
            (Book::default(), Totals::new(), Accountant::new(10, 60_000));
        let mut count = |ms: u64, bytes: Option<(u64, u64)>| {
            let mut snap = Snapshot { mono_ms: ms, ..Default::default() };
            let exe = Some("/a".into());
            snap.processes.insert(5, ProcessInfo { pid: 5, name: "a".into(), exe, uid: None });
            snap.connections.extend(bytes.map(|(sent, recv)| Connection {
                key: f.key(),
                state: None,
                pid: Some(5),
                uid: None,
                bytes_sent: Some(sent),
                bytes_recv: Some(recv),
                rtt_us: None,
                closed: false,
            }));
            accounts.ingest(&snap).iter().map(|d| d.up).sum::<u64>()
        };
        count(0, None);
        let open = |book: &mut Book, totals: &Totals, e| book.open(totals, &f.key(), e, 0);
        // The trace hasn't delivered anything yet.
        let mut up = count(1000, open(&mut book, &totals, Some((1000, 0))));
        // Two bytes were sent twice; then the connection is closing.
        totals.insert(f, Tally { sent: 998, recv: 0, exe: None });
        up += count(2000, open(&mut book, &totals, None));
        totals.get_mut(&f).unwrap().sent = 999;
        let gone = book.gone(&totals, &HashSet::new(), 3000).0;
        up += count(3000, Some((gone[0].sent, gone[0].recv)));
        assert_eq!(up, 1000);
        // Without a trace, a lower reading is a new connection's.
        let none = Totals::new();
        let other = flow(6, "10.0.0.2:50000", "1.2.3.4:443").key();
        assert_eq!(book.open(&none, &other, Some((50, 0)), 0), Some((50, 0)));
        assert_eq!(book.open(&none, &other, Some((10, 0)), 0), Some((10, 0)));
    }
}
