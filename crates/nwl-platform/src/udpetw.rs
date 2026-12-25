//! Per-process UDP byte counts on Windows, from the
//! `Microsoft-Windows-Kernel-Network` ETW provider.
//!
//! Windows' socket tables say which process owns a UDP port but not how many
//! bytes went through it. The kernel network provider logs every datagram a
//! process sends or receives, with the owning process id and the local port.
//! This module holds the parts that don't need Windows: reading those events
//! and turning running totals into the cumulative per-socket counters a
//! [`Snapshot`](nwl_core::model::Snapshot) carries. The trace session itself
//! is in `windows/etw.rs`.
//!
//! What is counted: UDP payload bytes (no IP or UDP headers), per process
//! and local port. Sockets of one process on the same port (IPv4 and IPv6,
//! or several addresses) share one counter, given to one of their rows.

use nwl_core::model::{ConnKey, Protocol};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

/// `Microsoft-Windows-Kernel-Network`.
pub const PROVIDER: u128 = 0x7dd42a49_5329_4832_8dfd_43d979153a88;
/// Its keywords for IPv4 and IPv6 traffic.
pub const KEYWORDS: u64 = 0x10 | 0x20;
/// UDP sent / received over IPv4 (42, 43) and IPv6 (58, 59).
pub const UDP_EVENTS: [u16; 4] = [42, 43, 58, 59];

/// How long a socket that is no longer open is remembered while quiet.
pub const CLOSED_RETAIN_MS: u64 = 60_000;
/// Sockets counted at once, open or just closed.
pub const MAX_SOCKETS: usize = 100_000;

/// A process's UDP port.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Socket {
    pub pid: u32,
    pub port: u16,
}

/// One datagram, as the provider logged it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Datagram {
    pub socket: Socket,
    pub sent: bool,
    pub bytes: u32,
}

/// Reads a UDP event. The payload is `PID, size, daddr, saddr, dport,
/// sport`, describing the datagram: for a send the local port is `sport`,
/// for a receive it is `dport` (checked on Windows: loopback traffic in the
/// CI test). Ports are in network byte order. The pid is the socket's
/// owner (receives are often logged on another process's thread, so the
/// event header's pid is not used).
pub fn parse(id: u16, data: &[u8]) -> Option<Datagram> {
    let (sent, addr_len) = match id {
        42 => (true, 4),
        43 => (false, 4),
        58 => (true, 16),
        59 => (false, 16),
        _ => return None,
    };
    let dport = 8 + 2 * addr_len;
    let local = if sent { dport + 2 } else { dport };
    let field = |at: usize| u32::from_le_bytes(data[at..at + 4].try_into().expect("4 bytes"));
    if data.len() < dport + 4 {
        return None;
    }
    let port = u16::from_be_bytes([data[local], data[local + 1]]);
    Some(Datagram { socket: Socket { pid: field(0), port }, sent, bytes: field(4) })
}

/// Running totals for one socket since the trace started.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Tally {
    pub sent: u64,
    pub recv: u64,
    /// The program that owned the socket when it was first seen, so a
    /// process that is already gone can still be named.
    pub exe: Option<Arc<Path>>,
}

impl Tally {
    pub fn add(&mut self, d: &Datagram) {
        let n = u64::from(d.bytes);
        if d.sent {
            self.sent = self.sent.saturating_add(n);
        } else {
            self.recv = self.recv.saturating_add(n);
        }
    }

    fn counts(&self) -> (u64, u64) {
        (self.sent, self.recv)
    }
}

pub type Totals = HashMap<Socket, Tally>;
/// A socket to forget, with the totals it had when last read.
pub type Forget = (Socket, (u64, u64));

/// A socket that moved bytes but is not open now: reported once more.
#[derive(Clone, Debug, PartialEq)]
pub struct Gone {
    pub socket: Socket,
    pub key: ConnKey,
    pub sent: u64,
    pub recv: u64,
    pub exe: Option<Arc<Path>>,
}

struct Known {
    /// The row the counter was last given to.
    key: ConnKey,
    /// The totals when the counter moved to that row: the row counts from
    /// there, so a new row for the same port doesn't count old bytes again.
    base: (u64, u64),
    /// The totals last reported.
    reported: (u64, u64),
    changed_ms: u64,
}

impl Known {
    fn value(&self, total: (u64, u64)) -> (u64, u64) {
        (total.0.saturating_sub(self.base.0), total.1.saturating_sub(self.base.1))
    }
}

/// Hands the running totals out to snapshot rows.
#[derive(Default)]
pub struct Book {
    known: HashMap<Socket, Known>,
}

impl Book {
    /// Counters for the open UDP sockets in `rows` (key and owning pid),
    /// one per row. Rows sharing a socket: one gets the counter (the one
    /// that had it before, if it is still open), the others zero.
    pub fn open(&mut self, totals: &Totals, rows: &[(ConnKey, u32)], mono_ms: u64) -> Vec<(u64, u64)> {
        let mut out = vec![(0, 0); rows.len()];
        let mut groups: HashMap<Socket, Vec<usize>> = HashMap::new();
        for (i, (key, pid)) in rows.iter().enumerate() {
            groups.entry(Socket { pid: *pid, port: key.local.port() }).or_default().push(i);
        }
        for (socket, members) in groups {
            let total = totals.get(&socket).map(Tally::counts).unwrap_or_default();
            let claimant = match self.known.get(&socket) {
                Some(k) => members.iter().copied().find(|&i| rows[i].0 == k.key).unwrap_or(members[0]),
                None => members[0],
            };
            let key = &rows[claimant].0;
            let known = self.known.entry(socket).or_insert_with(|| Known {
                key: key.clone(),
                base: (0, 0),
                reported: (0, 0),
                changed_ms: mono_ms,
            });
            if known.key != *key {
                // A new row for this port: it counts from the last report.
                known.base = known.reported;
                known.key = key.clone();
            }
            if known.reported != total {
                known.reported = total;
                known.changed_ms = mono_ms;
            }
            out[claimant] = known.value(total);
        }
        out
    }

    /// Sockets that moved bytes since they were last reported but are not
    /// in `open`: closed since the last sample, or too short-lived to be
    /// seen open at all. Also forgets quiet ones; returns those so the
    /// caller can drop their totals (if they didn't move meanwhile).
    pub fn gone(
        &mut self,
        totals: &Totals,
        open: &HashSet<Socket>,
        mono_ms: u64,
    ) -> (Vec<Gone>, Vec<Forget>) {
        let mut gone = Vec::new();
        for (socket, tally) in totals {
            if open.contains(socket) {
                continue;
            }
            let total = tally.counts();
            let known = self.known.entry(*socket).or_insert_with(|| Known {
                key: ConnKey {
                    protocol: Protocol::Udp,
                    local: SocketAddr::from(([0, 0, 0, 0], socket.port)),
                    remote: None,
                    cookie: u64::from(socket.pid),
                },
                base: (0, 0),
                reported: (0, 0),
                changed_ms: mono_ms,
            });
            if known.reported == total {
                continue;
            }
            known.reported = total;
            known.changed_ms = mono_ms;
            let (sent, recv) = known.value(total);
            gone.push(Gone { socket: *socket, key: known.key.clone(), sent, recv, exe: tally.exe.clone() });
        }
        gone.sort_by_key(|g| g.socket);

        let mut forget = Vec::new();
        self.known.retain(|socket, k| {
            let keep = open.contains(socket) || mono_ms.saturating_sub(k.changed_ms) <= CLOSED_RETAIN_MS;
            if !keep {
                forget.push((*socket, k.reported));
            }
            keep
        });
        forget.sort();
        (gone, forget)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A datagram from `src` to `dst`, as the provider lays it out.
    fn event(pid: u32, size: u32, dst: [u8; 4], src: [u8; 4], dport: u16, sport: u16) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend(pid.to_le_bytes());
        v.extend(size.to_le_bytes());
        v.extend(dst);
        v.extend(src);
        v.extend(dport.to_be_bytes());
        v.extend(sport.to_be_bytes());
        v.extend(7u32.to_le_bytes()); // connid / seqnum follow; ignored
        v
    }

    #[test]
    fn udp_events_are_read() {
        let sent = event(1234, 512, [1, 1, 1, 1], [10, 0, 0, 2], 53, 50000);
        assert_eq!(
            parse(42, &sent),
            Some(Datagram { socket: Socket { pid: 1234, port: 50000 }, sent: true, bytes: 512 })
        );
        // A receive: the datagram's destination port is ours.
        let received = event(1234, 80, [10, 0, 0, 2], [1, 1, 1, 1], 50000, 53);
        assert_eq!(
            parse(43, &received),
            Some(Datagram { socket: Socket { pid: 1234, port: 50000 }, sent: false, bytes: 80 })
        );
        // IPv6: 16-byte addresses.
        let mut v6 = Vec::new();
        v6.extend(9u32.to_le_bytes());
        v6.extend(1200u32.to_le_bytes());
        v6.extend([0u8; 32]);
        v6.extend(61000u16.to_be_bytes()); // to us
        v6.extend(443u16.to_be_bytes());
        assert_eq!(
            parse(59, &v6),
            Some(Datagram { socket: Socket { pid: 9, port: 61000 }, sent: false, bytes: 1200 })
        );
        // TCP events and short payloads are not read.
        assert_eq!(parse(10, &sent), None);
        assert_eq!(parse(42, &sent[..19]), None);
        assert_eq!(parse(58, &sent), None);
    }

    fn key(local: &str, pid: u32) -> ConnKey {
        ConnKey { protocol: Protocol::Udp, local: local.parse().unwrap(), remote: None, cookie: pid as u64 }
    }

    fn tally(totals: &mut Totals, pid: u32, port: u16, sent: u64, recv: u64) {
        let t = totals.entry(Socket { pid, port }).or_default();
        t.sent += sent;
        t.recv += recv;
    }

    #[test]
    fn open_sockets_get_their_counts_once() {
        let mut book = Book::default();
        let mut totals = Totals::new();
        let a = key("0.0.0.0:5353", 10);
        let b = key("[::]:5353", 10); // same process and port: shares the counter
        let c = key("0.0.0.0:6000", 11);
        let rows = vec![(a.clone(), 10), (b.clone(), 10), (c.clone(), 11)];

        assert_eq!(book.open(&totals, &rows, 0), vec![(0, 0); 3]);
        tally(&mut totals, 10, 5353, 100, 200);
        assert_eq!(book.open(&totals, &rows, 1000), vec![(100, 200), (0, 0), (0, 0)]);
        // The row that had the counter keeps it whatever the order.
        let swapped = vec![(b.clone(), 10), (a.clone(), 10), (c.clone(), 11)];
        tally(&mut totals, 10, 5353, 1, 0);
        assert_eq!(book.open(&totals, &swapped, 2000), vec![(0, 0), (101, 200), (0, 0)]);

        // The port's socket is replaced by another: the new row counts on
        // from the last report, never from zero again.
        let d = key("10.0.0.2:5353", 10);
        tally(&mut totals, 10, 5353, 5, 5);
        assert_eq!(book.open(&totals, &[(d.clone(), 10)], 3000), vec![(5, 5)]);
        tally(&mut totals, 10, 5353, 1, 0);
        assert_eq!(book.open(&totals, &[(d, 10)], 4000), vec![(6, 5)]);
    }

    #[test]
    fn closed_and_unseen_sockets_are_reported_then_forgotten() {
        let mut book = Book::default();
        let mut totals = Totals::new();
        let a = key("0.0.0.0:7000", 20);
        tally(&mut totals, 20, 7000, 300, 0);
        assert_eq!(book.open(&totals, &[(a.clone(), 20)], 0), vec![(300, 0)]);

        // Closed after sending more; a never-seen socket came and went.
        tally(&mut totals, 20, 7000, 50, 0);
        tally(&mut totals, 21, 7100, 64, 128);
        let (gone, forget) = book.gone(&totals, &HashSet::new(), 1000);
        assert_eq!(forget, vec![]);
        assert_eq!(gone.len(), 2);
        assert_eq!((gone[0].key.clone(), gone[0].sent), (a, 350), "the row it had, counting on");
        assert_eq!(gone[1].key, key("0.0.0.0:7100", 21));
        assert_eq!((gone[1].sent, gone[1].recv), (64, 128));

        // Reported once: nothing new, nothing again.
        assert_eq!(book.gone(&totals, &HashSet::new(), 2000).0, vec![]);
        // Quiet for long enough: forgotten, with the totals to drop.
        let (gone, forget) = book.gone(&totals, &HashSet::new(), 2000 + CLOSED_RETAIN_MS);
        assert_eq!(gone, vec![]);
        assert_eq!(
            forget,
            vec![(Socket { pid: 20, port: 7000 }, (350, 0)), (Socket { pid: 21, port: 7100 }, (64, 128))]
        );

        // Open sockets are never reported as gone or forgotten.
        let open = HashSet::from([Socket { pid: 20, port: 7000 }]);
        let mut book = Book::default();
        let (gone, forget) = book.gone(&totals, &open, 0);
        assert_eq!(gone.len(), 1);
        assert_eq!(gone[0].socket.pid, 21);
        assert!(book.gone(&totals, &open, CLOSED_RETAIN_MS * 2).1.iter().all(|f| f.0.pid == 21));
        assert!(forget.is_empty());
    }

    /// Damaged and random records of every id: no panic.
    #[test]
    fn hostile_records_are_survived() {
        let valid = vec![event(1, 2, [1, 1, 1, 1], [2, 2, 2, 2], 3, 4), [0u8; 44].to_vec()];
        for (i, d) in nwl_core::garble::inputs(&valid, 64, 20_000, 0xe7).iter().enumerate() {
            let id = [42, 43, 58, 59, 0, 44][i % 6];
            if let Some(dg) = parse(id, d) {
                assert!(d.len() >= if id < 58 { 20 } else { 44 });
                assert_eq!(dg.sent, id % 2 == 0);
            }
        }
    }
}
