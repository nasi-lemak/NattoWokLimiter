//! Holds packets back so that traffic keeps to its limits, in both
//! directions. Used on Windows with the packet driver (`windows/divert.rs`),
//! which hands every packet over and sends on what it gets back.
//!
//! Each limit and direction is a token bucket. Packets under the same limits
//! wait in one queue, first come first served, until every one of those
//! limits has room. Queues take turns, so traffic under fewer limits is not
//! held up by traffic under more. A queue that is too long drops what comes
//! next, which makes TCP senders slow down to the rate.
//!
//! Pure: the clock is an argument, in nanoseconds.

use nwl_core::model::{Direction, Protocol};
use nwl_core::rules::{Action, RuleId, RuleSet};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const SECOND: u64 = 1_000_000_000;
/// What a limit lets through at once, as time at its rate. Also evens out
/// late wake-ups (Windows' timer ticks every 16 ms).
const BURST: f64 = 0.05;
/// ... but at least a few full packets.
const MIN_BURST: f64 = 4.0 * 1500.0;
/// How long a queue may get, as time at the slowest of its limits. Longer,
/// and TCP takes waiting packets for lost ones and sends them again (Windows
/// after 0.3 s at the earliest).
const MAX_WAIT: f64 = 0.2;
/// ... but at least this many bytes, so that slow limits don't lose nearly
/// everything.
const MIN_QUEUE: usize = 16 * 1500;
/// All queues together.
const MAX_QUEUED: usize = 32 << 20;

/// A limit rule in one direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Class {
    pub rule: RuleId,
    pub upload: bool,
}

/// The limits in force, with their rates (bytes per second).
pub fn classes(rules: &RuleSet) -> HashMap<Class, u64> {
    let mut out = HashMap::new();
    for r in rules.enabled() {
        if let Action::Limit { download, upload } = &r.action {
            let rates = [(true, upload), (false, download)];
            out.extend(
                rates
                    .into_iter()
                    .filter_map(|(up, rate)| Some((Class { rule: r.id, upload: up }, rate.as_ref()?.0))),
            );
        }
    }
    out
}

struct Bucket {
    rate: f64,
    /// Bytes that may pass now; below zero after a packet larger than that.
    tokens: f64,
    at: u64,
}

impl Bucket {
    fn burst(rate: f64) -> f64 {
        (rate * BURST).max(MIN_BURST)
    }

    fn refill(&mut self, now: u64) {
        let passed = now.saturating_sub(self.at) as f64 / SECOND as f64;
        self.tokens = (self.tokens + passed * self.rate).min(Self::burst(self.rate));
        self.at = self.at.max(now);
    }

    /// When the next packet may pass.
    fn ready_at(&self) -> u64 {
        if self.tokens > 0.0 {
            return self.at;
        }
        self.at + ((1.0 - self.tokens) / self.rate * SECOND as f64).ceil() as u64
    }
}

struct Queue<P> {
    classes: Vec<Class>,
    packets: VecDeque<(usize, P)>,
    bytes: usize,
}

pub struct Shaper<P> {
    buckets: HashMap<Class, Bucket>,
    queues: Vec<Queue<P>>,
    /// The queue whose turn it is.
    turn: usize,
    queued: usize,
    pub dropped: u64,
    /// Packets that had to queue, and the largest of them.
    pub passed: u64,
    pub largest: usize,
}

impl<P> Default for Shaper<P> {
    fn default() -> Self {
        Self {
            buckets: HashMap::new(),
            queues: Vec::new(),
            turn: 0,
            queued: 0,
            dropped: 0,
            passed: 0,
            largest: 0,
        }
    }
}

impl<P> Shaper<P> {
    /// Changes the limits. Ones that stay keep their state; packets waiting
    /// for one that is gone no longer wait for it.
    pub fn set_classes(&mut self, rates: &HashMap<Class, u64>, now: u64) {
        self.buckets.retain(|c, _| rates.contains_key(c));
        for (class, &rate) in rates {
            let rate = rate.max(1) as f64;
            let b =
                self.buckets.entry(*class).or_insert(Bucket { rate, tokens: Bucket::burst(rate), at: now });
            b.refill(now);
            b.rate = rate;
            b.tokens = b.tokens.min(Bucket::burst(rate));
        }
    }

    /// Whether any of these limits exists.
    pub fn limits(&self, classes: &[Class]) -> bool {
        classes.iter().any(|c| self.buckets.contains_key(c))
    }

    /// Queues a packet that counts towards `classes`, even if it may go
    /// right away, so that packets stay in order. Hands it back if none of
    /// the limits exists. A packet its queue has no room for is dropped.
    pub fn push(&mut self, classes: &[Class], size: usize, packet: P) -> Option<P> {
        let slowest =
            classes.iter().filter_map(|c| self.buckets.get(c)).map(|b| b.rate).fold(f64::INFINITY, f64::min);
        if slowest.is_infinite() {
            return Some(packet);
        }
        let i = match self.queues.iter().position(|q| q.classes == classes) {
            Some(i) => i,
            None => {
                self.queues.push(Queue { classes: classes.to_vec(), packets: VecDeque::new(), bytes: 0 });
                self.queues.len() - 1
            }
        };
        let room = ((slowest * MAX_WAIT) as usize).max(MIN_QUEUE);
        // One packet always fits: some are larger than a slow queue.
        let full = self.queues[i].bytes + size > room && !self.queues[i].packets.is_empty();
        if full || self.queued + size > MAX_QUEUED {
            self.dropped += 1;
            return None;
        }
        let q = &mut self.queues[i];
        q.packets.push_back((size, packet));
        q.bytes += size;
        self.queued += size;
        self.passed += 1;
        self.largest = self.largest.max(size);
        None
    }

    /// The next packet that may go now.
    pub fn pop(&mut self, now: u64) -> Option<P> {
        for step in 0..self.queues.len() {
            let i = (self.turn + step) % self.queues.len();
            if self.queues[i].packets.is_empty() {
                continue;
            }
            let classes = std::mem::take(&mut self.queues[i].classes);
            let ready = self.ready_at(&classes, now) <= now;
            let out = ready.then(|| {
                let q = &mut self.queues[i];
                let (size, packet) = q.packets.pop_front().expect("not empty");
                q.bytes -= size;
                self.queued -= size;
                self.spend(&classes, size);
                packet
            });
            self.queues[i].classes = classes;
            if out.is_some() {
                self.turn = i + 1;
                return out;
            }
        }
        None
    }

    /// When to call [`pop`](Self::pop) again; `None`: nothing is waiting.
    pub fn next_at(&mut self, now: u64) -> Option<u64> {
        self.queues.retain(|q| !q.packets.is_empty());
        let waiting: Vec<Vec<Class>> = self.queues.iter().map(|q| q.classes.clone()).collect();
        waiting.iter().map(|c| self.ready_at(c, now)).min()
    }

    /// Takes everything that waits, in order per queue.
    pub fn drain(&mut self) -> Vec<P> {
        self.queued = 0;
        self.queues.drain(..).flat_map(|q| q.packets.into_iter().map(|(_, p)| p)).collect()
    }

    fn ready_at(&mut self, classes: &[Class], now: u64) -> u64 {
        let mut at = now;
        for c in classes {
            if let Some(b) = self.buckets.get_mut(c) {
                b.refill(now);
                at = at.max(b.ready_at());
            }
        }
        at
    }

    fn spend(&mut self, classes: &[Class], size: usize) {
        for c in classes {
            if let Some(b) = self.buckets.get_mut(c) {
                b.tokens -= size as f64;
            }
        }
    }
}

/// What the headers of an IP packet say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Headers {
    /// The whole packet's length.
    pub len: usize,
    pub protocol: Protocol,
    pub src: SocketAddr,
    pub dst: SocketAddr,
}

/// The length of the IP packet at the start of `data`, which may hold more
/// packets after it.
pub fn packet_len(data: &[u8]) -> Option<usize> {
    let word = |at: usize| Some(usize::from(u16::from_be_bytes([*data.get(at)?, *data.get(at + 1)?])));
    let len = match data.first()? >> 4 {
        4 => word(2)?,
        6 => word(4)? + 40,
        _ => return None,
    };
    (len >= 20 && len <= data.len()).then_some(len)
}

/// Reads a TCP or UDP packet over IPv4 or IPv6 (extension headers skipped).
/// `None`: something else, or a later fragment.
pub fn headers(data: &[u8]) -> Option<Headers> {
    let len = packet_len(data)?;
    let data = &data[..len];
    let (src, dst, mut next, mut at): (IpAddr, IpAddr, u8, usize) = if data[0] >> 4 == 4 {
        if u16::from_be_bytes([data[6], data[7]]) & 0x1fff != 0 {
            return None;
        }
        let ip = |at: usize| Ipv4Addr::from(<[u8; 4]>::try_from(&data[at..at + 4]).expect("4 bytes"));
        (ip(12).into(), ip(16).into(), data[9], usize::from(data[0] & 0x0f) * 4)
    } else {
        let ip = |at: usize| Ipv6Addr::from(<[u8; 16]>::try_from(&data[at..at + 16]).expect("16 bytes"));
        (ip(8).into(), ip(24).into(), data[6], 40)
    };
    if data[0] >> 4 == 6 {
        // Hop-by-hop, routing, destination options; fragment.
        for _ in 0..8 {
            let size = match next {
                0 | 43 | 60 => 8 + usize::from(*data.get(at + 1)?) * 8,
                44 if u16::from_be_bytes([*data.get(at + 2)?, *data.get(at + 3)?]) & 0xfff8 == 0 => 8,
                _ => break,
            };
            next = data[at];
            at += size;
        }
    }
    let protocol = match next {
        6 => Protocol::Tcp,
        17 => Protocol::Udp,
        _ => return None,
    };
    let ports = data.get(at..at + 4)?;
    let port = |i: usize| u16::from_be_bytes([ports[i], ports[i + 1]]);
    Some(Headers { len, protocol, src: SocketAddr::new(src, port(0)), dst: SocketAddr::new(dst, port(2)) })
}

/// Payload of the parts [`split`] makes: fits every network, as IPv6 needs
/// packets of 1280 bytes to pass (40 bytes of IP and up to 60 of TCP header).
const PART: usize = 1180;

/// The sum of `data` as 16-bit words, for [`checksum`].
fn sum(data: &[u8]) -> u32 {
    data.chunks(2).map(|w| u32::from(w[0]) << 8 | w.get(1).map_or(0, |&b| u32::from(b))).sum()
}

fn checksum(mut sum: u32) -> [u8; 2] {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (!(sum as u16)).to_be_bytes()
}

/// Splits a TCP packet larger than networks carry into ones that fit, as a
/// network card would: Windows hands over up to 64 KiB at once, and a short
/// queue would have room for only one of those and drop most of the rest.
/// `None`: small enough already, or not a plain data packet.
pub fn split(packet: &[u8]) -> Option<Vec<Vec<u8>>> {
    const FIN: u8 = 0x01;
    const PSH: u8 = 0x08;
    const ACK: u8 = 0x10;
    const ECE: u8 = 0x40;
    const CWR: u8 = 0x80;
    let len = packet_len(packet)?;
    if len <= 1500 {
        return None;
    }
    let packet = &packet[..len];
    let v4 = packet[0] >> 4 == 4;
    let tcp = if v4 { usize::from(packet[0] & 0x0f) * 4 } else { 40 };
    let protocol = if v4 { packet[9] } else { packet[6] };
    // More fragments, or one of them.
    let fragment = v4 && u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0;
    if protocol != 6 || fragment || tcp < 20 || len < tcp + 20 {
        return None;
    }
    let data = tcp + usize::from(packet[tcp + 12] >> 4) * 4;
    let flags = packet[tcp + 13];
    if data < tcp + 20 || data >= len || flags & !(FIN | PSH | ACK | ECE | CWR) != 0 {
        return None;
    }
    let id = u16::from_be_bytes([packet[4], packet[5]]);
    let seq = u32::from_be_bytes(packet[tcp + 4..tcp + 8].try_into().expect("4 bytes"));
    let addresses = if v4 { sum(&packet[12..20]) } else { sum(&packet[8..40]) };
    let count = (len - data).div_ceil(PART);
    let parts = packet[data..].chunks(PART).enumerate().map(|(i, payload)| {
        let mut part = [&packet[..data], payload].concat();
        let total = part.len();
        if v4 {
            part[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            part[4..6].copy_from_slice(&id.wrapping_add(i as u16).to_be_bytes());
            part[10..12].fill(0);
            let c = checksum(sum(&part[..tcp]));
            part[10..12].copy_from_slice(&c);
        } else {
            part[4..6].copy_from_slice(&((total - 40) as u16).to_be_bytes());
        }
        let at = seq.wrapping_add((i * PART) as u32);
        part[tcp + 4..tcp + 8].copy_from_slice(&at.to_be_bytes());
        if i > 0 {
            part[tcp + 13] &= !CWR;
        }
        if i + 1 < count {
            part[tcp + 13] &= !(FIN | PSH);
        }
        part[tcp + 16..tcp + 18].fill(0);
        let c = checksum(addresses + 6 + (total - tcp) as u32 + sum(&part[tcp..]));
        part[tcp + 16..tcp + 18].copy_from_slice(&c);
        part
    });
    Some(parts.collect())
}

/// The classes among `limits` that count traffic in `direction` (`Both`:
/// traffic inside this computer that is seen once).
pub fn classes_in(limits: &[RuleId], rates: &HashMap<Class, u64>, direction: Direction) -> Vec<Class> {
    let mut out = Vec::new();
    for &rule in limits {
        for upload in [true, false] {
            let wanted = match direction {
                Direction::Out => upload,
                Direction::In => !upload,
                Direction::Both => true,
            };
            let class = Class { rule, upload };
            if wanted && rates.contains_key(&class) {
                out.push(class);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000_000;
    const A: Class = Class { rule: 1, upload: false };
    const B: Class = Class { rule: 2, upload: false };

    /// Offers each flow's packets at its own rate for `secs`, and returns
    /// the bytes per second that got through. A flow: classes, packet size,
    /// packets offered per millisecond.
    fn run(rates: &[(Class, u64)], flows: &[(&[Class], usize, usize)], secs: u64, step: u64) -> Vec<u64> {
        let mut s = Shaper::default();
        s.set_classes(&rates.iter().copied().collect(), 0);
        let mut through = vec![0u64; flows.len()];
        let mut now = 0;
        while now < secs * SECOND {
            now += step;
            while let Some((f, size)) = s.pop(now) {
                through[f] += size as u64;
            }
            for _ in 0..step.div_ceil(MS) {
                for (f, (classes, size, each)) in flows.iter().enumerate() {
                    for _ in 0..*each {
                        if let Some((f, size)) = s.push(classes, *size, (f, *size)) {
                            through[f] += size as u64;
                        }
                    }
                }
            }
            while let Some((f, size)) = s.pop(now) {
                through[f] += size as u64;
            }
        }
        through.iter().map(|b| b / secs).collect()
    }

    fn close(got: u64, want: u64) {
        assert!(got.abs_diff(want) <= want / 25, "{got} instead of {want}");
    }

    #[test]
    fn limits_are_kept() {
        // From a modem to gigabits; also when woken only every 16 ms.
        for (rate, each) in [(20_000, 1), (1_000_000, 4), (125_000_000, 200)] {
            for step in [MS, 16 * MS] {
                close(run(&[(A, rate)], &[(&[A], 1500, each)], 10, step)[0], rate);
            }
        }
        // Packets far larger than the burst (the driver merges some).
        close(run(&[(A, 500_000)], &[(&[A], 60_000, 1)], 20, MS)[0], 500_000);
        // Below the limit nothing is held back.
        assert_eq!(run(&[(A, 10_000_000)], &[(&[A], 1000, 1)], 1, MS), [1_000_000]);
        assert_eq!(run(&[(A, 1000)], &[(&[B], 1000, 1)], 1, MS), [1_000_000], "no such limit");
    }

    #[test]
    fn several_limits_hold_together() {
        // One app limited to 100 KB/s, everything to 1 MB/s: the app gets
        // its rate, the others the rest, not slowed to the app's pace.
        let got = run(&[(A, 100_000), (B, 1_000_000)], &[(&[A, B], 1500, 2), (&[B], 1500, 2)], 20, MS);
        close(got[0], 100_000);
        close(got[0] + got[1], 1_000_000);
        // Equals share.
        let got = run(
            &[(A, 900_000), (B, 900_000), (Class { rule: 3, upload: false }, 1_000_000)],
            &[
                (&[A, Class { rule: 3, upload: false }], 1500, 2),
                (&[B, Class { rule: 3, upload: false }], 1500, 2),
            ],
            20,
            MS,
        );
        close(got[0], 500_000);
        close(got[1], 500_000);
    }

    #[test]
    fn queues_are_short_and_in_order() {
        let mut s = Shaper::default();
        s.set_classes(&HashMap::from([(A, 1_000_000)]), 0);
        for i in 0..1000 {
            assert_eq!(s.push(&[A], 1500, i), None);
        }
        assert_eq!((s.dropped, s.queued), (867, 199_500));
        let mut order: Vec<u32> = std::iter::from_fn(|| s.pop(0)).collect();
        assert!((30..40).contains(&order.len()), "about 50 ms at once: {}", order.len());
        let mut now = 0;
        while let Some(at) = s.next_at(now) {
            assert!(at > now);
            now = at;
            while let Some(p) = s.pop(now) {
                order.push(p);
            }
        }
        assert!(order.is_sorted());
        assert!((100 * MS..250 * MS).contains(&now), "the last one waited {} ms", now / MS);
        assert_eq!((s.queued, s.queues.len()), (0, 0));
    }

    #[test]
    fn limits_can_change_while_packets_wait() {
        let mut s = Shaper::default();
        s.set_classes(&HashMap::from([(A, 1000), (B, 1000)]), 0);
        for (class, packet) in [(A, 0), (B, 1)] {
            for _ in 0..10 {
                assert_eq!(s.push(&[class], 1500, packet), None);
            }
        }
        while s.pop(0).is_some() {}
        // A is gone: its packet goes; B is faster: it goes soon.
        s.set_classes(&HashMap::from([(B, 1_000_000)]), MS);
        let at_once: Vec<u32> = std::iter::from_fn(|| s.pop(MS)).collect();
        assert_eq!(at_once.iter().filter(|&&p| p == 0).count(), 6, "{at_once:?}");
        let at = s.next_at(MS).unwrap();
        assert!(at <= 10 * MS, "{at}");
        assert_eq!(s.pop(at), Some(1));
        assert_eq!(s.push(&[A], 1500, 2), Some(2), "no limit any more");
        assert!(!s.drain().is_empty());
        assert_eq!(s.next_at(at), None);
    }

    #[test]
    fn rules_become_classes() {
        let rules = RuleSet::new(
            serde_json::from_str(
                r#"[{"id":1,"match":{},"action":{"type":"limit","download":"1MB/s"}},
                    {"id":2,"match":{},"action":{"type":"limit","download":"2MB/s","upload":"3MB/s"}},
                    {"id":3,"match":{},"action":{"type":"block"}},
                    {"id":4,"enabled":false,"match":{},"action":{"type":"limit","upload":"3MB/s"}}]"#,
            )
            .unwrap(),
        )
        .unwrap();
        let rates = classes(&rules);
        assert_eq!(rates.len(), 3);
        let up = Class { rule: 2, upload: true };
        assert_eq!(rates[&up], 3_000_000);
        assert_eq!(classes_in(&[1, 2], &rates, Direction::Out), [up]);
        assert_eq!(classes_in(&[1, 2], &rates, Direction::In), [A, B]);
        assert_eq!(classes_in(&[1, 2], &rates, Direction::Both), [A, up, B]);
    }

    #[test]
    fn large_packets_are_split() {
        let payload: Vec<u8> = (0..5000u32).map(|i| (i * 7) as u8).collect();
        // ACK, PSH, FIN and CWR, with a timestamp option; the sequence
        // number wraps.
        let mut tcp =
            vec![0xc3, 0x50, 1, 0xbb, 0xff, 0xff, 0xff, 0, 1, 2, 3, 4, 0x80, 0x99, 1, 0, 0, 0, 0, 0];
        tcp.extend([1, 1, 8, 10, 1, 2, 3, 4, 5, 6, 7, 8]);
        tcp.extend(&payload);
        let mut v4 = vec![0x45, 0, 0, 0, 0xff, 0xff, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 2, 192, 0, 2, 1];
        let total = (v4.len() + tcp.len()) as u16;
        v4[2..4].copy_from_slice(&total.to_be_bytes());
        v4.extend(&tcp);
        let mut v6 = vec![0x60, 0, 0, 0, 0, 0, 6, 64];
        v6[4..6].copy_from_slice(&(tcp.len() as u16).to_be_bytes());
        v6.extend(Ipv6Addr::LOCALHOST.octets());
        v6.extend("2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        v6.extend(&tcp);
        for (packet, ip) in [(&v4, 20), (&v6, 40)] {
            let parts = split(packet).unwrap();
            assert_eq!(parts.len(), 5);
            let (mut seq, mut got) = (0xffff_ff00u32, Vec::<u8>::new());
            for (i, p) in parts.iter().enumerate() {
                let (h, all) = (headers(p).unwrap(), headers(packet).unwrap());
                assert_eq!((h.len, h.src, h.dst), (p.len(), all.src, all.dst));
                assert!(p.len() <= 1280);
                // A right checksum makes everything it covers add up to 0.
                let pseudo = if ip == 20 { sum(&p[12..20]) } else { sum(&p[8..40]) };
                assert_eq!(checksum(pseudo + 6 + (p.len() - ip) as u32 + sum(&p[ip..])), [0, 0]);
                if ip == 20 {
                    assert_eq!(checksum(sum(&p[..20])), [0, 0]);
                    assert_eq!(p[4..6], 0xffffu16.wrapping_add(i as u16).to_be_bytes());
                }
                assert_eq!(p[ip + 4..ip + 8], seq.to_be_bytes());
                let flags = [0x90, 0x10, 0x10, 0x10, 0x19][i];
                assert_eq!(p[ip + 13], flags, "part {i}");
                assert_eq!(p[ip + 20..ip + 32], tcp[20..32], "options");
                seq = seq.wrapping_add((p.len() - ip - 32) as u32);
                got.extend(&p[ip + 32..]);
            }
            assert_eq!(got, payload);
        }
        let mut other = v4.clone();
        other[9] = 17;
        assert_eq!(split(&other), None, "not TCP");
        let mut syn = v4.clone();
        syn[33] |= 2;
        assert_eq!(split(&syn), None);
        let mut fragment = v4.clone();
        fragment[6] = 0x20;
        assert_eq!(split(&fragment), None);
        for d in nwl_core::garble::inputs(&[v4, v6], 6000, 5_000, 0x5b) {
            for p in split(&d).unwrap_or_default() {
                assert!(p.len() <= 1280);
            }
        }
    }

    #[test]
    fn packets_are_read() {
        let mut v4 = vec![0x45, 0, 0, 32, 0, 0, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 2, 192, 0, 2, 1];
        v4.extend([0xc3, 0x50, 1, 0xbb]);
        v4.extend([0; 8]);
        let h = headers(&v4).unwrap();
        assert_eq!((h.len, h.protocol), (32, Protocol::Tcp));
        assert_eq!((h.src, h.dst), ("10.0.0.2:50000".parse().unwrap(), "192.0.2.1:443".parse().unwrap()));
        let mut two = v4.clone();
        two.extend(&v4);
        assert_eq!(headers(&two), Some(h), "the first of several");
        let mut fragment = v4.clone();
        fragment[7] = 5;
        assert_eq!(headers(&fragment), None);

        // IPv6 with a hop-by-hop header before UDP.
        let mut v6 = vec![0x60, 0, 0, 0, 0, 16, 0, 64];
        v6.extend(Ipv6Addr::LOCALHOST.octets());
        v6.extend("2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        v6.extend([17, 0, 0, 0, 0, 0, 0, 0]);
        v6.extend([0, 53, 0xc3, 0x50, 0, 8, 0, 0]);
        let h = headers(&v6).unwrap();
        assert_eq!((h.len, h.protocol), (56, Protocol::Udp));
        assert_eq!((h.src.to_string(), h.dst.to_string()), ("[::1]:53".into(), "[2001:db8::1]:50000".into()));
        for d in nwl_core::garble::inputs(&[v4, v6], 100, 30_000, 0x5a) {
            if let Some(h) = headers(&d) {
                assert!(h.len <= d.len());
            }
        }
    }
}
