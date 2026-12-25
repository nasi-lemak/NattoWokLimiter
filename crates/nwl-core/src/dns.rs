//! Domain names for remote addresses, learned from DNS answers.
//!
//! The daemon watches DNS responses (where the platform allows) and keeps
//! which names resolved to which addresses, for as long as the answer is
//! valid. That names connections by the domain the app actually looked up
//! (`api.example.com`, not a CDN's reverse-DNS name), and lets rules match
//! domains: a rule for `example.com` applies to the addresses `example.com`
//! and its subdomains currently resolve to.
//!
//! Encrypted DNS (DNS over HTTPS or TLS, used by some browsers) can't be
//! seen; addresses only learned that way are named by the site a program asks
//! for when it connects ([`crate::tls`]), if at all.
//!
//! An answer is believed only if it matches a query this machine sent
//! ([`QueryTracker`]): same server, client port, transaction id and
//! question. Otherwise anyone who can send a packet to the machine could
//! decide which addresses a domain rule covers.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Answers are kept at least this long (seconds), so short TTLs still name
/// the connections they lead to...
const MIN_TTL: u32 = 300;
/// ...and at most this long.
const MAX_TTL: u32 = 6 * 3600;
const MAX_ENTRIES: usize = 50_000;
/// Names kept per address (shared hosting can put many on one address).
const MAX_NAMES_PER_IP: usize = 32;
/// CNAME chain length followed in one answer.
const MAX_CHAIN: usize = 16;

/// A domain in a rule: `example.com` matches it and every subdomain;
/// patterns with `*` are globs (`ads*.example.net`). Case is ignored.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DomainPattern(pub String);

impl DomainPattern {
    pub fn is_glob(&self) -> bool {
        self.0.contains('*')
    }

    pub fn matches(&self, name: &str) -> bool {
        let pattern = self.0.trim().trim_end_matches('.').to_ascii_lowercase();
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        if self.is_glob() {
            glob(&pattern, &name)
        } else {
            name == pattern || name.ends_with(&format!(".{pattern}"))
        }
    }

    /// A plausible domain: letters, digits, `-`, `.`, `*`, `_`.
    pub fn is_valid(&self) -> bool {
        let p = self.0.trim();
        !p.is_empty()
            && p.len() <= 253
            && !p.starts_with('.')
            && p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '*' | '_'))
    }
}

impl fmt::Display for DomainPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The host in what someone typed or pasted (`example.com`, a whole web
/// address, `example.com:8080`) and its port, if that is there.
pub fn host_and_port(text: &str) -> Option<(String, Option<u16>)> {
    let text = text.trim();
    let (scheme, rest) = text.split_once("://").map_or(("", text), |(s, rest)| (s, rest));
    let host = rest.split(['/', '?', '#']).next()?;
    let host = host.rsplit('@').next()?;
    let implied = match scheme.to_ascii_lowercase().as_str() {
        "https" => Some(443),
        "http" => Some(80),
        _ => None,
    };
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        return Some((ip.to_string(), implied));
    }
    let (host, port) = match host.rsplit_once(':') {
        Some((host, port)) => (host, Some(port.parse().ok()?)),
        None => (host, implied),
    };
    let host = host.trim_matches(['[', ']']).trim_end_matches('.').to_ascii_lowercase();
    let valid =
        host.parse::<IpAddr>().is_ok() || (!host.contains('*') && DomainPattern(host.clone()).is_valid());
    valid.then_some((host, port))
}

fn glob(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti, mut star, mut mark) = (0, 0, None, 0);
    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

/// An address a DNS answer gave for a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub ip: IpAddr,
    /// The names it answers for: the name asked for, and the aliases
    /// (CNAMEs) on the way.
    pub names: Vec<String>,
    pub ttl: u32,
    /// Said by a program on this computer (in a TLS handshake, or as its own
    /// lookup), not by a name server. Good enough to show and to block by,
    /// but it can be made up, so it never makes an exception to a block.
    pub claimed: bool,
}

/// One name of an address.
#[derive(Debug)]
struct Name {
    name: String,
    expires: i64,
    /// Until when a name server's answer says so (0: only claimed).
    confirmed: i64,
}

/// Names per address, expiring with their answers.
#[derive(Debug, Default)]
pub struct DnsCache {
    by_ip: HashMap<IpAddr, Vec<Name>>,
    /// Changes whenever an address gains or loses a name, so callers can
    /// keep what they derived from the cache until it does.
    generation: u64,
}

impl DnsCache {
    /// Records an answer seen at `now` (unix seconds).
    pub fn insert(&mut self, answer: &Answer, now: i64) {
        if self.by_ip.len() >= MAX_ENTRIES && !self.by_ip.contains_key(&answer.ip) {
            self.prune(now);
            if self.by_ip.len() >= MAX_ENTRIES {
                return;
            }
        }
        // A program can claim any number of names: they never crowd out what
        // name servers said, which domain rules rely on.
        if answer.claimed && self.by_ip.len() >= MAX_ENTRIES / 2 && !self.by_ip.contains_key(&answer.ip) {
            return;
        }
        let expires = now + answer.ttl.clamp(MIN_TTL, MAX_TTL) as i64;
        let confirmed = if answer.claimed { 0 } else { expires };
        let names = self.by_ip.entry(answer.ip).or_default();
        for name in &answer.names {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            match names.iter_mut().find(|n| n.name == name) {
                Some(known) => {
                    // Newly confirmed: it now counts for allow rules too.
                    if confirmed > 0 && known.confirmed <= now {
                        self.generation += 1;
                    }
                    known.expires = known.expires.max(expires);
                    known.confirmed = known.confirmed.max(confirmed);
                }
                None => {
                    if names.len() >= MAX_NAMES_PER_IP {
                        // Make room by dropping the name that expires first,
                        // claimed ones before confirmed ones.
                        names.retain(|n| n.expires > now);
                        if names.len() >= MAX_NAMES_PER_IP {
                            let order = |i: &usize| (names[*i].confirmed > now, names[*i].expires);
                            let first = (0..names.len()).min_by_key(order).unwrap_or(0);
                            if answer.claimed && names[first].confirmed > now {
                                continue;
                            }
                            names.remove(first);
                        }
                    }
                    self.generation += 1;
                    names.push(Name { name, expires, confirmed });
                }
            }
        }
    }

    /// Drops expired answers.
    pub fn prune(&mut self, now: i64) {
        let mut changed = false;
        self.by_ip.retain(|_, names| {
            let before = names.len();
            names.retain(|n| n.expires > now);
            changed |= names.len() != before;
            for n in names.iter_mut().filter(|n| n.confirmed != 0 && n.confirmed <= now) {
                n.confirmed = 0;
                changed = true;
            }
            !names.is_empty()
        });
        if changed {
            self.generation += 1;
        }
    }

    /// See the field: equal generations mean the same names and addresses
    /// (answers may have expired since; [`prune`](Self::prune) bumps it).
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Names an address currently stands for, the name asked for first.
    pub fn names(&self, ip: IpAddr, now: i64) -> Vec<&str> {
        self.by_ip
            .get(&normalize(ip))
            .map(|v| v.iter().filter(|n| n.expires > now).map(|n| n.name.as_str()).collect())
            .unwrap_or_default()
    }

    /// Addresses currently known for names matching any of the patterns.
    /// `confirmed`: only those a name server gave (see [`Answer::claimed`]).
    pub fn addresses(&self, patterns: &[DomainPattern], now: i64, confirmed: bool) -> Vec<IpAddr> {
        let counts = |n: &Name| {
            now < if confirmed { n.confirmed } else { n.expires }
                && patterns.iter().any(|p| p.matches(&n.name))
        };
        let mut out: Vec<IpAddr> =
            self.by_ip.iter().filter(|(_, names)| names.iter().any(counts)).map(|(ip, _)| *ip).collect();
        out.sort();
        out
    }

    /// An address of exactly this name, a confirmed one if there is one, and
    /// whether it is.
    pub fn address_of(&self, name: &str, now: i64) -> Option<(IpAddr, bool)> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let found = self.by_ip.iter().filter_map(|(ip, names)| {
            let n = names.iter().find(|n| n.name == name && n.expires > now)?;
            Some((n.confirmed <= now, *ip))
        });
        found.min().map(|(claimed, ip)| (ip, !claimed))
    }

    /// Names matching `patterns` that a program claims and no name server
    /// has confirmed, or not for much longer than `until`.
    pub fn unconfirmed(&self, patterns: &[DomainPattern], now: i64, until: i64) -> Vec<String> {
        if patterns.is_empty() {
            return vec![];
        }
        let names = self.by_ip.values().flatten().filter(|n| n.expires > now && n.confirmed <= until);
        let mut out: Vec<String> =
            names.filter(|n| patterns.iter().any(|p| p.matches(&n.name))).map(|n| n.name.clone()).collect();
        out.sort();
        out.dedup();
        out
    }

    pub fn len(&self) -> usize {
        self.by_ip.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_ip.is_empty()
    }
}

/// IPv4-mapped IPv6 addresses (`::ffff:1.2.3.4`) as IPv4.
fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// A DNS message's transaction id, whether it is a response, and the first
/// question's name (lowercase).
pub fn header(msg: &[u8]) -> Option<(u16, bool, String)> {
    if msg.len() < 12 || u16::from_be_bytes([msg[4], msg[5]]) == 0 {
        return None;
    }
    let (name, _) = read_name(msg, 12)?;
    Some((u16::from_be_bytes([msg[0], msg[1]]), msg[2] & 0x80 != 0, name))
}

/// One side of a UDP DNS exchange, as seen in a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Exchange {
    pub server: IpAddr,
    pub client: IpAddr,
    pub client_port: u16,
    pub id: u16,
}

/// Queries this machine sent recently, so only their answers are believed.
#[derive(Debug, Default)]
pub struct QueryTracker {
    /// Question name and when the query was sent (ms, any monotonic clock).
    pending: HashMap<Exchange, (String, u64)>,
}

impl QueryTracker {
    /// How long an answer may take.
    const WAIT_MS: u64 = 15_000;
    const MAX_PENDING: usize = 4096;

    /// Records a query sent by this machine.
    pub fn sent(&mut self, exchange: Exchange, question: String, now_ms: u64) {
        if self.pending.len() >= Self::MAX_PENDING {
            self.pending.retain(|_, (_, at)| now_ms.saturating_sub(*at) < Self::WAIT_MS);
            if self.pending.len() >= Self::MAX_PENDING {
                return;
            }
        }
        self.pending.insert(exchange, (question, now_ms));
    }

    /// Whether a response answers a query we sent; each query is answered
    /// once.
    pub fn answers(&mut self, exchange: Exchange, question: &str, now_ms: u64) -> bool {
        match self.pending.get(&exchange) {
            Some((q, at)) if q == question && now_ms.saturating_sub(*at) < Self::WAIT_MS => {
                self.pending.remove(&exchange);
                true
            }
            _ => false,
        }
    }
}

/// The address answers of a DNS response message (UDP payload).
pub fn parse_response(msg: &[u8]) -> Option<Vec<Answer>> {
    if msg.len() < 12 || msg[2] & 0x80 == 0 {
        return None; // not a response
    }
    let rcode = msg[3] & 0x0f;
    if rcode != 0 {
        return Some(Vec::new());
    }
    let count = |i: usize| u16::from_be_bytes([msg[i], msg[i + 1]]) as usize;
    let (questions, answers) = (count(4), count(6));
    let mut pos = 12;
    let mut asked = None;
    for _ in 0..questions {
        let (name, next) = read_name(msg, pos)?;
        asked.get_or_insert(name);
        pos = next + 4; // type, class
    }
    let asked = asked?;
    // Follow CNAMEs: every name on the chain stands for the final addresses.
    let mut chain = vec![asked];
    let mut records = Vec::new();
    for _ in 0..answers {
        let (name, next) = read_name(msg, pos)?;
        let header = msg.get(next..next + 10)?;
        let kind = u16::from_be_bytes([header[0], header[1]]);
        let ttl = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        let len = u16::from_be_bytes([header[8], header[9]]) as usize;
        let data_at = next + 10;
        let data = msg.get(data_at..data_at + len)?;
        match kind {
            1 if len == 4 => {
                records.push((name, IpAddr::V4(Ipv4Addr::new(data[0], data[1], data[2], data[3])), ttl))
            }
            28 if len == 16 => {
                let octets: [u8; 16] = data.try_into().ok()?;
                records.push((name, IpAddr::V6(Ipv6Addr::from(octets)), ttl));
            }
            5 => {
                let (target, _) = read_name(msg, data_at)?;
                if chain.len() < MAX_CHAIN && chain.iter().any(|n| n.eq_ignore_ascii_case(&name)) {
                    chain.push(target);
                }
            }
            _ => {}
        }
        pos = data_at + len;
    }
    Some(
        records
            .into_iter()
            .filter(|(name, _, _)| chain.iter().any(|n| n.eq_ignore_ascii_case(name)))
            .map(|(_, ip, ttl)| Answer { ip, names: chain.clone(), ttl, claimed: false })
            .collect(),
    )
}

/// A possibly compressed name at `pos`; returns it and the position after it.
fn read_name(msg: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut end = None;
    for _ in 0..64 {
        let len = *msg.get(pos)? as usize;
        if len == 0 {
            return Some((labels.join("."), end.unwrap_or(pos + 1)));
        }
        if len & 0xc0 == 0xc0 {
            let target = ((len & 0x3f) << 8) | *msg.get(pos + 1)? as usize;
            end.get_or_insert(pos + 2);
            pos = target;
            continue;
        }
        let label = msg.get(pos + 1..pos + 1 + len)?;
        // Host names only (IDNs arrive as `xn--` ASCII): anything else, such
        // as control characters, makes the whole message ignored.
        if !label.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_') {
            return None;
        }
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        pos += 1 + len;
    }
    None // a compression loop
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_are_found_in_what_people_paste() {
        let host = |text: &str| host_and_port(text).map(|(h, p)| (h, p.unwrap_or(0)));
        let is = |h: &str, p| Some((h.to_string(), p));
        assert_eq!(host(" Example.com "), is("example.com", 0));
        assert_eq!(host("https://user@www.example.com/a?b=c:d#e"), is("www.example.com", 443));
        assert_eq!(host("http://example.com:8080/"), is("example.com", 8080));
        assert_eq!(host("example.com."), is("example.com", 0));
        assert_eq!(host("10.0.0.1:53"), is("10.0.0.1", 53));
        assert_eq!(host("2001:db8::1"), is("2001:db8::1", 0));
        assert_eq!(host("https://[2001:db8::1]:8443/x"), is("2001:db8::1", 8443));
        for bad in ["", "two words", "*.example.com", "example.com:port", "https://"] {
            assert_eq!(host(bad), None, "{bad}");
        }
    }

    /// A response for `www.example.com`: CNAME to `cdn.example.net`, which
    /// has an A and an AAAA record; names compressed after first use.
    fn response() -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0];
        let name = |m: &mut Vec<u8>, labels: &[&str]| {
            for l in labels {
                m.push(l.len() as u8);
                m.extend_from_slice(l.as_bytes());
            }
            m.push(0);
        };
        name(&mut m, &["www", "example", "com"]); // at 12
        m.extend_from_slice(&[0, 1, 0, 1]);
        // CNAME
        m.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60]);
        let mut target = Vec::new();
        name(&mut target, &["cdn", "example", "net"]);
        m.extend_from_slice(&(target.len() as u16).to_be_bytes());
        let cdn_at = m.len() as u8;
        m.extend_from_slice(&target);
        // A
        m.extend_from_slice(&[0xc0, cdn_at, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 93, 184, 216, 34]);
        // AAAA
        m.extend_from_slice(&[0xc0, cdn_at, 0, 28, 0, 1, 0, 0, 1, 0x2c, 0, 16]);
        m.extend_from_slice(&"2606:2800:220:1::248".parse::<Ipv6Addr>().unwrap().octets());
        m
    }

    #[test]
    fn only_answers_to_our_queries_count() {
        let ex = Exchange {
            server: "192.0.2.53".parse().unwrap(),
            client: "10.0.0.2".parse().unwrap(),
            client_port: 40000,
            id: 0x1234,
        };
        let mut t = QueryTracker::default();
        assert!(!t.answers(ex, "www.example.com", 0), "never asked");
        t.sent(ex, "www.example.com".into(), 0);
        assert!(!t.answers(Exchange { id: 0x1235, ..ex }, "www.example.com", 10), "other id");
        assert!(!t.answers(Exchange { client_port: 40001, ..ex }, "www.example.com", 10), "other port");
        assert!(!t.answers(Exchange { server: "192.0.2.66".parse().unwrap(), ..ex }, "www.example.com", 10));
        assert!(!t.answers(ex, "evil.example.com", 10), "other question");
        assert!(t.answers(ex, "www.example.com", 10));
        assert!(!t.answers(ex, "www.example.com", 20), "answered once");
        t.sent(ex, "www.example.com".into(), 0);
        assert!(!t.answers(ex, "www.example.com", 60_000), "too late");
        for i in 0..5000u16 {
            t.sent(Exchange { id: i, ..ex }, "x.example".into(), 100_000);
        }
        assert!(t.pending.len() <= QueryTracker::MAX_PENDING);
    }

    #[test]
    fn header_and_hostile_names() {
        let m = response();
        assert_eq!(header(&m), Some((0x1234, true, "www.example.com".to_string())));
        let mut bad = m.clone();
        bad[13] = 0x1b; // an escape character in the question
        assert_eq!(header(&bad), None);
        assert_eq!(parse_response(&bad), None);
    }

    #[test]
    fn what_a_program_claims_never_confirms() {
        let mut c = DnsCache::default();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let site = [DomainPattern("example.com".into())];
        let says = |claimed| Answer { ip, names: vec!["www.example.com".into()], ttl: 600, claimed };
        c.insert(&says(true), 0);
        assert_eq!(c.names(ip, 1), ["www.example.com"], "shown");
        assert_eq!(c.addresses(&site, 1, false), [ip], "and blocked by");
        assert!(c.addresses(&site, 1, true).is_empty(), "but no exception");
        let before = c.generation();
        c.insert(&says(false), 100);
        assert_ne!(c.generation(), before, "rules are worked out again");
        assert_eq!(c.addresses(&site, 101, true), [ip]);
        assert_eq!(c.address_of("WWW.example.com.", 101), Some((ip, true)));
        assert_eq!(c.address_of("example.com", 101), None, "of a subdomain only");
        // Asked for again before the answer runs out.
        assert!(c.unconfirmed(&site, 101, 221).is_empty());
        assert_eq!(c.unconfirmed(&site, 600, 720), ["www.example.com"]);
        assert!(c.unconfirmed(&[DomainPattern("example.org".into())], 600, 720).is_empty());
        // The claim is renewed, the answer isn't.
        c.insert(&says(true), 600);
        let before = c.generation();
        c.prune(800);
        assert_ne!(c.generation(), before);
        assert_eq!(c.addresses(&site, 800, false), [ip]);
        assert!(c.addresses(&site, 800, true).is_empty());
    }

    #[test]
    fn claims_never_push_out_what_name_servers_said() {
        let mut c = DnsCache::default();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let says = |ip, name: String, claimed| Answer { ip, names: vec![name], ttl: 600, claimed };
        c.insert(&says(ip, "ads.example".into(), false), 0);
        for i in 0..100 {
            c.insert(&says(ip, format!("made{i}.example"), true), 10);
        }
        assert!(c.names(ip, 11).contains(&"ads.example"));
        assert_eq!(c.names(ip, 11).len(), MAX_NAMES_PER_IP);
        for i in 0..100 {
            c.insert(&says(ip, format!("real{i}.example"), false), 20);
        }
        let before = c.generation();
        c.insert(&says(ip, "late.example".into(), true), 21);
        assert!(!c.names(ip, 22).contains(&"late.example"), "no room for a claim");
        assert_eq!(c.generation(), before);
        for i in 0..MAX_ENTRIES as u32 {
            c.insert(&says(Ipv4Addr::from(0x0a00_0000 + i).into(), "flood.example".into(), true), 30);
        }
        c.insert(&says("198.51.100.1".parse().unwrap(), "new.example".into(), false), 31);
        assert_eq!(c.names("198.51.100.1".parse().unwrap(), 32), ["new.example"]);
    }

    #[test]
    fn names_per_address_are_capped() {
        let mut c = DnsCache::default();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        for i in 0..100 {
            c.insert(
                &Answer { ip, names: vec![format!("site{i}.example")], ttl: 600 + i, claimed: false },
                0,
            );
        }
        let names = c.names(ip, 1);
        assert_eq!(names.len(), MAX_NAMES_PER_IP);
        assert!(names.contains(&"site99.example"), "the newest stay");
    }

    #[test]
    fn parses_answers_through_cnames() {
        let answers = parse_response(&response()).unwrap();
        assert_eq!(answers.len(), 2);
        assert_eq!(answers[0].ip, "93.184.216.34".parse::<IpAddr>().unwrap());
        assert_eq!(answers[0].names, ["www.example.com", "cdn.example.net"]);
        assert_eq!(answers[0].ttl, 300);
        assert!(answers[1].ip.is_ipv6());
        let mut query = response();
        query[2] = 0x01; // a query, not a response
        assert!(parse_response(&query).is_none());
        assert!(parse_response(&response()[..40]).is_none(), "truncated");
        let mut looped = response();
        looped[34] = 0xc0; // CNAME data pointing at itself
        looped[35] = 34;
        let _ = parse_response(&looped); // no hang, no panic
    }

    #[test]
    fn cache_and_patterns() {
        let mut cache = DnsCache::default();
        for a in parse_response(&response()).unwrap() {
            cache.insert(&a, 1000);
        }
        let ip: IpAddr = "93.184.216.34".parse().unwrap();
        assert_eq!(cache.names(ip, 1000), ["www.example.com", "cdn.example.net"]);
        let mapped: IpAddr = "::ffff:93.184.216.34".parse().unwrap();
        assert_eq!(cache.names(mapped, 1000).len(), 2, "IPv4-mapped addresses");
        let p = |s: &str| DomainPattern(s.into());
        assert_eq!(cache.addresses(&[p("example.com")], 1000, false).len(), 2, "subdomains match");
        assert_eq!(cache.addresses(&[p("*.example.net")], 1000, false).len(), 2);
        assert!(cache.addresses(&[p("ample.com")], 1000, false).is_empty(), "whole labels only");
        assert!(cache.names(ip, 1000 + 301).is_empty(), "expires (minimum 5 minutes)");
        // The generation moves when names come or go, not when an answer
        // is only seen again.
        let seen = cache.generation();
        for a in parse_response(&response()).unwrap() {
            cache.insert(&a, 1100);
        }
        assert_eq!(cache.generation(), seen, "the same answer again");
        cache.prune(1000 + 301);
        assert_eq!(cache.generation(), seen, "nothing expired yet (renewed at 1100)");
        cache.prune(1100 + 301);
        assert!(cache.is_empty());
        assert_ne!(cache.generation(), seen, "expired answers dropped");
        assert!(p("Ads.Example.com").matches("ads.example.com."));
        assert!(p("doubleclick.net").matches("stats.g.doubleclick.net"));
        assert!(!p("doubleclick.net").matches("notdoubleclick.net"));
        assert!(p("ads*.example.net").matches("ads2.example.net"));
        assert!(p("example.com").is_valid() && !p("exa mple.com").is_valid() && !p("").is_valid());
    }

    /// Damaged and random messages: no panic, no hang, and whatever is
    /// accepted is a well-formed answer.
    #[test]
    fn hostile_messages_are_survived() {
        let mut unanswered = response();
        unanswered[3] = 0x83; // NXDOMAIN
        let valid = vec![response(), unanswered];
        let mut accepted = 0;
        for msg in crate::garble::inputs(&valid, 600, 40_000, 0xd5) {
            let _ = header(&msg);
            let Some(answers) = parse_response(&msg) else { continue };
            for a in &answers {
                accepted += 1;
                assert!(!a.names.is_empty() && a.names.len() <= MAX_CHAIN, "{a:?}");
                for name in &a.names {
                    assert!(name.len() <= 64 * 64, "{name}");
                    assert!(
                        name.bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b)),
                        "{name:?}"
                    );
                }
            }
        }
        assert!(accepted > 0, "some damaged copies still parse");
    }

    /// A name that points at itself, and a chain of CNAMEs longer than the
    /// limit.
    #[test]
    fn loops_and_long_chains_are_bounded() {
        let m = [0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1];
        assert!(header(&m).is_none() && parse_response(&m).is_none());
        // n0 → n1 → ... → nN, each a CNAME of the next, then an A record
        // for nN.
        let chain = |n: usize| {
            let label = |i: usize| {
                let l = format!("n{i}");
                let mut v = vec![l.len() as u8];
                v.extend_from_slice(l.as_bytes());
                v.push(0);
                v
            };
            let mut m = vec![0, 1, 0x81, 0x80, 0, 1, 0, n as u8 + 1, 0, 0, 0, 0];
            m.extend(label(0));
            m.extend_from_slice(&[0, 1, 0, 1]);
            for i in 0..n {
                m.extend(label(i));
                m.extend_from_slice(&[0, 5, 0, 1, 0, 0, 0, 60]);
                let target = label(i + 1);
                m.extend_from_slice(&(target.len() as u16).to_be_bytes());
                m.extend(target);
            }
            m.extend(label(n));
            m.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
            parse_response(&m).unwrap()
        };
        assert_eq!(chain(MAX_CHAIN - 1)[0].names.len(), MAX_CHAIN);
        // Past the followed part of the chain: not believed.
        assert!(chain(40).is_empty());
    }
}
