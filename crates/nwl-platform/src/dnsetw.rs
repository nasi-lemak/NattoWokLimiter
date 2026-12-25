//! Names of remote addresses on Windows, from the
//! `Microsoft-Windows-DNS-Client` ETW provider: every lookup that goes
//! through Windows' own resolver, with its answers.
//!
//! Pure and platform-independent; the session is in `windows/etw.rs`.

use nwl_core::dns::Answer;
use std::net::IpAddr;

/// `Microsoft-Windows-DNS-Client`.
pub const PROVIDER: u128 = 0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d;
/// "DNS query is completed for the name …": `QueryName, QueryType: u32,
/// QueryOptions: u64, QueryStatus: u32, QueryResults`, strings in UTF-16
/// with a terminating zero.
pub const COMPLETED: u16 = 3008;

/// The event doesn't say how long an answer lasts. Programs keep using the
/// addresses they got for a while, so this is on the long side.
const TTL: u32 = 1800;
const MAX_NAMES: usize = 16;
const MAX_ADDRESSES: usize = 64;

/// A zero-terminated UTF-16 string at `at`, and where it ends.
fn text(data: &[u8], at: usize) -> Option<(String, usize)> {
    let units: Vec<u16> = data
        .get(at..)?
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u16::from_le_bytes(*b))
        .take_while(|&c| c != 0)
        .collect();
    let end = at + 2 * units.len() + 2;
    (end <= data.len()).then(|| (String::from_utf16_lossy(&units), end))
}

/// Host names only, as in [`nwl_core::dns`]: IDNs arrive as `xn--` ASCII.
fn host(name: &str) -> Option<String> {
    let name = name.trim().trim_end_matches('.');
    let ok = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
    (!name.is_empty() && name.len() <= 253 && name.bytes().all(ok)).then(|| name.to_ascii_lowercase())
}

/// The addresses a completed lookup gave, each with the name asked for and
/// its aliases. The results read `type:  5 alias.example.net;192.0.2.1;`.
pub fn parse(data: &[u8]) -> Option<Vec<Answer>> {
    let (asked, at) = text(data, 0)?;
    let kind = u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?);
    let status = u32::from_le_bytes(data.get(at + 12..at + 16)?.try_into().ok()?);
    let (results, _) = text(data, at + 16)?;
    // Addresses (A, AAAA) only.
    if status != 0 || !matches!(kind, 1 | 28) {
        return None;
    }
    let mut names = vec![host(&asked)?];
    let mut ips: Vec<IpAddr> = Vec::new();
    for part in results.split(';').map(str::trim).filter(|p| !p.is_empty()) {
        if let Some(rest) = part.strip_prefix("type:") {
            let mut words = rest.split_whitespace();
            if words.next() == Some("5") && names.len() < MAX_NAMES {
                names.extend(words.next().and_then(host));
            }
        } else if let Ok(ip) = part.parse::<IpAddr>() {
            let ip = match ip {
                IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
                v4 => v4,
            };
            // Blocked names are often answered with these.
            if !ip.is_unspecified() && !ip.is_loopback() && !ips.contains(&ip) && ips.len() < MAX_ADDRESSES {
                ips.push(ip);
            }
        }
    }
    Some(ips.into_iter().map(|ip| Answer { ip, names: names.clone(), ttl: TTL, claimed: true }).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(name: &str, kind: u32, status: u32, results: &str) -> Vec<u8> {
        let wide = |s: &str| s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        let mut v = wide(name);
        v.extend(kind.to_le_bytes());
        v.extend(0x40026000u64.to_le_bytes());
        v.extend(status.to_le_bytes());
        v.extend(wide(results));
        v
    }

    #[test]
    fn lookups_name_their_addresses() {
        let e = event(
            "WWW.Example.com",
            1,
            0,
            "type:  5 cdn.example.net;type: 5 edge.example.org;::ffff:192.0.2.1;2001:db8::1;0.0.0.0;junk;",
        );
        let answers = parse(&e).unwrap();
        assert_eq!(answers.len(), 2);
        assert_eq!(answers[0].ip, "192.0.2.1".parse::<IpAddr>().unwrap());
        assert_eq!(answers[1].ip, "2001:db8::1".parse::<IpAddr>().unwrap());
        assert_eq!(answers[0].names, ["www.example.com", "cdn.example.net", "edge.example.org"]);
    }

    #[test]
    fn other_lookups_and_damaged_events_are_ignored() {
        assert_eq!(parse(&event("example.com", 65, 0, "192.0.2.1;")), None, "not an address lookup");
        assert_eq!(parse(&event("example.com", 1, 9003, "")), None, "no such name");
        assert_eq!(parse(&event("exa mple\u{1b}.com", 1, 0, "192.0.2.1;")), None, "not a host name");
        let good = event("example.com", 28, 0, "2001:db8::1;");
        assert!(parse(&good).is_some());
        assert_eq!(parse(&good[..good.len() - 2]), None);
        for d in nwl_core::garble::inputs(&[good], 256, 10_000, 0xd5) {
            for a in parse(&d).into_iter().flatten() {
                assert!(a.names.iter().all(|n| !n.contains(char::is_control)));
            }
        }
    }
}
