//! Upload limits as queues (tc HTB) instead of drops.
//!
//! Policing in nftables drops whatever goes over the rate. For uploads
//! that is a poor fit: the kernel answers the sender's `send` with `EPERM`
//! (UDP apps see errors, not a slower link), and TCP sees losses rather
//! than a smooth rate. A queue holds packets back instead, so senders
//! simply block, as on a slower link.
//!
//! Layout on each shaped interface:
//!
//! * root `htb` qdisc with handle `4e57:`, unclassified traffic going to
//!   class `4e57:ffff` with a rate no link reaches (so it isn't limited);
//! * one class `4e57:N` per limit rule with an upload rate, rate = ceil =
//!   the limit, no borrowing;
//! * `fq_codel` under each class when the kernel has it (otherwise HTB's
//!   default FIFO).
//!
//! nftables puts a rule's traffic in its class with `meta priority set
//! 4e57:N` (HTB classifies by `skb->priority` when it names one of its
//! classes), so no tc filters are needed. Traffic matched by two upload
//! limits is queued by the first and policed by the others, so every limit
//! still applies.
//!
//! Only interfaces still on the kernel's default queueing are touched
//! (handle `0:`); one that someone configured (SQM, a VPN's own setup) is
//! left alone and keeps policing.

use nwl_core::rules::{Action, RuleId, RuleSet};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::path::Path;

/// Handle major of our root qdisc ("NW").
pub const MAJOR: u16 = 0x4e57;
/// Class for traffic no limit covers.
const DEFAULT_MINOR: u16 = 0xffff;
/// Handle of the default class's leaf qdisc.
const DEFAULT_LEAF: u16 = 0x4e56;

/// A limit rule's upload class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Class {
    pub rule: RuleId,
    pub minor: u16,
    pub bytes_per_sec: u64,
}

impl Class {
    /// The class id as nftables and tc write it.
    pub fn id(&self) -> String {
        format!("{MAJOR:x}:{:x}", self.minor)
    }
}

/// Classes for the enabled limit rules with an upload rate, numbered in
/// rule order from 1.
pub fn classes(rules: &RuleSet) -> Vec<Class> {
    rules
        .enabled()
        .filter_map(|r| match &r.action {
            Action::Limit { upload: Some(rate), .. } => Some((r.id, rate.bytes_per_sec())),
            _ => None,
        })
        .take(usize::from(DEFAULT_LEAF) - 1)
        .enumerate()
        .map(|(i, (rule, bytes_per_sec))| Class { rule, minor: i as u16 + 1, bytes_per_sec })
        .collect()
}

/// Who owns an interface's root qdisc.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Root {
    /// The kernel's default (handle `0:`): free to replace.
    Default,
    Ours,
    /// Configured by someone else: the qdisc kind.
    Other(String),
}

/// Root qdiscs per device from `tc qdisc show`.
pub fn parse_roots(listing: &str) -> BTreeMap<String, Root> {
    let mut roots = BTreeMap::new();
    for line in listing.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        // qdisc <kind> <handle> dev <name> root ...
        if words.len() < 6 || words[0] != "qdisc" || words[3] != "dev" || words[5] != "root" {
            continue;
        }
        let root = match words[2] {
            "0:" => Root::Default,
            h if h == format!("{MAJOR:x}:") => Root::Ours,
            _ => Root::Other(words[1].to_string()),
        };
        roots.insert(words[4].to_string(), root);
    }
    roots
}

/// Whether an interface name is safe to put in a tc batch line and an
/// nftables string.
pub fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._@-".contains(&b))
}

/// Interfaces that are up (or whose state the driver doesn't report, as
/// loopback and tunnels), from `/sys/class/net`.
pub fn up_interfaces(sys_net: &Path, include_loopback: bool) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for entry in std::fs::read_dir(sys_net).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !plain_name(&name) || (name == "lo" && !include_loopback) {
            continue;
        }
        let state = std::fs::read_to_string(entry.path().join("operstate")).unwrap_or_default();
        if state.trim() != "down" {
            out.insert(name);
        }
    }
    out
}

/// `tc -batch` lines that (re)build our tree on `dev`. An existing tree of
/// ours is removed first so classes of deleted rules go too.
pub fn install(dev: &str, classes: &[Class], replacing: bool) -> String {
    let mut s = String::new();
    if replacing {
        let _ = writeln!(s, "qdisc del dev {dev} root");
    }
    let _ = writeln!(s, "qdisc add dev {dev} root handle {MAJOR:x}: htb default {DEFAULT_MINOR:x}");
    let _ = writeln!(
        s,
        "class add dev {dev} parent {MAJOR:x}: classid {MAJOR:x}:{DEFAULT_MINOR:x} htb rate 400gbit ceil 400gbit \
         burst 1mb cburst 1mb quantum 60000"
    );
    for c in classes {
        let bits = c.bytes_per_sec.saturating_mul(8).max(8);
        let _ = writeln!(
            s,
            "class add dev {dev} parent {MAJOR:x}: classid {} htb rate {bits}bit ceil {bits}bit quantum 60000",
            c.id()
        );
    }
    s
}

/// `tc -batch` lines adding `fq_codel` under every class (optional: the
/// kernel may not have it).
pub fn leaves(dev: &str, classes: &[Class]) -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        "qdisc add dev {dev} parent {MAJOR:x}:{DEFAULT_MINOR:x} handle {DEFAULT_LEAF:x}: fq_codel"
    );
    for c in classes {
        let _ = writeln!(s, "qdisc add dev {dev} parent {} handle {:x}: fq_codel", c.id(), c.minor);
    }
    s
}

/// `tc -batch` lines removing our tree from every device that has one.
pub fn remove_all(roots: &BTreeMap<String, Root>) -> String {
    roots
        .iter()
        .filter(|(dev, root)| **root == Root::Ours && plain_name(dev))
        .map(|(dev, _)| format!("qdisc del dev {dev} root\n"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nwl_core::rules::Rule;

    #[test]
    fn roots_and_ownership() {
        let listing = "qdisc noqueue 0: dev lo root refcnt 2 \n\
                       qdisc mq 0: dev eth0 root \n\
                       qdisc fq_codel 0: dev eth0 parent :1 limit 10240p\n\
                       qdisc htb 4e57: dev wlan0 root refcnt 2 r2q 10 default 0xffff\n\
                       qdisc cake 8001: dev wan root refcnt 2 bandwidth 20Mbit\n\
                       qdisc ingress ffff: dev wan parent ffff:fff1 ----------------\n";
        let roots = parse_roots(listing);
        assert_eq!(roots["lo"], Root::Default);
        assert_eq!(roots["eth0"], Root::Default);
        assert_eq!(roots["wlan0"], Root::Ours);
        assert_eq!(roots["wan"], Root::Other("cake".into()));
        assert_eq!(roots.len(), 4);
        assert_eq!(remove_all(&roots), "qdisc del dev wlan0 root\n");
    }

    #[test]
    fn a_class_per_upload_limit() {
        let rules = RuleSet::new(
            [
                r#"{"id":4,"match":{"app":"a"},"action":{"type":"limit","upload":"1MB/s"}}"#,
                r#"{"id":5,"match":{"app":"b"},"action":{"type":"limit","download":"1MB/s"}}"#,
                r#"{"id":6,"enabled":false,"match":{"app":"c"},"action":{"type":"limit","upload":"1MB/s"}}"#,
                r#"{"id":9,"match":{"app":"d"},"action":{"type":"limit","upload":"250kB/s","download":"1MB/s"}}"#,
            ]
            .iter()
            .map(|j| serde_json::from_str::<Rule>(j).unwrap())
            .collect(),
        )
        .unwrap();
        let c = classes(&rules);
        assert_eq!(
            c,
            [
                Class { rule: 4, minor: 1, bytes_per_sec: 1_000_000 },
                Class { rule: 9, minor: 2, bytes_per_sec: 250_000 }
            ]
        );
        assert_eq!(c[1].id(), "4e57:2");
        let batch = install("eth0", &c, true);
        assert_eq!(
            batch.lines().collect::<Vec<_>>(),
            [
                "qdisc del dev eth0 root",
                "qdisc add dev eth0 root handle 4e57: htb default ffff",
                "class add dev eth0 parent 4e57: classid 4e57:ffff htb rate 400gbit ceil 400gbit burst 1mb cburst 1mb quantum 60000",
                "class add dev eth0 parent 4e57: classid 4e57:1 htb rate 8000000bit ceil 8000000bit quantum 60000",
                "class add dev eth0 parent 4e57: classid 4e57:2 htb rate 2000000bit ceil 2000000bit quantum 60000",
            ]
        );
        assert!(leaves("eth0", &c).contains("qdisc add dev eth0 parent 4e57:2 handle 2: fq_codel"));
    }

    #[test]
    fn odd_interface_names_are_left_alone() {
        assert!(
            plain_name("enp0s31f6") && plain_name("wg0") && plain_name("br-1a2b") && plain_name("eth0.100")
        );
        assert!(
            !plain_name("a\"b") && !plain_name("a b") && !plain_name("") && !plain_name("sixteen-chars-xx")
        );
    }
}
