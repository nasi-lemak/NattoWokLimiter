//! Rules: what to allow, block, throttle or cap.
//!
//! Semantics, chosen to be predictable and to translate 1:1 into kernel
//! firewalls (nftables, WFP):
//!
//! * **Access** rules (`allow` / `block`) are evaluated top to bottom and the
//!   first enabled match wins. No match means allow.
//! * **Limit** rules always apply, independent of order and of access rules.
//!   Every matching limit applies at once, so an app can be capped at 1 MB/s
//!   while a global rule caps all traffic at 10 MB/s. A limit is an aggregate
//!   budget shared by everything the rule matches.
//! * **Quota** rules count the traffic they match per period; once the cap is
//!   reached the matched traffic is blocked until the period rolls over.

use crate::model::{AppId, Connection, Direction, ProcessInfo, Protocol};
use crate::rate::{ByteSize, Rate};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

pub type RuleId = u64;

/// Ids from here up are the daemon's own (synthetic rules such as "waiting
/// for your answer"); ids of user rules stay below.
pub const RESERVED_RULE_IDS: RuleId = 1 << 48;
/// At most this many rules, so that one request can't make every decision
/// slow or the firewall update huge.
pub const MAX_RULES: usize = 2000;
/// Longest rule name, app pattern or domain, in bytes.
pub const MAX_TEXT: usize = 256;
/// Most entries in one of a matcher's lists (networks, ports, domains).
pub const MAX_LIST: usize = 256;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    #[serde(default)]
    pub id: RuleId,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, rename = "match")]
    pub matcher: Matcher,
    pub action: Action,
    /// When set, the rule only applies inside this weekly time window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<Schedule>,
    /// When set, the rule only applies on matching networks (e.g. metered).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<crate::network::NetworkCondition>,
    /// A temporary rule: when it stops applying and is removed (unix
    /// seconds, UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    /// A change waiting for confirmation: undone at `revert_at` unless
    /// confirmed. Set by the daemon only, never taken from clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unconfirmed: Option<Unconfirmed>,
    /// The account (uid) of the member who added it; `None` for an
    /// administrator's. Set by the daemon only, never taken from clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<u32>,
}

/// How an unconfirmed change is undone.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Unconfirmed {
    /// When it is undone (unix seconds, UTC).
    pub revert_at: i64,
    /// The rule before the change; `None` when the change added it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<Box<Rule>>,
}

/// Shortest and longest wait for a confirmation, in seconds.
pub const CONFIRM_SECS: std::ops::RangeInclusive<u64> = 10..=3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Day {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

impl Day {
    pub const ALL: [Day; 7] = [Day::Mon, Day::Tue, Day::Wed, Day::Thu, Day::Fri, Day::Sat, Day::Sun];

    /// 0 = Monday.
    pub fn from_index(i: usize) -> Day {
        Day::ALL[i % 7]
    }

    pub fn prev(self) -> Day {
        Day::from_index(self as usize + 6)
    }
}

impl FromStr for Day {
    type Err = String;
    /// Accepts `mon`, `Monday`, `TUE`, ...
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let lower = s.trim().to_ascii_lowercase();
        const NAMES: [&str; 7] =
            ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"];
        NAMES
            .iter()
            .position(|n| lower.len() >= 3 && n.starts_with(&lower))
            .map(Day::from_index)
            .ok_or_else(|| format!("invalid day `{s}`"))
    }
}

/// Minutes since local midnight, written `HH:MM`; `24:00` is the end of day.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TimeOfDay(pub u16);

impl FromStr for TimeOfDay {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = || format!("invalid time `{s}`, expected HH:MM");
        let (h, m) = s.trim().split_once(':').ok_or_else(err)?;
        let (h, m): (u16, u16) = (h.parse().map_err(|_| err())?, m.parse().map_err(|_| err())?);
        if m >= 60 || h > 24 || (h == 24 && m != 0) {
            return Err(err());
        }
        Ok(TimeOfDay(h * 60 + m))
    }
}

impl fmt::Display for TimeOfDay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02}:{:02}", self.0 / 60, self.0 % 60)
    }
}

impl Serialize for TimeOfDay {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for TimeOfDay {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?.parse().map_err(serde::de::Error::custom)
    }
}

/// A weekly window, e.g. weekdays 09:00–17:00. A window whose end is before
/// its start runs overnight (22:00–06:00), and `days` then names the day it
/// starts on. Empty `days` means every day; missing times mean all day.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Schedule {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub days: Vec<Day>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<TimeOfDay>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<TimeOfDay>,
}

impl Schedule {
    fn on(&self, day: Day) -> bool {
        self.days.is_empty() || self.days.contains(&day)
    }

    /// Whether the window covers `minute` (since midnight) on `day`.
    pub fn active(&self, day: Day, minute: u16) -> bool {
        let from = self.from.map_or(0, |t| t.0);
        let until = self.until.map_or(24 * 60, |t| t.0);
        match from.cmp(&until) {
            std::cmp::Ordering::Less => self.on(day) && (from..until).contains(&minute),
            std::cmp::Ordering::Equal => self.on(day),
            std::cmp::Ordering::Greater => {
                (minute >= from && self.on(day)) || (minute < until && self.on(day.prev()))
            }
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Action {
    Allow,
    Block {
        #[serde(default)]
        direction: Direction,
    },
    Limit {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        download: Option<Rate>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        upload: Option<Rate>,
    },
    Quota {
        limit: ByteSize,
        period: Period,
        #[serde(default)]
        direction: Direction,
        /// Once the quota is used up, slow its traffic to this rate (in the
        /// quota's direction) instead of blocking it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        then_limit: Option<Rate>,
    },
}

impl Action {
    pub fn is_access(&self) -> bool {
        matches!(self, Action::Allow | Action::Block { .. })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Period {
    Day,
    Week,
    Month,
}

/// Conditions a socket must satisfy for a rule to apply. Empty fields match
/// anything, so the default matcher matches all traffic.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Matcher {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<AppPattern>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<Protocol>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote: Vec<IpNet>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_ports: Vec<PortRange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_ports: Vec<PortRange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    /// Remote domains (`example.com` includes its subdomains; `*` globs).
    /// They stand for the addresses DNS answers gave for them; with
    /// `remote` too, both must hold (an answer inside those networks). See
    /// [`RuleSet::resolve_domains`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<crate::dns::DomainPattern>,
}

/// What a matcher is evaluated against.
#[derive(Debug, Clone, Copy)]
pub struct MatchCtx<'a> {
    pub conn: &'a Connection,
    pub process: Option<&'a ProcessInfo>,
}

impl Matcher {
    /// Whether this matches everything `other` matches. Conservative: says
    /// no when it can't tell (different globs, say).
    pub fn covers(&self, other: &Matcher) -> bool {
        fn same<T: PartialEq>(a: &Option<T>, b: &Option<T>) -> bool {
            a.is_none() || a == b
        }
        let ports = |mine: &[PortRange], theirs: &[PortRange]| {
            mine.is_empty()
                || (!theirs.is_empty()
                    && theirs.iter().all(|t| mine.iter().any(|m| m.start <= t.start && t.end <= m.end)))
        };
        let remote = self.remote.is_empty()
            || (!other.remote.is_empty()
                && other.remote.iter().all(|o| self.remote.iter().any(|m| m.contains(o))));
        let domains =
            self.domains.is_empty() || (self.domains == other.domains && self.remote == other.remote);
        same(&self.app, &other.app)
            && same(&self.protocol, &other.protocol)
            && same(&self.uid, &other.uid)
            && remote
            && domains
            && ports(&self.remote_ports, &other.remote_ports)
            && ports(&self.local_ports, &other.local_ports)
    }
    pub fn matches(&self, ctx: &MatchCtx<'_>) -> bool {
        self.mismatch(ctx).is_none()
    }

    /// Why the matcher doesn't match (the first condition that fails), or
    /// `None` when it matches.
    pub fn mismatch(&self, ctx: &MatchCtx<'_>) -> Option<&'static str> {
        let key = &ctx.conn.key;
        if let Some(app) = &self.app {
            match ctx.process {
                Some(p) if app.matches_process(p) => {}
                _ => return Some("a different app"),
            }
        }
        if self.protocol.is_some_and(|p| p != key.protocol) {
            return Some("a different protocol");
        }
        // Domains without known addresses match nothing (an empty `remote`
        // would mean every address).
        if !self.domains.is_empty() && self.remote.is_empty() {
            return Some("no address is known for its domains yet");
        }
        if !self.remote.is_empty() {
            let Some(remote) = key.remote else { return Some("no remote address") };
            let ip = normalize_ip(remote.ip());
            if !self.remote.iter().any(|net| net.contains(&ip)) {
                return Some(if self.domains.is_empty() {
                    "a different remote address"
                } else {
                    "a remote address its domains don't resolve to"
                });
            }
        }
        if !self.remote_ports.is_empty() {
            let Some(remote) = key.remote else { return Some("no remote port") };
            if !self.remote_ports.iter().any(|r| r.contains(remote.port())) {
                return Some("a different remote port");
            }
        }
        if !self.local_ports.is_empty() && !self.local_ports.iter().any(|r| r.contains(key.local.port())) {
            return Some("a different local port");
        }
        if let Some(uid) = self.uid {
            let owner = ctx.conn.uid.or(ctx.process.and_then(|p| p.uid));
            if owner != Some(uid) {
                return Some("a different user");
            }
        }
        None
    }
}

/// IPv4-mapped IPv6 addresses (`::ffff:1.2.3.4`, common on dual-stack
/// sockets) are matched as the IPv4 address users actually wrote rules for.
fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

/// An inclusive port range; `"443"` or `"8000-8100"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn contains(&self, port: u16) -> bool {
        (self.start..=self.end).contains(&port)
    }
}

impl FromStr for PortRange {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let parse = |p: &str| p.trim().parse::<u16>().map_err(|_| format!("invalid port `{p}`"));
        let (start, end) = match s.split_once('-') {
            Some((a, b)) => (parse(a)?, parse(b)?),
            None => {
                let p = parse(s)?;
                (p, p)
            }
        };
        if start > end {
            return Err(format!("invalid port range `{s}`: start is after end"));
        }
        Ok(PortRange { start, end })
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.start == self.end {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

impl Serialize for PortRange {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.start == self.end {
            s.serialize_u16(self.start)
        } else {
            s.serialize_str(&self.to_string())
        }
    }
}

impl<'de> Deserialize<'de> for PortRange {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Int(u16),
            Str(String),
        }
        match Raw::deserialize(d)? {
            Raw::Int(p) => Ok(PortRange { start: p, end: p }),
            Raw::Str(s) => s.parse().map_err(serde::de::Error::custom),
        }
    }
}

/// Selects applications by executable.
///
/// A pattern containing a path separator is matched against the full
/// executable path; otherwise it is matched against the file name, so
/// `firefox` and `*/firefox` both work. `*` and `?` wildcards are supported.
/// Name matching is case-insensitive; path matching is case-insensitive on
/// Windows only, mirroring the file systems.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AppPattern(pub String);

impl AppPattern {
    pub fn is_path(&self) -> bool {
        self.0.contains(['/', '\\'])
    }

    pub fn matches_app(&self, app: &AppId) -> bool {
        if self.is_path() {
            glob_match(&self.0, &app.0, cfg!(windows))
        } else {
            glob_match(&self.0, app.display_name(), true)
        }
    }

    pub fn matches_process(&self, process: &ProcessInfo) -> bool {
        if self.matches_app(&process.app_id()) {
            return true;
        }
        // Fall back to the short process name (e.g. when exe is unknown, or
        // for interpreters whose comm differs from the binary).
        !self.is_path() && glob_match(&self.0, &process.name, true)
    }
}

/// A pattern that matches `text` literally: `*`, `?` and `[` are written
/// `[*]`, `[?]` and `[[]`. Rules made from an app's path use it, so that a
/// program called `/tmp/*` doesn't turn a block into a wildcard.
pub fn glob_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '*' | '?' | '[' => {
                out.push('[');
                out.push(c);
                out.push(']');
            }
            _ => out.push(c),
        }
    }
    out
}

/// Minimal glob matcher supporting `*` (any run), `?` (any one char) and
/// the literal escapes `[*]`, `[?]`, `[[]` (see [`glob_escape`]).
pub fn glob_match(pattern: &str, text: &str, case_insensitive: bool) -> bool {
    let norm = |s: &str| -> Vec<char> {
        if case_insensitive {
            s.chars().flat_map(char::to_lowercase).collect()
        } else {
            s.chars().collect()
        }
    };
    let (p, t) = (norm(pattern), norm(text));
    // An escaped character at `i`: `[*]`, `[?]` or `[[]`.
    let escaped = |i: usize| {
        (p.get(i) == Some(&'[') && p.get(i + 2) == Some(&']'))
            .then(|| p[i + 1])
            .filter(|c| matches!(c, '*' | '?' | '['))
    };
    let (mut pi, mut ti) = (0, 0);
    let mut backtrack: Option<(usize, usize)> = None;
    while ti < t.len() {
        if escaped(pi).is_some_and(|c| c == t[ti]) {
            pi += 3;
            ti += 1;
        } else if pi < p.len() && escaped(pi).is_none() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            backtrack = Some((pi, ti));
            pi += 1;
        } else if let Some((bp, bt)) = backtrack {
            pi = bp + 1;
            ti = bt + 1;
            backtrack = Some((bp, bt + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

impl fmt::Display for Schedule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
        let mut days: Vec<Day> = self.days.clone();
        days.sort();
        days.dedup();
        match days.as_slice() {
            [] => f.write_str("daily")?,
            d if d == &Day::ALL[..5] => f.write_str("weekdays")?,
            d if d == &Day::ALL[5..] => f.write_str("weekends")?,
            d => f.write_str(&d.iter().map(|d| names[*d as usize]).collect::<Vec<_>>().join(","))?,
        }
        if let (Some(from), Some(until)) = (self.from, self.until) {
            write!(f, " {from}-{until}")?;
        }
        Ok(())
    }
}

impl Rule {
    /// What the rule does, e.g. `limit down 1.00 MB/s`.
    pub fn action_summary(&self) -> String {
        let dir = |d: Direction| match d {
            Direction::In => " incoming",
            Direction::Out => " outgoing",
            Direction::Both => "",
        };
        match &self.action {
            Action::Allow => "allow".into(),
            Action::Block { direction } => format!("block{}", dir(*direction)),
            Action::Limit { download, upload } => {
                let mut s = "limit".to_string();
                if let Some(r) = download {
                    s += &format!(" down {r}");
                }
                if let Some(r) = upload {
                    s += &format!(" up {r}");
                }
                s
            }
            Action::Quota { limit, period, direction, then_limit } => {
                let period = match period {
                    Period::Day => "day",
                    Period::Week => "week",
                    Period::Month => "month",
                };
                let then = then_limit.map(|r| format!(", then {r}")).unwrap_or_default();
                format!("quota {limit} per {period}{}{then}", dir(*direction))
            }
        }
    }

    /// What the rule applies to, e.g. `app steam · TCP · port 443 · weekdays 09:00-17:00`.
    pub fn scope_summary(&self) -> String {
        let m = &self.matcher;
        let mut parts = vec![m.app.as_ref().map_or("all apps".to_string(), |a| format!("app {}", a.0))];
        if let Some(p) = m.protocol {
            parts.push(p.to_string().to_uppercase());
        }
        let join = |items: Vec<String>| items.join(",");
        if !m.domains.is_empty() {
            parts.push(format!("domain {}", join(m.domains.iter().map(|d| d.to_string()).collect())));
        }
        if !m.remote.is_empty() {
            parts.push(format!("to {}", join(m.remote.iter().map(|n| n.to_string()).collect())));
        }
        if !m.remote_ports.is_empty() {
            parts.push(format!("port {}", join(m.remote_ports.iter().map(|p| p.to_string()).collect())));
        }
        if !m.local_ports.is_empty() {
            parts.push(format!("local port {}", join(m.local_ports.iter().map(|p| p.to_string()).collect())));
        }
        if let Some(uid) = m.uid {
            parts.push(format!("uid {uid}"));
        }
        if let Some(s) = &self.schedule {
            parts.push(s.to_string());
        }
        if let Some(n) = &self.network {
            parts.push(n.to_string());
        }
        if let Some(t) = self.expires_at.and_then(|t| chrono::DateTime::from_timestamp(t, 0)) {
            parts.push(format!("until {}", t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M")));
        }
        if let Some(u) = &self.unconfirmed {
            let undo = if u.previous.is_some() { "changed back" } else { "removed" };
            if let Some(t) = chrono::DateTime::from_timestamp(u.revert_at, 0) {
                let at = t.with_timezone(&chrono::Local).format("%H:%M:%S");
                parts.push(format!("unconfirmed: {undo} at {at} unless confirmed"));
            }
        }
        parts.join(" · ")
    }

    /// The directions an allow or block rule decides (none for others).
    fn decides(&self) -> (bool, bool) {
        match self.action {
            Action::Allow | Action::Block { direction: Direction::Both } => (true, true),
            Action::Block { direction: Direction::In } => (true, false),
            Action::Block { direction: Direction::Out } => (false, true),
            _ => (false, false),
        }
    }

    /// Whether a temporary rule has run out at `now` (unix seconds).
    pub fn expired(&self, now: i64) -> bool {
        self.expires_at.is_some_and(|t| t <= now)
    }
}

/// Outcome of evaluating the rule set against one socket.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Decision {
    /// `None` means allowed by default (no access rule matched). When the
    /// traffic is blocked in some direction, the rule that blocks it.
    pub access_rule: Option<RuleId>,
    /// Blocked in at least one direction.
    pub blocked: bool,
    /// The rule deciding each direction (an allow or block rule, or a used-up
    /// quota), as the firewall evaluates them: a rule blocking one
    /// direction leaves the other to the rules after it.
    pub incoming: Option<RuleId>,
    pub outgoing: Option<RuleId>,
    /// Every limit rule that applies.
    pub limits: Vec<RuleId>,
    /// Every quota rule that counts this traffic.
    pub quotas: Vec<RuleId>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RuleSet {
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuleError {
    #[error("rule {0} not found")]
    NotFound(RuleId),
    #[error("rule `{name}`: {reason}")]
    Invalid { name: String, reason: String },
}

impl RuleSet {
    pub fn new(rules: Vec<Rule>) -> Result<Self, RuleError> {
        let mut set = RuleSet { rules: Vec::with_capacity(rules.len()) };
        for rule in rules {
            set.add(rule)?;
        }
        Ok(set)
    }

    fn next_id(&self) -> RuleId {
        let next = self.rules.iter().map(|r| r.id).max().unwrap_or(0) + 1;
        if next < RESERVED_RULE_IDS {
            next
        } else {
            // Past the top (ids came from a backup): the lowest free id.
            (1..).find(|id| self.get(*id).is_none()).unwrap_or(1)
        }
    }

    /// Validates and appends a rule, assigning an id when it has none (0), a
    /// duplicate one or one in the reserved range. Returns the id.
    pub fn add(&mut self, mut rule: Rule) -> Result<RuleId, RuleError> {
        validate(&rule)?;
        if self.rules.len() >= MAX_RULES {
            return Err(RuleError::Invalid {
                name: rule.name,
                reason: format!("there are already {MAX_RULES} rules, the most there can be"),
            });
        }
        if rule.id == 0 || rule.id >= RESERVED_RULE_IDS || self.get(rule.id).is_some() {
            rule.id = self.next_id();
        }
        let id = rule.id;
        self.rules.push(rule);
        Ok(id)
    }

    pub fn get(&self, id: RuleId) -> Option<&Rule> {
        self.rules.iter().find(|r| r.id == id)
    }

    pub fn replace(&mut self, id: RuleId, mut rule: Rule) -> Result<(), RuleError> {
        validate(&rule)?;
        let slot = self.rules.iter_mut().find(|r| r.id == id).ok_or(RuleError::NotFound(id))?;
        rule.id = id;
        *slot = rule;
        Ok(())
    }

    pub fn remove(&mut self, id: RuleId) -> Result<Rule, RuleError> {
        let idx = self.rules.iter().position(|r| r.id == id).ok_or(RuleError::NotFound(id))?;
        Ok(self.rules.remove(idx))
    }

    pub fn enabled(&self) -> impl Iterator<Item = &Rule> {
        self.rules.iter().filter(|r| r.enabled)
    }

    /// The rules in effect at a local time on a network: rules whose
    /// schedule or network condition doesn't hold are disabled. Everything
    /// downstream (decisions, quotas, enforcement) works on this view.
    pub fn effective_at(&self, day: Day, minute: u16, network: &crate::network::Network) -> RuleSet {
        let mut set = self.clone();
        for rule in &mut set.rules {
            if let Some(schedule) = &rule.schedule {
                rule.enabled &= schedule.active(day, minute);
            }
            if let Some(condition) = &rule.network {
                rule.enabled &= condition.active(network);
            }
        }
        set
    }

    /// Turns domain conditions into addresses: each rule's `remote` becomes
    /// the addresses `resolve` currently knows for its `domains`, keeping
    /// only those inside the rule's own `remote` networks when it lists any
    /// (both conditions hold, like every other pair of conditions). A
    /// domain rule with no such address yet is disabled, since an empty
    /// `remote` would cover every address.
    ///
    /// The second argument of `resolve` asks for confirmed addresses only:
    /// an allow rule makes an exception to blocks, which a program must not
    /// be able to widen by claiming a name.
    pub fn resolve_domains(
        &mut self,
        mut resolve: impl FnMut(&[crate::dns::DomainPattern], bool) -> Vec<IpAddr>,
    ) {
        for rule in self.rules.iter_mut().filter(|r| !r.matcher.domains.is_empty()) {
            let networks = std::mem::take(&mut rule.matcher.remote);
            for ip in resolve(&rule.matcher.domains, matches!(rule.action, Action::Allow)) {
                let ip = normalize_ip(ip);
                let inside = networks.is_empty() || networks.iter().any(|n| n.contains(&ip));
                if inside && !rule.matcher.remote.iter().any(|n| n.contains(&ip)) {
                    rule.matcher.remote.push(IpNet::from(ip));
                }
            }
            if rule.matcher.remote.is_empty() {
                rule.enabled = false;
            }
        }
    }

    /// Evaluates the rules against one socket. `exhausted_quotas` lists quota
    /// rules whose cap has been reached in the current period; they block.
    pub fn decide(&self, ctx: &MatchCtx<'_>, exhausted_quotas: &[RuleId]) -> Decision {
        let mut d = Decision::default();
        let mut used_up = None;
        for rule in self.enabled().filter(|r| r.matcher.matches(ctx)) {
            match &rule.action {
                Action::Limit { .. } => d.limits.push(rule.id),
                Action::Quota { .. } => {
                    d.quotas.push(rule.id);
                    if exhausted_quotas.contains(&rule.id) && used_up.is_none() {
                        used_up = Some(rule.id);
                    }
                }
                Action::Allow => {
                    d.incoming.get_or_insert(rule.id);
                    d.outgoing.get_or_insert(rule.id);
                }
                Action::Block { direction } => {
                    if matches!(direction, Direction::In | Direction::Both) {
                        d.incoming.get_or_insert(rule.id);
                    }
                    if matches!(direction, Direction::Out | Direction::Both) {
                        d.outgoing.get_or_insert(rule.id);
                    }
                }
            }
        }
        // Used-up quotas come before allow and block rules, in both
        // directions (the firewall puts them first too).
        if let Some(id) = used_up {
            (d.incoming, d.outgoing) = (Some(id), Some(id));
        }
        let blocks = |id: Option<RuleId>| {
            id.filter(|&id| {
                Some(id) == used_up || self.get(id).is_some_and(|r| matches!(r.action, Action::Block { .. }))
            })
        };
        match blocks(d.outgoing).or(blocks(d.incoming)) {
            Some(id) => (d.access_rule, d.blocked) = (Some(id), true),
            None => d.access_rule = d.outgoing.or(d.incoming),
        }
        d
    }

    /// Allow and block rules that can never decide anything, each with the
    /// earlier rule that takes everything it would match: one that always
    /// applies (no schedule or network condition) and covers its matcher,
    /// in every direction it decides.
    pub fn shadowed(&self) -> Vec<(RuleId, RuleId)> {
        let mut out = Vec::new();
        for (i, rule) in self.rules.iter().enumerate() {
            let (incoming, outgoing) = rule.decides();
            if !rule.enabled || !(incoming || outgoing) {
                continue;
            }
            let earlier = self.rules[..i].iter().filter(|e| {
                e.enabled && e.schedule.is_none() && e.network.is_none() && e.matcher.covers(&rule.matcher)
            });
            let (mut by_in, mut by_out) = (None, None);
            for e in earlier {
                let (i, o) = e.decides();
                if i && by_in.is_none() {
                    by_in = Some(e.id);
                }
                if o && by_out.is_none() {
                    by_out = Some(e.id);
                }
            }
            let covered = (!incoming || by_in.is_some()) && (!outgoing || by_out.is_some());
            if let (true, Some(by)) = (covered, if outgoing { by_out } else { by_in }) {
                out.push((rule.id, by));
            }
        }
        out
    }

    /// Whether `decision` blocks traffic in `direction` (`Both`: in both).
    pub fn blocks(&self, decision: &Decision, direction: Direction) -> bool {
        let blocking = |id: Option<RuleId>| {
            id.and_then(|id| self.get(id))
                .is_some_and(|r| matches!(r.action, Action::Block { .. } | Action::Quota { .. }))
        };
        match direction {
            Direction::In => blocking(decision.incoming),
            Direction::Out => blocking(decision.outgoing),
            Direction::Both => blocking(decision.incoming) && blocking(decision.outgoing),
        }
    }
}

fn validate(rule: &Rule) -> Result<(), RuleError> {
    let invalid = |reason: &str| {
        let name = rule.name.chars().take(64).collect();
        Err(RuleError::Invalid { name, reason: reason.to_string() })
    };
    if let Some(previous) = rule.unconfirmed.as_ref().and_then(|u| u.previous.as_deref()) {
        if previous.unconfirmed.is_some() {
            return invalid("an unconfirmed change can't keep another one");
        }
        validate(previous)?;
    }
    let m = &rule.matcher;
    if rule.name.len() > MAX_TEXT
        || m.app.as_ref().is_some_and(|a| a.0.len() > MAX_TEXT)
        || m.domains.iter().any(|d| d.0.len() > MAX_TEXT)
        || rule.network.as_ref().is_some_and(|n| n.names.iter().any(|s| s.len() > MAX_TEXT))
    {
        return invalid(&format!("names, app patterns and domains are at most {MAX_TEXT} bytes"));
    }
    if [m.remote.len(), m.remote_ports.len(), m.local_ports.len(), m.domains.len()]
        .iter()
        .chain(rule.network.as_ref().map(|n| n.names.len()).as_ref())
        .any(|n| *n > MAX_LIST)
    {
        return invalid(&format!("a rule lists at most {MAX_LIST} networks, ports, domains or names"));
    }
    match &rule.action {
        Action::Limit { download: None, upload: None } => {
            invalid("a limit needs a download and/or upload rate")
        }
        Action::Limit { download, upload }
            if download.is_some_and(|r| r.0 == 0) || upload.is_some_and(|r| r.0 == 0) =>
        {
            invalid("a limit rate of 0 would block everything; use a block rule instead")
        }
        Action::Quota { limit, .. } if limit.0 == 0 => invalid("a quota must be larger than 0"),
        Action::Quota { then_limit: Some(r), .. } if r.0 == 0 => {
            invalid("slowing to 0 would block: leave out `then_limit` to block once the quota is used up")
        }
        Action::Quota { .. } if rule.matcher.app.is_none() && rule.matcher.remote.is_empty() => {
            invalid("a quota must be scoped to an app or remote network")
        }
        _ if rule.schedule.as_ref().is_some_and(|s| s.from.is_some() != s.until.is_some()) => {
            invalid("a schedule needs both `from` and `until`, or neither")
        }
        _ if rule.matcher.domains.iter().any(|d| !d.is_valid()) => {
            invalid("domains look like `example.com` or `*.example.com`")
        }
        _ if rule.network.as_ref().is_some_and(|n| n.is_empty()) => {
            invalid("a network condition needs `metered` and/or network `names`")
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ConnKey;

    fn conn(remote: &str, local_port: u16) -> Connection {
        Connection {
            key: ConnKey {
                protocol: Protocol::Tcp,
                local: format!("192.168.1.10:{local_port}").parse().unwrap(),
                remote: Some(remote.parse().unwrap()),
                cookie: 1,
            },
            state: None,
            pid: Some(42),
            uid: Some(1000),
            bytes_sent: None,
            bytes_recv: None,
            rtt_us: None,
            closed: false,
        }
    }

    fn proc_(exe: &str) -> ProcessInfo {
        ProcessInfo { pid: 42, name: "x".into(), exe: Some(exe.into()), uid: Some(1000) }
    }

    fn rule(json: &str) -> Rule {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn ids_and_sizes_are_bounded() {
        let mut set = RuleSet::default();
        let mut r = rule(r#"{"action":{"type":"block"}}"#);
        r.id = u64::MAX;
        let id = set.add(r.clone()).unwrap();
        assert!(id < RESERVED_RULE_IDS, "a reserved id is replaced");
        r.id = RESERVED_RULE_IDS - 1;
        assert_eq!(set.add(r).unwrap(), RESERVED_RULE_IDS - 1);
        assert!(set.add(rule(r#"{"action":{"type":"allow"}}"#)).unwrap() < RESERVED_RULE_IDS - 1);

        let long = "x".repeat(MAX_TEXT + 1);
        let mut set = RuleSet::default();
        for json in [
            format!(r#"{{"name":"{long}","action":{{"type":"allow"}}}}"#),
            format!(r#"{{"match":{{"app":"{long}"}},"action":{{"type":"allow"}}}}"#),
        ] {
            assert!(set.add(rule(&json)).is_err());
        }
        let ports = vec![80u16; MAX_LIST + 1];
        let json = serde_json::json!({"match": {"remote_ports": ports}, "action": {"type": "block"}});
        assert!(set.add(serde_json::from_value(json).unwrap()).is_err());
        for _ in 0..MAX_RULES {
            set.add(rule(r#"{"action":{"type":"allow"}}"#)).unwrap();
        }
        assert!(set.add(rule(r#"{"action":{"type":"allow"}}"#)).is_err(), "at most MAX_RULES");
    }

    #[test]
    fn glob() {
        assert!(glob_match("*", "", false));
        assert!(glob_match("fire*", "firefox", false));
        assert!(glob_match("*fox", "firefox", false));
        assert!(glob_match("f?ref*x", "firefox", false));
        assert!(glob_match("*/bin/*", "/usr/bin/curl", false));
        assert!(!glob_match("fire", "firefox", false));
        assert!(glob_match("STEAM.EXE", "steam.exe", true));
        assert!(!glob_match("STEAM.EXE", "steam.exe", false));
        assert!(glob_match("a*b*c", "axxbyyc", false));
        assert!(!glob_match("a*b*c", "axxbyy", false));
        for text in ["/tmp/*", "/opt/a?b[1]/x", "C:\\Games\\[*]\\a.exe", "[["] {
            let p = glob_escape(text);
            assert!(glob_match(&p, text, false), "{p}");
        }
        assert!(!glob_match(&glob_escape("/tmp/*"), "/tmp/evil", false));
        assert!(!glob_match(&glob_escape("/a?"), "/ab", false));
        assert!(glob_match("/opt/[x]/*", "/opt/[x]/y", false), "other brackets are plain text");
    }

    #[test]
    fn app_patterns() {
        let p = proc_("/usr/lib/firefox/firefox");
        assert!(AppPattern("firefox".into()).matches_process(&p));
        assert!(AppPattern("Fire*".into()).matches_process(&p));
        assert!(AppPattern("/usr/lib/*/firefox".into()).matches_process(&p));
        assert!(!AppPattern("/usr/bin/firefox".into()).matches_process(&p));
        assert!(!AppPattern("chrome".into()).matches_process(&p));
    }

    #[test]
    fn matcher_fields() {
        let c = conn("1.2.3.4:443", 50000);
        let p = proc_("/usr/bin/curl");
        let ctx = MatchCtx { conn: &c, process: Some(&p) };
        let m = |json: &str| serde_json::from_str::<Matcher>(json).unwrap().matches(&ctx);
        assert!(m("{}"));
        assert!(m(r#"{"app": "curl", "remote": ["1.2.0.0/16"], "remote_ports": [443]}"#));
        assert!(m(r#"{"remote_ports": ["400-500"], "protocol": "tcp", "uid": 1000}"#));
        assert!(!m(r#"{"protocol": "udp"}"#));
        assert!(!m(r#"{"remote": ["10.0.0.0/8"]}"#));
        assert!(!m(r#"{"local_ports": [80]}"#));
        assert!(!m(r#"{"uid": 0}"#));
        assert!(!m(r#"{"app": "wget"}"#));
        // No process info: app matchers cannot match.
        let anon = MatchCtx { conn: &c, process: None };
        assert!(!serde_json::from_str::<Matcher>(r#"{"app":"curl"}"#).unwrap().matches(&anon));
    }

    #[test]
    fn v4_mapped_remote_matches_v4_net() {
        let c = conn("[::ffff:10.1.2.3]:80", 1);
        let ctx = MatchCtx { conn: &c, process: None };
        let m: Matcher = serde_json::from_str(r#"{"remote": ["10.0.0.0/8"]}"#).unwrap();
        assert!(m.matches(&ctx));
    }

    #[test]
    fn first_access_rule_wins_and_limits_stack() {
        let set = RuleSet::new(vec![
            rule(r#"{"name":"cap all","action":{"type":"limit","download":"10MB/s"}}"#),
            rule(r#"{"name":"lan ok","match":{"remote":["1.2.3.0/24"]},"action":{"type":"allow"}}"#),
            rule(r#"{"name":"no curl","match":{"app":"curl"},"action":{"type":"block"}}"#),
            rule(r#"{"name":"curl slow","match":{"app":"curl"},"action":{"type":"limit","upload":"1MB/s"}}"#),
        ])
        .unwrap();
        let p = proc_("/usr/bin/curl");

        let lan = conn("1.2.3.4:443", 1);
        let d = set.decide(&MatchCtx { conn: &lan, process: Some(&p) }, &[]);
        assert_eq!(d.access_rule, Some(2));
        assert!(!d.blocked);
        assert_eq!(d.limits, vec![1, 4]);

        let wan = conn("8.8.8.8:443", 1);
        let d = set.decide(&MatchCtx { conn: &wan, process: Some(&p) }, &[]);
        assert_eq!(d.access_rule, Some(3));
        assert!(d.blocked);
    }

    #[test]
    fn disabled_rules_are_ignored() {
        let set =
            RuleSet::new(vec![rule(r#"{"enabled":false,"match":{"app":"curl"},"action":{"type":"block"}}"#)])
                .unwrap();
        let (c, p) = (conn("8.8.8.8:443", 1), proc_("/usr/bin/curl"));
        assert!(!set.decide(&MatchCtx { conn: &c, process: Some(&p) }, &[]).blocked);
    }

    #[test]
    fn exhausted_quota_blocks() {
        let set = RuleSet::new(vec![
            rule(r#"{"match":{"app":"curl"},"action":{"type":"quota","limit":"1GB","period":"day"}}"#),
            rule(r#"{"action":{"type":"allow"}}"#),
        ])
        .unwrap();
        let (c, p) = (conn("8.8.8.8:443", 1), proc_("/usr/bin/curl"));
        let ctx = MatchCtx { conn: &c, process: Some(&p) };
        let d = set.decide(&ctx, &[]);
        assert!(!d.blocked);
        assert_eq!(d.quotas, vec![1]);
        let d = set.decide(&ctx, &[1]);
        assert!(d.blocked);
        assert_eq!(d.access_rule, Some(1));
    }

    #[test]
    fn validation_and_ids() {
        let mut set = RuleSet::default();
        assert!(set.add(rule(r#"{"action":{"type":"limit"}}"#)).is_err());
        assert!(set.add(rule(r#"{"action":{"type":"limit","download":0}}"#)).is_err());
        assert!(set.add(rule(r#"{"action":{"type":"quota","limit":"1GB","period":"day"}}"#)).is_err());
        assert_eq!(set.add(rule(r#"{"id":7,"action":{"type":"allow"}}"#)).unwrap(), 7);
        assert_eq!(set.add(rule(r#"{"id":7,"action":{"type":"allow"}}"#)).unwrap(), 8);
        assert_eq!(set.add(rule(r#"{"action":{"type":"allow"}}"#)).unwrap(), 9);
        set.remove(8).unwrap();
        assert_eq!(set.remove(8), Err(RuleError::NotFound(8)));
    }

    #[test]
    fn schedules() {
        let s: Schedule =
            serde_json::from_str(r#"{"days":["mon","tue"],"from":"09:00","until":"17:30"}"#).unwrap();
        assert!(s.active(Day::Mon, 9 * 60));
        assert!(s.active(Day::Tue, 17 * 60 + 29));
        assert!(!s.active(Day::Tue, 17 * 60 + 30));
        assert!(!s.active(Day::Wed, 12 * 60));
        assert!(!s.active(Day::Mon, 8 * 60 + 59));

        // Overnight, starting Friday: covers Fri 23:00 and Sat 05:00, not Fri 05:00.
        let night: Schedule =
            serde_json::from_str(r#"{"days":["fri"],"from":"22:00","until":"06:00"}"#).unwrap();
        assert!(night.active(Day::Fri, 23 * 60));
        assert!(night.active(Day::Sat, 5 * 60));
        assert!(!night.active(Day::Fri, 5 * 60));
        assert!(!night.active(Day::Sat, 23 * 60));

        let weekend: Schedule = serde_json::from_str(r#"{"days":["sat","sun"]}"#).unwrap();
        assert!(weekend.active(Day::Sun, 0) && !weekend.active(Day::Mon, 600));
        assert_eq!(Day::Mon.prev(), Day::Sun);
        assert_eq!("Wednesday".parse::<Day>(), Ok(Day::Wed));
        assert_eq!("sat".parse::<Day>(), Ok(Day::Sat));
        assert!("su".parse::<Day>().is_err() && "funday".parse::<Day>().is_err());

        assert_eq!("24:00".parse::<TimeOfDay>().unwrap().0, 1440);
        for bad in ["24:01", "9", "09:60", "ab:cd"] {
            assert!(bad.parse::<TimeOfDay>().is_err(), "{bad}");
        }
        assert_eq!(serde_json::to_string(&TimeOfDay(9 * 60 + 5)).unwrap(), r#""09:05""#);
    }

    #[test]
    fn summaries() {
        let r = rule(
            r#"{"match":{"app":"steam","protocol":"tcp","remote_ports":[443,"27000-27100"]},"action":{"type":"limit","download":"1MB/s"},"schedule":{"days":["fri","mon","tue","wed","thu"],"from":"09:00","until":"17:00"}}"#,
        );
        assert_eq!(r.action_summary(), "limit down 1.00 MB/s");
        assert_eq!(r.scope_summary(), "app steam · TCP · port 443,27000-27100 · weekdays 09:00-17:00");
        let q = rule(
            r#"{"action":{"type":"quota","limit":"20GB","period":"month","direction":"in"},"match":{"remote":["10.0.0.0/8"]},"schedule":{"days":["sat"]}}"#,
        );
        assert_eq!(q.action_summary(), "quota 20.00 GB per month incoming");
        let slow = rule(
            r#"{"match":{"app":"steam"},"action":{"type":"quota","limit":"20GB","period":"month","then_limit":"100kB/s"}}"#,
        );
        assert_eq!(slow.action_summary(), "quota 20.00 GB per month, then 100.00 kB/s");
        let mut set = RuleSet::default();
        set.add(slow.clone()).unwrap();
        let mut stop = slow;
        stop.action = match stop.action {
            Action::Quota { limit, period, direction, .. } => {
                Action::Quota { limit, period, direction, then_limit: Some(Rate(0)) }
            }
            other => other,
        };
        assert!(set.add(stop).is_err(), "slowing to nothing is a block in disguise");
        assert_eq!(q.scope_summary(), "all apps · to 10.0.0.0/8 · Sat");
    }

    #[test]
    fn effective_rules_follow_schedules() {
        let set = RuleSet::new(vec![rule(
            r#"{"match":{"app":"steam"},"action":{"type":"block"},"schedule":{"days":["mon"],"from":"09:00","until":"17:00"}}"#,
        )])
        .unwrap();
        let net = crate::network::Network::default();
        assert_eq!(set.effective_at(Day::Mon, 600, &net).enabled().count(), 1);
        assert_eq!(set.effective_at(Day::Mon, 1200, &net).enabled().count(), 0);
        assert!(set.rules[0].enabled, "the stored rule is untouched");
        let half = r#"{"action":{"type":"allow"},"schedule":{"from":"09:00"}}"#;
        assert!(RuleSet::default().add(rule(half)).is_err());
    }

    #[test]
    fn each_direction_is_decided_like_the_firewall_does() {
        let set = RuleSet::new(vec![
            rule(r#"{"id":1,"action":{"type":"block","direction":"in"}}"#),
            rule(r#"{"id":2,"match":{"remote":["10.0.0.0/8"]},"action":{"type":"allow"}}"#),
            rule(r#"{"id":3,"action":{"type":"block","direction":"out"}}"#),
            rule(r#"{"id":4,"match":{"remote":["192.0.2.0/24"]},"action":{"type":"quota","limit":10,"period":"day"}}"#),
        ])
        .unwrap();
        let decide = |remote: &str, exhausted: &[RuleId]| {
            let c = conn(remote, 5000);
            set.decide(&MatchCtx { conn: &c, process: None }, exhausted)
        };
        // Rule 1 blocks incoming only; outgoing goes on to rule 2.
        let lan = decide("10.1.2.3:443", &[]);
        assert_eq!(
            (lan.incoming, lan.outgoing, lan.access_rule, lan.blocked),
            (Some(1), Some(2), Some(1), true)
        );
        assert!(set.blocks(&lan, Direction::In) && !set.blocks(&lan, Direction::Out));
        // Elsewhere rule 3 decides outgoing.
        let wan = decide("8.8.8.8:443", &[]);
        assert_eq!((wan.incoming, wan.outgoing, wan.access_rule), (Some(1), Some(3), Some(3)));
        assert!(set.blocks(&wan, Direction::Both));
        // A used-up quota comes first, both ways.
        let capped = decide("192.0.2.1:443", &[4]);
        assert_eq!((capped.incoming, capped.outgoing, capped.access_rule), (Some(4), Some(4), Some(4)));
        // Nothing decides: allowed by default.
        let none = RuleSet::new(vec![]).unwrap();
        let c = conn("8.8.8.8:443", 5000);
        let d = none.decide(&MatchCtx { conn: &c, process: None }, &[]);
        assert_eq!((d.access_rule, d.blocked, d.incoming), (None, false, None));
    }

    #[test]
    fn rules_that_never_decide_are_found() {
        let set = RuleSet::new(vec![
            rule(r#"{"id":1,"match":{"app":"firefox"},"action":{"type":"allow"}}"#),
            rule(r#"{"id":2,"match":{"app":"firefox","remote":["10.0.0.0/8"]},"action":{"type":"block"}}"#),
            rule(r#"{"id":3,"match":{"remote":["192.168.0.0/16"]},"action":{"type":"block","direction":"in"}}"#),
            rule(r#"{"id":4,"match":{"remote":["192.168.1.0/24"],"remote_ports":[443]},"action":{"type":"block"}}"#),
            rule(r#"{"id":5,"match":{"remote":["192.168.1.0/24"]},"action":{"type":"block","direction":"in"}}"#),
            rule(r#"{"id":6,"match":{"app":"steam"},"action":{"type":"block"},"schedule":{"days":["sat"]}}"#),
            rule(r#"{"id":7,"match":{"app":"steam"},"action":{"type":"allow"}}"#),
            rule(r#"{"id":8,"match":{"app":"firefox"},"action":{"type":"limit","download":1000}}"#),
            rule(r#"{"id":9,"match":{"app":"*fox"},"action":{"type":"block"}}"#),
        ])
        .unwrap();
        // 2: firefox is always allowed first. 5: rule 3 already decides
        // incoming for that network. 4 blocks outgoing too, which 3 leaves:
        // not shadowed. 7: rule 6 has a schedule. 8 is a limit. 9: a glob
        // can't be compared.
        assert_eq!(set.shadowed(), [(2, 1), (5, 3)]);
    }

    #[test]
    fn domain_rules_become_addresses() {
        use crate::dns::DomainPattern;
        let mut set = RuleSet::new(vec![
            rule(r#"{"match":{"domains":["ads.example"]},"action":{"type":"block"}}"#),
            rule(r#"{"match":{"domains":["unknown.example"]},"action":{"type":"block"}}"#),
            rule(
                r#"{"match":{"domains":["cdn.example"],"remote":["10.0.0.0/8"]},"action":{"type":"allow"}}"#,
            ),
        ])
        .unwrap();
        assert_eq!(set.rules[0].scope_summary(), "all apps · domain ads.example");
        let unresolved = conn("192.0.2.1:443", 5000);
        let ctx = MatchCtx { conn: &unresolved, process: None };
        assert!(!set.rules[1].matcher.matches(&ctx), "an unresolved domain matches nothing");
        set.resolve_domains(|d: &[DomainPattern], _| match d[0].0.as_str() {
            "ads.example" => vec!["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()],
            "cdn.example" => vec!["10.1.2.3".parse().unwrap(), "192.0.2.9".parse().unwrap()],
            _ => vec![],
        });
        assert_eq!(set.rules[0].matcher.remote.len(), 2);
        assert!(set.rules[0].matcher.matches(&ctx));
        assert!(!set.rules[1].enabled, "disabled until its domain resolves");
        // Domain and networks: an answer for the domain inside the networks.
        let cdn: Vec<String> = set.rules[2].matcher.remote.iter().map(|n| n.to_string()).collect();
        assert_eq!(cdn, ["10.1.2.3/32"], "both conditions hold");
        let elsewhere = conn("10.9.9.9:443", 5000);
        assert!(!set.rules[2].matcher.matches(&MatchCtx { conn: &elsewhere, process: None }));
        let mut outside = RuleSet::new(vec![rule(
            r#"{"match":{"domains":["cdn.example"],"remote":["172.16.0.0/12"]},"action":{"type":"allow"}}"#,
        )])
        .unwrap();
        outside.resolve_domains(|_: &[DomainPattern], confirmed| {
            assert!(confirmed, "an allow rule");
            vec!["10.1.2.3".parse().unwrap()]
        });
        assert!(!outside.rules[0].enabled, "no answer inside the networks: matches nothing");
        assert!(RuleSet::default()
            .add(rule(r#"{"match":{"domains":["bad domain"]},"action":{"type":"block"}}"#))
            .is_err());
    }

    #[test]
    fn effective_rules_follow_the_network() {
        use crate::network::Network;
        let set = RuleSet::new(vec![rule(
            r#"{"match":{"app":"steam"},"action":{"type":"block"},"network":{"metered":true}}"#,
        )])
        .unwrap();
        let hotspot = Network { name: Some("Pixel".into()), metered: true };
        let home = Network { name: Some("Home".into()), metered: false };
        assert_eq!(set.effective_at(Day::Mon, 600, &hotspot).enabled().count(), 1);
        assert_eq!(set.effective_at(Day::Mon, 600, &home).enabled().count(), 0);
        assert_eq!(set.rules[0].scope_summary(), "app steam · on metered networks");
        let empty = r#"{"action":{"type":"block"},"network":{}}"#;
        assert!(RuleSet::default().add(rule(empty)).is_err());
    }

    #[test]
    fn port_ranges() {
        assert_eq!("80".parse::<PortRange>().unwrap(), PortRange { start: 80, end: 80 });
        assert_eq!("1-1024".parse::<PortRange>().unwrap(), PortRange { start: 1, end: 1024 });
        assert!("90-80".parse::<PortRange>().is_err());
        assert!("70000".parse::<PortRange>().is_err());
        let json =
            serde_json::to_string(&vec![PortRange { start: 1, end: 2 }, PortRange { start: 5, end: 5 }])
                .unwrap();
        assert_eq!(json, r#"["1-2",5]"#);
    }
}
