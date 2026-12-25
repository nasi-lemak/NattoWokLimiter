//! Rules in plain words, for people rather than for a terminal.

use nwl_core::api::AppView;
use nwl_core::model::{Direction, Protocol};
use nwl_core::rate::{format_bytes, Rate};
use nwl_core::rules::{glob_escape, Action, Day, Matcher, Period, Rule, Schedule};
use std::collections::HashMap;

/// Display names by the pattern a rule for just that app has.
#[derive(Default)]
pub struct Names(HashMap<String, String>);

impl Names {
    pub fn of(apps: &[AppView]) -> Self {
        Names(apps.iter().map(|a| (glob_escape(&a.app.0), a.name.clone())).collect())
    }

    /// Who a rule is about: an app's name, or what the pattern selects.
    pub fn who(&self, m: &Matcher) -> Who {
        let Some(pattern) = m.app.as_ref().map(|a| a.0.as_str()) else { return Who::Everyone };
        if let Some(name) = self.0.get(pattern) {
            return Who::App(name.clone());
        }
        match literal(pattern) {
            Some(path) => Who::App(path.rsplit(['/', '\\']).next().unwrap_or(&path).to_string()),
            None => Who::Matching(pattern.to_string()),
        }
    }
}

pub enum Who {
    Everyone,
    App(String),
    /// Every program a pattern matches.
    Matching(String),
}

/// The text a pattern stands for when it has no wildcards.
pub fn literal(pattern: &str) -> Option<String> {
    let mut out = String::with_capacity(pattern.len());
    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '[' if chars.get(i + 2) == Some(&']') && matches!(chars[i + 1], '*' | '?' | '[') => {
                out.push(chars[i + 1]);
                i += 3;
            }
            '*' | '?' => return None,
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    Some(out)
}

/// `2 MB` rather than `2.00 MB`.
pub fn short_bytes(n: u64) -> String {
    let text = format_bytes(n);
    match text.split_once(' ') {
        Some((number, unit)) if number.contains('.') => {
            format!("{} {unit}", number.trim_end_matches('0').trim_end_matches('.'))
        }
        _ => text,
    }
}

/// Three digits, for numbers that change all the time: "138 kB", "2.93 MB".
pub fn live_bytes(n: u64) -> String {
    let text = format_bytes(n);
    match text.split_once(' ') {
        Some((number, unit)) if number.contains('.') => {
            let v: f64 = number.parse().unwrap_or(0.0);
            let digits = match v {
                v if v >= 99.95 => 0,
                v if v >= 9.995 => 1,
                _ => 2,
            };
            format!("{v:.digits$} {unit}")
        }
        _ => text,
    }
}

pub fn short_rate(r: Rate) -> String {
    format!("{}/s", short_bytes(r.0))
}

/// "↓ 2 MB/s  ↑ 500 kB/s".
pub fn arrows(download: Option<Rate>, upload: Option<Rate>) -> String {
    let part = |arrow: &str, r: Option<Rate>| r.map(|r| format!("{arrow} {}", short_rate(r)));
    [part("↓", download), part("↑", upload)].into_iter().flatten().collect::<Vec<_>>().join("  ")
}

pub fn period(p: Period) -> &'static str {
    match p {
        Period::Day => "day",
        Period::Week => "week",
        Period::Month => "month",
    }
}

/// When something ends: "15:20" today, "Fri 1 Jan" at a midnight,
/// "Fri 1 Jan 15:20" otherwise.
pub fn moment(unix: i64) -> String {
    let Some(t) = chrono::DateTime::from_timestamp(unix, 0) else { return String::new() };
    let t = t.with_timezone(&chrono::Local);
    let now = chrono::Local::now().date_naive();
    let today = t.date_naive() == now;
    if now.succ_opt() == Some(t.date_naive()) && t.format("%H:%M").to_string() == "00:00" {
        return "midnight".into();
    }
    let format = match t.format("%H:%M").to_string().as_str() {
        _ if today => "%H:%M",
        "00:00" => "%a %-d %b",
        _ => "%a %-d %b %H:%M",
    };
    t.format(format).to_string()
}

/// The same after a verb: "at 14:00", "at midnight", "Sat 26 Dec".
pub fn at_moment(unix: i64) -> String {
    let text = moment(unix);
    let day = text.starts_with(|c: char| c.is_uppercase());
    if day {
        text
    } else {
        format!("at {text}")
    }
}

fn list<T: ToString>(items: &[T]) -> String {
    const MOST: usize = 3;
    let shown: Vec<String> = items.iter().take(MOST).map(T::to_string).collect();
    match items.len().saturating_sub(MOST) {
        0 => shown.join(", "),
        more => format!("{} and {more} more", shown.join(", ")),
    }
}

/// "on weekdays, 09:00–17:00".
pub fn schedule(s: &Schedule) -> String {
    let mut days = s.days.clone();
    days.sort();
    days.dedup();
    let names = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let days = match days.as_slice() {
        [] => "every day".to_string(),
        d if d == Day::ALL => "every day".to_string(),
        d if d == &Day::ALL[..5] => "on weekdays".to_string(),
        d if d == &Day::ALL[5..] => "at weekends".to_string(),
        d => format!("on {}", d.iter().map(|d| names[*d as usize]).collect::<Vec<_>>().join(", ")),
    };
    match (s.from, s.until) {
        (Some(from), Some(until)) => {
            let next = if from > until { " (the next day)" } else { "" };
            format!("{days}, {from}–{until}{next}")
        }
        _ => days,
    }
}

/// The hosts, ports and protocol a rule narrows itself to: "example.com on
/// port 443 over UDP". The first part is the hosts alone.
fn target(m: &Matcher) -> (String, String) {
    let mut hosts: Vec<String> = m.domains.iter().map(|d| d.to_string()).collect();
    hosts.extend(m.remote.iter().map(|n| {
        let single = n.prefix_len() == n.max_prefix_len();
        if single {
            n.addr().to_string()
        } else {
            n.to_string()
        }
    }));
    let mut rest = String::new();
    if !m.remote_ports.is_empty() {
        let s = if m.remote_ports.len() == 1 && m.remote_ports[0].start == m.remote_ports[0].end {
            ""
        } else {
            "s"
        };
        rest += &format!(" on port{s} {}", list(&m.remote_ports));
    }
    if !m.local_ports.is_empty() {
        rest += &format!(" on local port {}", list(&m.local_ports));
    }
    if let Some(p) = m.protocol {
        rest += match p {
            Protocol::Tcp => " over TCP",
            Protocol::Udp => " over UDP",
        };
    }
    (list(&hosts), rest)
}

/// What a rule does, as a sentence without its full stop: "Steam downloads
/// at most 2 MB/s, on weekdays, 09:00–17:00".
pub fn sentence(rule: &Rule, names: &Names) -> String {
    let m = &rule.matcher;
    let who = names.who(m);
    let (hosts, rest) = target(m);
    let name = match &who {
        Who::Everyone => "Every app".to_string(),
        Who::App(n) => n.clone(),
        Who::Matching(p) => format!("Any program matching “{p}”"),
    };
    let mut out = match &rule.action {
        Action::Block { direction: Direction::Both } => {
            let what = if hosts.is_empty() { "use the network".into() } else { format!("reach {hosts}") };
            match who {
                Who::Everyone => format!("No app can {what}{rest}"),
                Who::Matching(p) => format!("No program matching “{p}” can {what}{rest}"),
                Who::App(n) => format!("{n} can't {what}{rest}"),
            }
        }
        Action::Block { direction } => {
            let (way, link, host) = match direction {
                Direction::In => ("receive", "from", "anything"),
                _ => ("send", "to", "anything"),
            };
            let hosts = if hosts.is_empty() { String::new() } else { format!(" {link} {hosts}") };
            match who {
                Who::Everyone => format!("No app can {way} {host}{hosts}{rest}"),
                _ => format!("{name} can't {way} {host}{hosts}{rest}"),
            }
        }
        Action::Allow => {
            let what = if hosts.is_empty() { "use the network".into() } else { format!("reach {hosts}") };
            format!("{name} may {what}{rest}")
        }
        Action::Limit { download, upload } => {
            // One budget for everything the rule matches.
            let (who, s) = match &who {
                Who::App(n) => (n.clone(), "s"),
                Who::Everyone => ("All apps together".into(), ""),
                Who::Matching(p) => (format!("Programs matching “{p}” together"), ""),
            };
            let part =
                |verb: &str, r: &Option<Rate>| r.map(|r| format!("{verb}{s} at most {}", short_rate(r)));
            let parts: Vec<String> =
                [part("download", download), part("upload", upload)].into_iter().flatten().collect();
            let with = if hosts.is_empty() { String::new() } else { format!(" with {hosts}") };
            format!("{who} {}{with}{rest}", parts.join(" and "))
        }
        Action::Quota { limit, period: p, direction, then_limit } => {
            let verb = match direction {
                Direction::Both => "use",
                Direction::In => "download",
                Direction::Out => "upload",
            };
            let with = if hosts.is_empty() { String::new() } else { format!(" with {hosts}") };
            let then = match then_limit {
                Some(r) => format!("slowed to {}", short_rate(*r)),
                None => "blocked".into(),
            };
            let p = period(*p);
            format!(
                "{name} may {verb} {} a {p}{with}{rest}; after that it's {then} until the {p} ends",
                short_bytes(limit.0)
            )
        }
    };
    if let Some(uid) = m.uid {
        out += &format!(", for user {uid}");
    }
    if let Some(s) = &rule.schedule {
        out += &format!(", {}", schedule(s));
    }
    if let Some(n) = &rule.network {
        let kind = match n.metered {
            Some(true) => "metered networks",
            Some(false) => "networks that aren't metered",
            None => "",
        };
        let named: Vec<String> = n.names.iter().map(|n| format!("“{n}”")).collect();
        let named = list(&named);
        out += &match (kind, named.is_empty()) {
            ("", _) => format!(", on {named}"),
            (kind, true) => format!(", on {kind}"),
            (kind, false) => format!(", on {named} and only on {kind}"),
        };
    }
    if let Some(t) = rule.expires_at {
        out += &format!(", until {}", moment(t));
    }
    out
}

/// A rule's title: its name, or what it does.
pub fn title(rule: &Rule, names: &Names) -> String {
    if rule.name.is_empty() {
        sentence(rule, names)
    } else {
        rule.name.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_read_as_sentences() {
        let names = Names([("/opt/steam/steam".to_string(), "Steam".to_string())].into());
        let say = |json: &str| sentence(&serde_json::from_str(json).unwrap(), &names);
        for (json, words) in [
            (
                r#"{"match":{"app":"/opt/steam/steam"},"action":{"type":"block"}}"#,
                "Steam can't use the network",
            ),
            (r#"{"action":{"type":"block"}}"#, "No app can use the network"),
            (
                r#"{"match":{"app":"*sync*"},"action":{"type":"block"}}"#,
                "No program matching “*sync*” can use the network",
            ),
            (
                r#"{"match":{"app":"curl","domains":["example.com"],"remote_ports":[443]},"action":{"type":"block"}}"#,
                "curl can't reach example.com on port 443",
            ),
            (
                r#"{"match":{"app":"/usr/bin/curl"},"action":{"type":"block","direction":"in"}}"#,
                "curl can't receive anything",
            ),
            (
                r#"{"match":{"app":"/opt/steam/steam"},"action":{"type":"limit","download":2000000,"upload":500000},
                    "schedule":{"days":["mon","tue","wed","thu","fri"],"from":"09:00","until":"17:00"}}"#,
                "Steam downloads at most 2 MB/s and uploads at most 500 kB/s, on weekdays, 09:00–17:00",
            ),
            (
                r#"{"action":{"type":"limit","download":2000000},"network":{"metered":true}}"#,
                "All apps together download at most 2 MB/s, on metered networks",
            ),
            (
                r#"{"match":{"app":"curl"},"action":{"type":"quota","limit":5000000000,"period":"month","then_limit":100000}}"#,
                "curl may use 5 GB a month; after that it's slowed to 100 kB/s until the month ends",
            ),
            (
                r#"{"match":{"remote":["10.0.0.0/8","1.2.3.4/32"],"protocol":"udp"},"action":{"type":"allow"}}"#,
                "Every app may reach 10.0.0.0/8, 1.2.3.4 over UDP",
            ),
        ] {
            assert_eq!(say(json), words);
        }
    }

    #[test]
    fn patterns_without_wildcards_are_literal() {
        assert_eq!(literal("/usr/bin/curl").as_deref(), Some("/usr/bin/curl"));
        assert_eq!(literal("/tmp/[*]").as_deref(), Some("/tmp/*"));
        assert_eq!(literal("/opt/*"), None);
    }

    #[test]
    fn live_numbers_have_three_digits() {
        let text = |n| live_bytes(n);
        assert_eq!(text(138_690), "139 kB");
        assert_eq!(text(2_934_000), "2.93 MB");
        assert_eq!(text(13_610_000), "13.6 MB");
        assert_eq!(text(874), "874 B");
    }

    #[test]
    fn overnight_hours_say_so() {
        let s: Schedule = serde_json::from_str(r#"{"from":"22:00","until":"06:00"}"#).unwrap();
        assert_eq!(schedule(&s), "every day, 22:00–06:00 (the next day)");
    }
}
