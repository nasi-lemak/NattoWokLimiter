//! What is in force for an app right now, in a few words: shown in the
//! window and the tray. A status never claims more than is true: when rules
//! are paused, failing or not enforceable here, that is what it says.

use crate::actions::Target;
use crate::data::Data;
use crate::words::{self, arrows, live_bytes, moment, short_bytes};
use nwl_core::api::{AppView, IdleReason, Role};
use nwl_core::model::Direction;
use nwl_core::quota::QuotaStatus;
use nwl_core::rate::Rate;
use nwl_core::rules::{glob_escape, Action, Period, Rule};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// Nothing special.
    Quiet,
    /// Restricted as asked.
    Set,
    /// Close to a limit, or not (fully) in force.
    Warn,
    /// Cut off.
    Stop,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AppStatus {
    /// "Blocked", "Limited", "No limits"…
    pub text: String,
    /// Until when, how fast, or why.
    pub detail: String,
    pub tone: Tone,
    /// The rule responsible, if one is.
    pub rule: Option<u64>,
    /// The app's fullest quota.
    pub quota: Option<QuotaStatus>,
}

/// Whether a rule is in force as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Force {
    Yes,
    /// Sent to the firewall, not confirmed yet.
    Applying,
    Paused,
    /// This computer (or this run of the service) only watches.
    WatchOnly,
    /// This rule, or part of it, isn't supported here.
    Gap(String),
    /// The last update failed.
    Failing(String),
}

pub fn force(d: &Data, rule: u64) -> Force {
    let Some(o) = &d.overview else { return Force::Yes };
    let e = &o.status;
    let gap = || e.gaps.iter().find(|g| g.rule == rule).map(|g| g.reason.clone());
    if e.paused {
        Force::Paused
    } else if !e.enforcing {
        Force::WatchOnly
    } else if let (Some(error), true) = (&e.error, e.policy_version != e.applied_version) {
        Force::Failing(error.clone())
    } else if let Some(reason) = gap() {
        Force::Gap(reason)
    } else if e.policy_version != e.applied_version {
        Force::Applying
    } else {
        Force::Yes
    }
}

/// Why a rule that is on isn't in effect now.
pub fn idle(d: &Data, rule: u64) -> Option<&'static str> {
    let idle = &d.overview.as_ref()?.idle;
    idle.iter().find(|i| i.rule == rule).map(|i| match i.reason {
        IdleReason::Schedule => "outside its hours",
        IdleReason::Network => "not on this network",
        IdleReason::NoAddress => "starts when an app looks up its address",
    })
}

/// Covers all of an app's traffic, not some hosts or ports (for a member:
/// all of their own).
fn app_wide(d: &Data, r: &Rule) -> bool {
    let m = &r.matcher;
    let mine = d.session.as_ref().filter(|s| s.role == Role::Member).and_then(|s| s.uid);
    m.app.is_some()
        && (m.uid.is_none() || m.uid == mine)
        && m.protocol.is_none()
        && m.remote.is_empty()
        && m.remote_ports.is_empty()
        && m.local_ports.is_empty()
        && m.domains.is_empty()
}

/// Whether the rule is about this app and no other one listed.
pub fn only_for(d: &Data, r: &Rule, a: &AppView) -> bool {
    let Some(pattern) = &r.matcher.app else { return false };
    if pattern.0 == glob_escape(&a.app.0) {
        return true;
    }
    let shared = |b: &AppView| b.app != a.app && (b.rules.contains(&r.id) || b.off_rules.contains(&r.id));
    words::literal(&pattern.0).is_some() && !d.apps().iter().any(shared)
}

/// The rule of one kind that quick actions change: about all of this app's
/// traffic and nothing else, without conditions. One that is on before one
/// that is off.
fn own(d: &Data, a: &AppView, kind: fn(&Action) -> bool) -> Option<Rule> {
    let mine = |r: &&Rule| {
        (a.rules.contains(&r.id) || a.off_rules.contains(&r.id))
            && kind(&r.action)
            && app_wide(d, r)
            && r.schedule.is_none()
            && r.network.is_none()
            && d.may_change(r)
            && only_for(d, r, a)
    };
    let mut rules: Vec<&Rule> = d.rules.iter().filter(mine).collect();
    rules.sort_by_key(|r| !r.enabled);
    rules.first().map(|r| (*r).clone())
}

pub fn own_quota(d: &Data, a: &AppView) -> Option<Rule> {
    own(d, a, |x| matches!(x, Action::Quota { .. }))
}

/// The app and its own rules, for a quick action.
pub fn target(d: &Data, a: &AppView) -> Target {
    Target {
        app: a.app.clone(),
        name: a.name.clone(),
        block: own(d, a, |x| matches!(x, Action::Block { direction: Direction::Both })),
        limit: own(d, a, |x| matches!(x, Action::Limit { .. })),
    }
}

/// "1.2 GB of 5 GB".
fn quota_short(q: &QuotaStatus) -> String {
    format!("{} of {}", live_bytes(q.used), short_bytes(q.limit))
}

/// "1.2 GB of 5 GB today".
pub fn quota_text(q: &QuotaStatus) -> String {
    let when = match q.period {
        Period::Day => "today",
        Period::Week => "this week",
        Period::Month => "this month",
    };
    format!("{} {when}", quota_short(q))
}

pub fn percent(q: &QuotaStatus) -> u64 {
    (q.used as u128 * 100 / q.limit.max(1) as u128).min(100) as u64
}

pub fn app_status(d: &Data, a: &AppView) -> AppStatus {
    let rules: Vec<&Rule> = d.rules.iter().filter(|r| a.rules.contains(&r.id)).collect();
    let (now, later): (Vec<&Rule>, Vec<&Rule>) = rules.into_iter().partition(|r| idle(d, r.id).is_none());
    let quotas = d.overview.as_ref().map(|o| o.quotas.as_slice()).unwrap_or_default();
    let fullness = |q: &&QuotaStatus| q.used as f64 / q.limit.max(1) as f64;
    let quota = quotas
        .iter()
        .filter(|q| now.iter().any(|r| r.id == q.rule))
        .max_by(|a, b| fullness(a).total_cmp(&fullness(b)))
        .cloned();
    let status = |text: &str, detail: String, tone: Tone, rule: Option<u64>| AppStatus {
        text: text.into(),
        detail,
        tone,
        rule,
        quota: quota.clone(),
    };
    // What to say instead when the rule isn't in force: `kind` is the rule's
    // ("Block"), `not` what doesn't happen ("Not blocked").
    let honest = |s: AppStatus, kind: &str, not: &str| {
        let Some(id) = s.rule else { return s };
        let (text, detail) = match force(d, id) {
            Force::Yes => return s,
            Force::Applying => (format!("{kind}: applying…"), s.detail),
            Force::Paused => (format!("{kind} paused"), "all rules are paused".to_string()),
            Force::WatchOnly => (not.to_string(), "rules aren't enforced here".into()),
            Force::Gap(why) => ("Not fully enforced".into(), why),
            Force::Failing(_) => (not.to_string(), "the last change couldn't be applied".into()),
        };
        AppStatus { text, detail, tone: Tone::Warn, ..s }
    };

    if a.waiting {
        let paused = d.overview.as_ref().is_some_and(|o| o.status.paused || !o.status.enforcing);
        return if paused {
            status("Not held", "rules aren't in force".into(), Tone::Warn, None)
        } else {
            status("On hold", "waiting for your answer".into(), Tone::Warn, None)
        };
    }
    if let Some(id) = a.blocked_by {
        let rule = d.rule(Some(id));
        if let Some(q) = quotas.iter().find(|q| q.rule == id) {
            let until = q.forecast.resets_at.map(|t| format!("blocked until {}", moment(t)));
            let s = status("Quota used up", until.unwrap_or("blocked".into()), Tone::Stop, Some(id));
            return honest(s, "Quota", "Not blocked");
        }
        let detail = match rule {
            Some(r) if r.expires_at.is_some() => {
                format!("until {}", moment(r.expires_at.unwrap_or_default()))
            }
            Some(r) if r.schedule.is_some() => "by a schedule".into(),
            Some(r) if r.matcher.app.is_none() => "with every other app".into(),
            Some(r) if !only_for(d, r, a) => "with other apps".into(),
            _ => String::new(),
        };
        return honest(status("Blocked", detail, Tone::Stop, Some(id)), "Block", "Not blocked");
    }
    if let Some((q, to)) = quota.as_ref().filter(|q| q.exhausted).and_then(|q| Some((q, q.then_limit?))) {
        let text = format!("Slowed to {}", words::short_rate(to));
        let until = q.forecast.resets_at.map(|t| format!(" until {}", moment(t))).unwrap_or_default();
        let s = status(&text, format!("quota used up{until}"), Tone::Warn, Some(q.rule));
        return honest(s, "Quota", "Not slowed");
    }
    // The lowest limit in each direction is the one that counts.
    let limits: Vec<(&Rule, Option<Rate>, Option<Rate>)> = now
        .iter()
        .filter(|r| app_wide(d, r))
        .filter_map(|r| match r.action {
            Action::Limit { download, upload } => Some((*r, download, upload)),
            _ => None,
        })
        .collect();
    if let Some((first, ..)) = limits.first() {
        let down = limits.iter().filter_map(|l| l.1).min();
        let up = limits.iter().filter_map(|l| l.2).min();
        let s = status("Limited", arrows(down, up), Tone::Set, Some(first.id));
        return honest(s, "Limit", "Not limited");
    }
    if let Some(q) = &quota {
        let near = percent(q) >= 80;
        let text = if near { format!("{}% of quota used", percent(q)) } else { "Has a quota".into() };
        let s = status(&text, quota_short(q), if near { Tone::Warn } else { Tone::Set }, Some(q.rule));
        return honest(s, "Quota", "Quota not enforced");
    }
    if let Some(r) = now.iter().find(|r| app_wide(d, r) && matches!(r.action, Action::Block { .. })) {
        // On and in effect, and yet it doesn't block everything.
        let one_way = matches!(r.action, Action::Block { direction } if direction != Direction::Both);
        let (text, detail) = if one_way {
            ("Partly blocked", "in one direction")
        } else {
            ("Not blocked", "an allow rule comes first")
        };
        let tone = if one_way { Tone::Set } else { Tone::Warn };
        return honest(status(text, detail.into(), tone, Some(r.id)), "Block", "Not blocked");
    }
    if let Some(r) = now.iter().find(|r| !matches!(r.action, Action::Allow)) {
        let detail = "for some hosts or ports".to_string();
        return honest(status("Partly restricted", detail, Tone::Set, Some(r.id)), "Rule", "Not restricted");
    }
    if let Some(r) = later.first() {
        let detail = match later.len() {
            1 => format!("has a rule: {}", idle(d, r.id).unwrap_or("not in effect now")),
            n => format!("has {n} rules, not in effect now"),
        };
        return status("No limits now", detail, Tone::Quiet, Some(r.id));
    }
    let off = match a.off_rules.len() {
        0 => String::new(),
        1 => "1 rule switched off".into(),
        n => format!("{n} rules switched off"),
    };
    status("No limits", off, Tone::Quiet, a.off_rules.first().copied())
}

/// Whether anything restricts the app now, or would if rules were in force.
pub fn restricted(s: &AppStatus) -> bool {
    s.tone != Tone::Quiet
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn data(rules: Value, app: Value, status: Value) -> Data {
        let mut a = json!({"app": "/usr/bin/steam", "name": "Steam", "pids": [1], "connections": 1,
            "rate_up": 0, "rate_down": 0, "total_up": 0, "total_down": 0, "rules": [], "block_rule": null,
            "limit_rule": null, "blocked": false});
        a.as_object_mut().unwrap().extend(app.as_object().unwrap().clone());
        let mut e =
            json!({"monitor": "m", "enforcer": "e", "enforcing": true, "warnings": [], "error": null});
        e.as_object_mut().unwrap().extend(status.as_object().unwrap().clone());
        let overview = json!({"mono_ms": 1, "last_event": 0, "apps": [a], "quotas": [], "status": e,
            "system": {"rate_up": 0, "rate_down": 0, "total_up": 0, "total_down": 0}});
        let mut d = Data::default();
        d.rules = serde_json::from_value(rules).unwrap();
        d.overview = Some(serde_json::from_value(overview).unwrap());
        d
    }

    fn say(d: &Data) -> (String, String) {
        let s = app_status(d, &d.apps()[0]);
        (s.text, s.detail)
    }

    const BLOCK: &str = r#"[{"id":1,"match":{"app":"/usr/bin/steam"},"action":{"type":"block"}}]"#;

    fn block() -> Value {
        serde_json::from_str(BLOCK).unwrap()
    }

    #[test]
    fn a_block_is_only_called_that_when_it_is_in_force() {
        let app = json!({"rules": [1], "blocked": true, "blocked_by": 1});
        let with = |status: Value| say(&data(block(), app.clone(), status));
        assert_eq!(with(json!({})).0, "Blocked");
        assert_eq!(with(json!({"paused": true})).0, "Block paused");
        assert_eq!(with(json!({"enforcing": false})).0, "Not blocked");
        assert_eq!(with(json!({"policy_version": "b", "applied_version": "a"})).0, "Block: applying…");
        let failing = json!({"policy_version": "b", "applied_version": "a", "error": "no nft"});
        assert_eq!(with(failing).0, "Not blocked");
        let gap = with(json!({"gaps": [{"rule": 1, "reason": "no such thing here"}]}));
        assert_eq!(gap, ("Not fully enforced".into(), "no such thing here".into()));
    }

    #[test]
    fn restrictions_are_told_apart() {
        let limit = json!([{"id": 1, "match": {"app": "/usr/bin/steam"},
            "action": {"type": "limit", "download": 2_000_000}},
            {"id": 2, "match": {"app": "*steam*"}, "action": {"type": "limit", "download": 1_000_000}}]);
        let d = data(limit, json!({"rules": [1, 2]}), json!({}));
        assert_eq!(say(&d), ("Limited".into(), "↓ 1 MB/s".into()), "the lower one counts");

        let mut d = data(block(), json!({"rules": [1]}), json!({}));
        d.overview.as_mut().unwrap().idle =
            serde_json::from_value(json!([{"rule": 1, "reason": "schedule"}])).unwrap();
        assert_eq!(say(&d), ("No limits now".into(), "has a rule: outside its hours".into()));

        let d = data(block(), json!({"off_rules": [1]}), json!({}));
        assert_eq!(say(&d), ("No limits".into(), "1 rule switched off".into()));
        let d = data(block(), json!({"rules": [1]}), json!({}));
        assert_eq!(say(&d).0, "Not blocked", "an earlier allow rule wins");
        assert_eq!(say(&data(json!([]), json!({}), json!({}))).0, "No limits");
        assert_eq!(say(&data(json!([]), json!({"waiting": true}), json!({}))).0, "On hold");
    }

    #[test]
    fn quick_actions_never_touch_a_rule_other_apps_share() {
        let shared = json!([{"id": 1, "match": {"app": "*steam*"}, "action": {"type": "block"}}]);
        let d = data(shared, json!({"rules": [1], "blocked_by": 1}), json!({}));
        assert_eq!(target(&d, &d.apps()[0]).block, None);
        assert_eq!(say(&d), ("Blocked".into(), "with other apps".into()));
        // One written by name (as `nwl block steam` does) is the app's own,
        // unless another program has that name.
        let named = json!([{"id": 1, "match": {"app": "steam"}, "action": {"type": "block"}}]);
        let mut d = data(named, json!({"rules": [1]}), json!({}));
        assert!(target(&d, &d.apps()[0]).block.is_some());
        let mut other = d.apps()[0].clone();
        other.app = nwl_core::model::AppId("/opt/steam".into());
        d.overview.as_mut().unwrap().apps.push(other);
        assert_eq!(target(&d, &d.apps()[0]).block, None);
        // Switched off, it is found, to switch on rather than add another.
        let d = data(block(), json!({"off_rules": [1]}), json!({}));
        assert!(target(&d, &d.apps()[0]).block.is_some_and(|r| !r.enabled || r.id == 1));
    }
}
