//! Per-period data caps (e.g. "Steam may use 20 GB per month").
//!
//! The tracker is calendar-agnostic: the caller supplies a period key such as
//! `2026-10-12` (day), `2026-W41` (week) or `2026-10` (month), computed in the
//! user's local time. When the key for a rule changes, its usage resets.

use crate::rules::{Action, Period, RuleId, RuleSet};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaUsage {
    pub period_key: String,
    pub used: u64,
    /// When counting began in this period (unix seconds); `None`: from the
    /// period's start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QuotaTracker {
    usage: HashMap<RuleId, QuotaUsage>,
}

/// Status of one quota rule, for display.
#[derive(Debug, Clone, Serialize, serde::Deserialize, PartialEq)]
pub struct QuotaStatus {
    pub rule: RuleId,
    pub period: Period,
    pub period_key: String,
    pub used: u64,
    pub limit: u64,
    pub exhausted: bool,
    /// What happens once it is used up: slowed to this rate; `None` blocks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub then_limit: Option<crate::rate::Rate>,
    /// When counting began in this period, if after its start (a new rule,
    /// or the daemon installed mid-period).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counting_since: Option<i64>,
    /// Where the period is heading (filled in by the daemon).
    #[serde(default, flatten)]
    pub forecast: Forecast,
}

/// Where a quota is heading at the pace used so far in its period.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Forecast {
    /// When the period ends and usage starts over (unix seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resets_at: Option<i64>,
    /// Use by the end of the period at the pace so far; `None` too early
    /// in the period to tell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projected: Option<u64>,
    /// When the cap is reached at that pace, if before the period ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runs_out_at: Option<i64>,
}

/// Start and end (unix seconds) of the calendar period holding `now`, in
/// the local time of `now`'s zone: days from midnight, ISO weeks from
/// Monday, months from the 1st.
pub fn period_bounds<Tz: chrono::TimeZone>(period: Period, now: &chrono::DateTime<Tz>) -> (i64, i64) {
    use chrono::{Datelike, Days, Months, NaiveDate};
    let date = now.date_naive();
    let start = match period {
        Period::Day => date,
        Period::Week => date - Days::new(u64::from(date.weekday().num_days_from_monday())),
        Period::Month => date.with_day(1).unwrap_or(date),
    };
    let end = match period {
        Period::Day => start + Days::new(1),
        Period::Week => start + Days::new(7),
        Period::Month => start + Months::new(1),
    };
    // Midnight can be skipped by a DST change in a few zones: then the
    // period starts at the first moment of that day that exists.
    let instant = |d: NaiveDate| {
        (0..4)
            .find_map(|h| now.timezone().from_local_datetime(&d.and_hms_opt(h, 0, 0)?).earliest())
            .map_or_else(
                || d.and_hms_opt(0, 0, 0).unwrap_or_default().and_utc().timestamp(),
                |t| t.timestamp(),
            )
    };
    (instant(start), instant(end))
}

/// The forecast for `used` of `limit` in the period `[start, end)` at `now`,
/// counted since `since` (when after `start`). Nothing is projected in the
/// first hour or twentieth of a period of counting, when a single download
/// would swing the pace.
pub fn forecast(used: u64, limit: u64, (start, end): (i64, i64), since: Option<i64>, now: i64) -> Forecast {
    let mut f = Forecast { resets_at: Some(end), ..Default::default() };
    let first = since.map_or(start, |s| s.clamp(start, end));
    let total = (end - first).max(1);
    let elapsed = (now - first).clamp(0, total);
    if elapsed < ((end - start) / 20).max(3600) || used == 0 {
        return f;
    }
    let pace =
        |bytes: u64, secs: i64| (u128::from(bytes) * secs as u128 / elapsed as u128).min(u64::MAX as u128);
    f.projected = Some(pace(used, total) as u64);
    if used < limit && f.projected > Some(limit) {
        // Seconds until the rest of the cap is used at the same pace.
        let left = u128::from(limit - used) * elapsed as u128 / u128::from(used);
        let at = now.saturating_add(left.min(i64::MAX as u128) as i64);
        f.runs_out_at = (at < end).then_some(at);
    }
    f
}

impl QuotaTracker {
    /// Adds traffic counted against `rule` in the period identified by `key`.
    pub fn record(&mut self, rule: RuleId, key: &str, bytes: u64) {
        let fresh = || QuotaUsage { period_key: key.to_string(), used: 0, since: None };
        let entry = self.usage.entry(rule).or_insert_with(fresh);
        if entry.period_key != key {
            *entry = fresh();
        }
        entry.used = entry.used.saturating_add(bytes);
    }

    /// Notes that `rule` is being counted in period `key` as of `now`, so a
    /// quota counted only since the middle of its period (a new rule, a
    /// fresh install) isn't forecast as if it had been counted all along.
    pub fn begin(&mut self, rule: RuleId, key: &str, now: i64) {
        if self.usage.get(&rule).is_none_or(|u| u.period_key != key) {
            self.usage.insert(rule, QuotaUsage { period_key: key.to_string(), used: 0, since: Some(now) });
        }
    }

    pub fn used(&self, rule: RuleId, key: &str) -> u64 {
        self.usage.get(&rule).filter(|u| u.period_key == key).map_or(0, |u| u.used)
    }

    /// Reports every enabled quota rule. `key_for` maps a period to the
    /// current period key.
    pub fn status(&self, rules: &RuleSet, key_for: impl Fn(Period) -> String) -> Vec<QuotaStatus> {
        rules
            .enabled()
            .filter_map(|r| match r.action {
                Action::Quota { limit, period, then_limit, .. } => {
                    let key = key_for(period);
                    let used = self.used(r.id, &key);
                    let counting_since =
                        self.usage.get(&r.id).filter(|u| u.period_key == key).and_then(|u| u.since);
                    Some(QuotaStatus {
                        rule: r.id,
                        period,
                        period_key: key,
                        used,
                        limit: limit.0,
                        exhausted: used >= limit.0,
                        then_limit,
                        counting_since,
                        forecast: Forecast::default(),
                    })
                }
                _ => None,
            })
            .collect()
    }

    /// Drops usage for rules that no longer exist.
    pub fn retain_rules(&mut self, rules: &RuleSet) {
        self.usage.retain(|id, _| rules.get(*id).is_some());
    }

    /// Drops usage whose rule now counts different traffic: under the same
    /// id (an edit, or a backup replacing the rules) the rule matches other
    /// connections, has another period, or is no longer a quota. Changing
    /// only the cap or the name keeps the usage.
    pub fn forget_changed(&mut self, old: &RuleSet, new: &RuleSet) {
        let period = |r: &crate::rules::Rule| match r.action {
            Action::Quota { period, .. } => Some(period),
            _ => None,
        };
        self.usage.retain(|id, _| match (old.get(*id), new.get(*id)) {
            (Some(a), Some(b)) => a.matcher == b.matcher && period(a).is_some() && period(a) == period(b),
            _ => true,
        });
    }

    /// Removes and returns a rule's usage (to restore it if the rule comes back).
    pub fn take(&mut self, rule: RuleId) -> Option<QuotaUsage> {
        self.usage.remove(&rule)
    }

    pub fn restore(&mut self, rule: RuleId, usage: QuotaUsage) {
        self.usage.insert(rule, usage);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn periods_and_forecasts() {
        use chrono::{FixedOffset, TimeZone};
        let tz = FixedOffset::east_opt(8 * 3600).unwrap();
        let t = |y, mo, d, h| tz.with_ymd_and_hms(y, mo, d, h, 0, 0).unwrap();
        let ts = |y, mo, d, h| t(y, mo, d, h).timestamp();
        let now = t(2026, 12, 31, 18);
        assert_eq!(period_bounds(Period::Day, &now), (ts(2026, 12, 31, 0), ts(2027, 1, 1, 0)));
        assert_eq!(
            period_bounds(Period::Week, &now),
            (ts(2026, 12, 28, 0), ts(2027, 1, 4, 0)),
            "Monday to Monday"
        );
        assert_eq!(period_bounds(Period::Month, &now), (ts(2026, 12, 1, 0), ts(2027, 1, 1, 0)));
        let feb = t(2028, 2, 10, 0);
        assert_eq!(period_bounds(Period::Month, &feb), (ts(2028, 2, 1, 0), ts(2028, 3, 1, 0)));

        // 10 days of a 30-day month: a third of the period.
        let june = (ts(2026, 6, 1, 0), ts(2026, 7, 1, 0));
        let day11 = ts(2026, 6, 11, 0);
        let gb = 1_000_000_000;
        let f = forecast(10 * gb, 50 * gb, june, None, day11);
        assert_eq!((f.resets_at, f.projected, f.runs_out_at), (Some(june.1), Some(30 * gb), None));
        // At 2 GB a day, the remaining 30 GB last 15 more days.
        let f = forecast(20 * gb, 50 * gb, june, None, day11);
        assert_eq!((f.projected, f.runs_out_at), (Some(60 * gb), Some(ts(2026, 6, 26, 0))));
        // Counted only since the 6th: 10 GB in 5 days is 2 GB a day, so the
        // 25 days left of counting come to 50 GB.
        let f = forecast(10 * gb, 60 * gb, june, Some(ts(2026, 6, 6, 0)), day11);
        assert_eq!(f.projected, Some(50 * gb));
        // A start before the period counts from the period.
        assert_eq!(forecast(10 * gb, 50 * gb, june, Some(0), day11).projected, Some(30 * gb));
        // Already used up, too early to tell, nothing used yet.
        assert_eq!(forecast(60 * gb, 50 * gb, june, None, day11).runs_out_at, None);
        assert_eq!(forecast(gb, 50 * gb, june, None, ts(2026, 6, 1, 20)).projected, None, "first twentieth");
        assert_eq!(
            forecast(gb, 50 * gb, june, Some(ts(2026, 6, 10, 20)), day11).projected,
            None,
            "4 h of counting"
        );
        assert_eq!(forecast(0, 50 * gb, june, None, day11).projected, None);
        assert_eq!(forecast(u64::MAX, u64::MAX, june, None, day11).projected, Some(u64::MAX), "saturates");

        // `begin` marks when counting started in a period; `record` keeps it.
        let mut q = QuotaTracker::default();
        q.begin(1, "2026-06", 100);
        q.record(1, "2026-06", 5);
        q.begin(1, "2026-06", 200);
        assert_eq!(q.usage[&1], QuotaUsage { period_key: "2026-06".into(), used: 5, since: Some(100) });
        q.begin(1, "2026-07", 300);
        assert_eq!(q.usage[&1], QuotaUsage { period_key: "2026-07".into(), used: 0, since: Some(300) });
    }

    #[test]
    fn periods_across_daylight_saving_changes() {
        use chrono::TimeZone;
        use chrono_tz::{America::New_York, America::Sao_Paulo, Europe::London};
        let utc = |y, mo, d, h| chrono::Utc.with_ymd_and_hms(y, mo, d, h, 0, 0).unwrap().timestamp();
        // New York falls back on 1 November 2026: that day has 25 hours.
        let now = New_York.with_ymd_and_hms(2026, 11, 1, 12, 0, 0).unwrap();
        let (start, end) = period_bounds(Period::Day, &now);
        assert_eq!((start, end), (utc(2026, 11, 1, 4), utc(2026, 11, 2, 5)));
        assert_eq!(end - start, 25 * 3600);
        // London springs forward on 29 March 2026: March is an hour short.
        let now = London.with_ymd_and_hms(2026, 3, 30, 9, 0, 0).unwrap();
        assert_eq!(period_bounds(Period::Month, &now), (utc(2026, 3, 1, 0), utc(2026, 3, 31, 23)));
        // São Paulo started DST at midnight on 4 November 2018: 00:00 never
        // happened, so the day starts at 01:00 and has 23 hours.
        let now = Sao_Paulo.with_ymd_and_hms(2018, 11, 4, 12, 0, 0).unwrap();
        let (start, end) = period_bounds(Period::Day, &now);
        assert_eq!((start, end), (utc(2018, 11, 4, 3), utc(2018, 11, 5, 2)));
        // The week holding it starts on the Monday before, at midnight.
        assert_eq!(period_bounds(Period::Week, &now).0, utc(2018, 10, 29, 3));
    }

    #[test]
    fn resets_on_new_period() {
        let mut q = QuotaTracker::default();
        q.record(1, "2026-10-12", 100);
        q.record(1, "2026-10-12", 50);
        assert_eq!(q.used(1, "2026-10-12"), 150);
        assert_eq!(q.used(1, "2026-10-13"), 0);
        q.record(1, "2026-10-13", 5);
        assert_eq!(q.used(1, "2026-10-13"), 5);
    }

    #[test]
    fn status_reports_exhaustion() {
        let rules = RuleSet::new(vec![serde_json::from_str(
            r#"{"id":3,"match":{"app":"steam"},"action":{"type":"quota","limit":1000,"period":"month"}}"#,
        )
        .unwrap()])
        .unwrap();
        let mut q = QuotaTracker::default();
        q.record(3, "2026-10", 999);
        assert!(!q.status(&rules, |_| "2026-10".into())[0].exhausted);
        q.record(3, "2026-10", 1);
        let s = q.status(&rules, |_| "2026-10".into());
        assert!(s[0].exhausted);
        assert!(!q.status(&rules, |_| "2026-11".into())[0].exhausted);
    }

    #[test]
    fn usage_stays_with_the_traffic_it_counted() {
        let set = |json: &str| RuleSet::new(vec![serde_json::from_str(json).unwrap()]).unwrap();
        let steam = set(
            r#"{"id":3,"match":{"app":"steam"},"action":{"type":"quota","limit":1000,"period":"month"}}"#,
        );
        let mut q = QuotaTracker::default();
        let reset = |q: &mut QuotaTracker, new: &RuleSet| {
            q.record(3, "2026-10", 500);
            q.forget_changed(&steam, new);
            q.used(3, "2026-10") == 0
        };
        let higher_cap = set(
            r#"{"id":3,"name":"x","match":{"app":"steam"},"action":{"type":"quota","limit":9000,"period":"month"}}"#,
        );
        assert!(!reset(&mut q, &higher_cap), "a new cap or name keeps the usage");
        let other_app = set(
            r#"{"id":3,"match":{"app":"discord"},"action":{"type":"quota","limit":1000,"period":"month"}}"#,
        );
        assert!(reset(&mut q, &other_app), "another app under the same id starts at zero");
        let weekly =
            set(r#"{"id":3,"match":{"app":"steam"},"action":{"type":"quota","limit":1000,"period":"week"}}"#);
        assert!(reset(&mut q, &weekly));
        let block = set(r#"{"id":3,"match":{"app":"steam"},"action":{"type":"block"}}"#);
        assert!(reset(&mut q, &block));
    }
}
