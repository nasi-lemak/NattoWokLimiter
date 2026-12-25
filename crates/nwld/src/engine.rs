//! The daemon's brain: ingests snapshots, keeps statistics, quotas, usage
//! history and events, and produces the policy the enforcer applies.
//! Free of I/O except through [`Store`], so it is tested with simulated data.

use crate::identity::{Fingerprint, Hasher, MAX_PROGRAMS};
use crate::resolver::Resolver;
use crate::store::{KnownApps, Store, UsageDb};
use chrono::{DateTime, Datelike, Local, Timelike};
use nwl_core::accounting::Accountant;
use nwl_core::api::{
    Answer, Backup, DaemonSettings, IdleReason, IdleRule, ImportResult, NetworkView, Prompt, BACKUP_FORMAT,
    BACKUP_VERSION,
};
use nwl_core::api::{
    AppView, ConnView, EnforcementStatus, Event, EventKind, Overview, RemoteView, UsageDay, UsageEntry,
};
use nwl_core::api::{RuleTrace, SimulateRequest, SimulateResult};
use nwl_core::dns::DnsCache;
use nwl_core::model::{AppId, ConnKey, Connection, Direction, ProcessInfo, Snapshot};
use nwl_core::network::{Detected, Network, Overrides};
use nwl_core::quota::{QuotaStatus, QuotaTracker, QuotaUsage};
use nwl_core::rate::format_bytes;
use nwl_core::remotes::{RemoteStats, RemoteTracker};
use nwl_core::rules::{
    Action, AppPattern, Day, MatchCtx, Matcher, Period, Rule, RuleError, RuleId, RuleSet, Unconfirmed,
};
use nwl_core::spikes::SpikeDetector;
use nwl_platform::appinfo::{AppCatalog, AppInfo};
use nwl_platform::winplan::Hold;
use nwl_platform::{EnforceReport, Policy};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex};

const RULES: &str = "rules.json";
const QUOTAS: &str = "quotas.json";
const USAGE: &str = "usage.json";
const HISTORY: &str = "history.json";
/// How often the traffic history is written (it is large; a crash loses at
/// most this much of it). Quota usage is written on every periodic save.
const HISTORY_SAVE_SECS: u64 = 300;
const KNOWN_APPS: &str = "known_apps.json";
const NETWORK: &str = "network.json";
const SETTINGS: &str = "settings.json";
const IDENTITIES: &str = "identities.json";
/// How often an active app's program file is checked for changes.
const IDENTITY_CHECK_SECS: i64 = 60;
/// Ids of the temporary rules that hold apps waiting for an answer, far
/// above any user rule's.
const WAITING_RULE_BASE: RuleId = nwl_core::rules::RESERVED_RULE_IDS;
/// Ids of the limit rules that stand in for used-up quotas set to slow
/// traffic instead of blocking it: this plus the quota's id.
const THROTTLE_RULE_BASE: RuleId = nwl_core::rules::RESERVED_RULE_IDS << 1;
const MAX_EVENTS: usize = 500;

/// The quota a stand-in limit rule slows traffic for, if `id` is one.
pub fn throttled_quota(id: RuleId) -> Option<RuleId> {
    id.checked_sub(THROTTLE_RULE_BASE).filter(|&q| q < nwl_core::rules::RESERVED_RULE_IDS)
}
/// Most rules one member may own.
pub const MAX_MEMBER_RULES: usize = 20;
/// Apps held while waiting for an answer; past this, newer apps aren't
/// held until some are answered (each waiting app is a firewall rule).
const MAX_WAITING: usize = 500;
/// How often a full list of known apps is checked for programs that no
/// longer exist.
const PRUNE_SECS: i64 = 3600;

/// Addresses of the domains in rules, and whether only confirmed ones count.
type Resolved = HashMap<(Vec<nwl_core::dns::DomainPattern>, bool), Vec<std::net::IpAddr>>;

pub struct Engine {
    /// Count localhost traffic in app statistics, usage and quotas.
    count_loopback: bool,
    /// This daemon's API port: talking to it isn't using the network.
    api_port: Option<u16>,
    resolver: Option<Resolver>,
    /// Bytes per remote address per app, for this session.
    remotes: RemoteTracker,
    spikes: SpikeDetector,
    store: std::sync::Arc<Store>,
    /// Rules as configured.
    pub rules: RuleSet,
    /// What the enforcer gets while paused.
    no_rules: RuleSet,
    /// `rules` with schedules applied for the current local time; this is
    /// what decisions, quotas and enforcement use.
    effective: RuleSet,
    /// Local weekday and minute of the last tick.
    clock: Option<(Day, u16)>,
    /// The network as detected, the user's per-network "metered" choices,
    /// and the result rules are evaluated against.
    detected: Detected,
    overrides: Overrides,
    network: Network,
    /// How the network is detected; empty until the first detection.
    network_source: String,
    settings: DaemonSettings,
    /// New apps held until the user answers, oldest first.
    pending: Vec<Prompt>,
    /// Apps answered for a while: not asked again until this time (Unix
    /// seconds), or with `None` ("this time") until nwld restarts.
    not_asked: HashMap<AppId, Option<i64>>,
    /// Names of remote addresses from DNS answers; filled by the DNS
    /// watcher and forward lookups, read here.
    dns: Arc<Mutex<DnsCache>>,
    /// Program fingerprints per app, and when each app was last checked.
    identities: BTreeMap<AppId, Fingerprint>,
    hasher: Option<Hasher>,
    identity_checked: HashMap<AppId, i64>,
    /// Country and network owner of remote addresses, if a database is installed.
    geo: Option<crate::geo::GeoDb>,
    /// Quota rule -> period in which its 80% warning was raised.
    warned: HashMap<RuleId, String>,
    /// Whether quota states have been taken in since startup. The first
    /// tick only records them: quotas reached (or past 80%) before a restart
    /// were announced then and are not announced again.
    quotas_primed: bool,
    accountant: Accountant,
    quotas: QuotaTracker,
    usage: UsageDb,
    /// Per-minute and per-hour traffic, machine-wide and per app.
    history: nwl_core::history::TrafficHistory,
    history_saved: Option<std::time::Instant>,
    /// Addresses per list of domains, for the DNS cache generation they
    /// were found in.
    #[allow(clippy::type_complexity)]
    resolved: (Option<u64>, Resolved),
    /// Shared with [`PolicySnapshot`] so copying the policy stays cheap.
    known_apps: Arc<KnownApps>,
    snapshot: Snapshot,
    /// Per-connection rate (up, down) in bytes/s over the last tick.
    conn_rates: HashMap<ConnKey, (u64, u64)>,
    /// Open connections already handed out to be closed (each is tried once).
    cut: std::collections::HashSet<ConnKey>,
    /// A representative process per app, for matching app patterns.
    app_samples: HashMap<AppId, ProcessInfo>,
    /// Friendly names and icons (from `.desktop` entries), looked up once
    /// per app; `None` when there is nothing better than the program name.
    catalog: Option<Box<dyn AppCatalog>>,
    app_info: HashMap<AppId, Option<AppInfo>>,
    /// Used-up quotas that block (enforced as blocks).
    exhausted: Vec<RuleId>,
    /// Every used-up quota, including those that slow traffic instead.
    used_up: Vec<RuleId>,
    /// Recently deleted quota rules and their usage, so that undoing a
    /// delete (re-adding the identical rule) keeps what was counted.
    removed_quotas: VecDeque<(Rule, QuotaUsage)>,
    events: VecDeque<Event>,
    next_event_id: u64,
    pub status: EnforcementStatus,
    /// What the running backends can do (set at start).
    pub capabilities: nwl_core::api::Capabilities,
    snapshot_failures: u32,
    /// Warnings fixed at startup (degraded backends), shown alongside the
    /// enforcer's per-tick warnings.
    startup_warnings: Vec<String>,
    /// What the monitor can't do at the moment.
    monitor_warnings: Vec<String>,
    period_keys: BTreeMap<&'static str, String>,
    /// The clock (UTC) at the last [`advance_clock`](Self::advance_clock),
    /// to tell a clock correction from a time-zone change.
    clock_utc: Option<i64>,
    /// On the very first run every app is "new"; don't flood the event log.
    suppress_new_app_events: bool,
    dirty: bool,
    /// When the full list of known apps was last pruned (unix seconds).
    known_pruned_at: i64,
    /// Limits already reported in the status, so each is reported once.
    reported_limits: std::collections::HashSet<&'static str>,
}

/// An owned copy of [`Engine::policy`].
pub struct PolicySnapshot {
    pub rules: RuleSet,
    pub exhausted: Vec<RuleId>,
    pub snapshot: Snapshot,
    pub known_apps: Arc<KnownApps>,
    pub hold: Option<Hold>,
    pub version: String,
}

impl PolicySnapshot {
    pub fn policy(&self) -> Policy<'_> {
        Policy {
            rules: &self.rules,
            exhausted_quotas: &self.exhausted,
            snapshot: &self.snapshot,
            known_apps: &self.known_apps,
            hold: self.hold.clone(),
        }
    }
}

pub fn period_key(period: Period, now: &DateTime<Local>) -> String {
    match period {
        Period::Day => now.format("%Y-%m-%d").to_string(),
        Period::Week => {
            let w = now.iso_week();
            format!("{}-W{:02}", w.year(), w.week())
        }
        Period::Month => now.format("%Y-%m").to_string(),
    }
}

/// The period key for `now`, given the current one. A period never goes
/// back, which would hand out a fresh quota: not when the clock steps back
/// a little (an NTP correction around midnight), nor when the local date
/// moves back because the time zone changed (travelling west). Only a
/// large step back of the clock itself (`clock_was_ahead`: it had been far
/// ahead) is believed.
fn next_period_key(
    current: Option<&str>,
    period: Period,
    now: &DateTime<Local>,
    clock_was_ahead: bool,
) -> String {
    let key = period_key(period, now);
    match current {
        Some(current) if current > key.as_str() && !clock_was_ahead => current.to_string(),
        _ => key,
    }
}

/// Stands for a host whose address isn't known when rules are tried out:
/// reserved for documentation (RFC 5737), so never a real host's.
const UNKNOWN_ADDRESS: std::net::IpAddr = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));

/// How far the clock has to step back to count as having been wrong.
const CLOCK_STEP_BACK_SECS: i64 = 2 * 3600;

fn period_name(p: Period) -> &'static str {
    match p {
        Period::Day => "day",
        Period::Week => "week",
        Period::Month => "month",
    }
}

/// A matcher that only selects an application (the UI's one-click rules).
fn app_only(rule: &Rule) -> bool {
    rule.matcher.app.is_some() && app_wide(rule)
}

/// About all the traffic of an app, or of every app.
fn app_wide(rule: &Rule) -> bool {
    let m = &rule.matcher;
    m.protocol.is_none()
        && m.remote.is_empty()
        && m.remote_ports.is_empty()
        && m.local_ports.is_empty()
        && m.uid.is_none()
        && m.domains.is_empty()
}

impl Engine {
    pub fn new(store: Store, history_len: usize) -> anyhow::Result<Self> {
        let mut warnings = Vec::new();
        let rules: Vec<Rule> = store.recover(RULES, &mut warnings).unwrap_or_default();
        let rules = match RuleSet::new(rules.clone()) {
            Ok(set) => set,
            Err(e) => {
                // Keep every rule that is valid on its own (e.g. after an
                // upgrade tightened validation) and say which were left out.
                let (good, bad): (Vec<Rule>, Vec<Rule>) =
                    rules.into_iter().partition(|r| RuleSet::new(vec![r.clone()]).is_ok());
                let names: Vec<String> = bad.iter().map(|r| format!("#{} {}", r.id, r.name)).collect();
                warnings.push(format!(
                    "{RULES}: {e}. Left out {} rule(s): {}; the others apply.",
                    bad.len(),
                    names.join(", ")
                ));
                RuleSet::new(good).unwrap_or_default()
            }
        };
        let suppress_new_app_events = !store.exists(KNOWN_APPS);
        let mut engine = Self {
            count_loopback: false,
            api_port: None,
            resolver: None,
            remotes: RemoteTracker::new(1000),
            spikes: SpikeDetector::default(),
            effective: rules.clone(),
            no_rules: RuleSet::default(),
            clock: None,
            detected: Detected::default(),
            overrides: store.recover(NETWORK, &mut warnings).unwrap_or_default(),
            network: Network::default(),
            network_source: String::new(),
            settings: store.recover(SETTINGS, &mut warnings).unwrap_or_default(),
            pending: Vec::new(),
            not_asked: Default::default(),
            identities: store.recover(IDENTITIES, &mut warnings).unwrap_or_default(),
            dns: Arc::default(),
            hasher: None,
            identity_checked: HashMap::new(),
            geo: None,
            warned: HashMap::new(),
            quotas_primed: false,
            rules,
            accountant: Accountant::new(history_len, 5 * 60 * 1000),
            quotas: store.recover(QUOTAS, &mut warnings).unwrap_or_default(),
            usage: store.recover(USAGE, &mut warnings).unwrap_or_default(),
            history: store.recover(HISTORY, &mut warnings).unwrap_or_default(),
            history_saved: None,
            resolved: (None, HashMap::new()),
            known_apps: Arc::new(store.recover(KNOWN_APPS, &mut warnings).unwrap_or_default()),
            store: std::sync::Arc::new(store),
            snapshot: Snapshot::default(),
            conn_rates: HashMap::new(),
            cut: Default::default(),
            app_samples: HashMap::new(),
            catalog: None,
            app_info: HashMap::new(),
            exhausted: Vec::new(),
            used_up: Vec::new(),
            removed_quotas: VecDeque::new(),
            events: VecDeque::new(),
            // Event ids keep increasing across restarts (clients poll with
            // `after=<last id seen>`), with room for a million events a second.
            next_event_id: (chrono::Utc::now().timestamp().max(1) as u64) * 1_000_000,
            status: EnforcementStatus::default(),
            capabilities: Default::default(),
            snapshot_failures: 0,
            startup_warnings: Vec::new(),
            monitor_warnings: Vec::new(),
            period_keys: BTreeMap::new(),
            clock_utc: None,
            suppress_new_app_events,
            dirty: false,
            known_pruned_at: i64::MIN / 2,
            reported_limits: Default::default(),
        };
        for w in warnings {
            tracing::warn!("{w}");
            engine.add_startup_warning(w);
        }
        Ok(engine)
    }

    /// What the backends say about themselves now: a trace can stop, and a
    /// driver can turn out not to work once it is needed.
    pub fn set_backends(
        &mut self,
        enforcer: &str,
        capabilities: nwl_core::api::Capabilities,
        warnings: Vec<String>,
    ) {
        if self.status.enforcer != enforcer {
            self.status.enforcer = enforcer.to_string();
        }
        self.capabilities = capabilities;
        self.monitor_warnings = warnings;
    }

    pub fn add_startup_warning(&mut self, warning: String) {
        self.status.warnings.push(warning.clone());
        self.startup_warnings.push(warning);
    }

    /// Reports a limit that was reached, once.
    fn report_limit(&mut self, which: &'static str, warning: String) {
        if self.reported_limits.insert(which) {
            tracing::warn!("{warning}");
            self.add_startup_warning(warning);
        }
    }

    /// Whether another app can be remembered. When the list is full, apps
    /// whose program file is gone are forgotten first (at most hourly).
    fn room_for_known_app(&mut self, now: i64) -> bool {
        if self.known_apps.len() < MAX_PROGRAMS {
            return true;
        }
        if now - self.known_pruned_at >= PRUNE_SECS {
            self.known_pruned_at = now;
            let gone = |app: &AppId| {
                let path = std::path::Path::new(&app.0);
                path.is_absolute() && !path.exists()
            };
            Arc::make_mut(&mut self.known_apps).retain(|a| !gone(a));
            self.identities.retain(|a, _| !gone(a));
            self.dirty = true;
            if self.known_apps.len() < MAX_PROGRAMS {
                return true;
            }
        }
        self.report_limit(
            "known apps",
            format!(
                "{MAX_PROGRAMS} programs are remembered, the most kept: newer ones are not remembered, \
                 asked about or reported as new"
            ),
        );
        false
    }

    pub fn set_geo(&mut self, geo: crate::geo::GeoDb) {
        self.geo = Some(geo);
    }

    /// The GeoIP database files in use.
    pub fn geo_sources(&self) -> Vec<String> {
        self.geo.as_ref().map(|g| g.sources.clone()).unwrap_or_default()
    }

    fn locate(&self, ip: std::net::IpAddr) -> nwl_core::api::Location {
        self.geo.as_ref().map(|g| g.lookup(ip)).unwrap_or_default()
    }

    /// The DNS cache, for the threads that fill it.
    pub fn dns_cache(&self) -> Arc<Mutex<DnsCache>> {
        self.dns.clone()
    }

    /// Domains in rules that can be looked up directly (no wildcard), so
    /// rules for them work even where DNS answers can't be watched.
    pub fn rule_domains(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .rules
            .enabled()
            .flat_map(|r| r.matcher.domains.iter())
            .filter(|d| !d.is_glob())
            .map(|d| d.0.trim().to_ascii_lowercase())
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Domains in allow rules. They only cover addresses a name server gave
    /// for a name, so names a program merely claims are looked up.
    pub fn allowed_domains(&self) -> Vec<nwl_core::dns::DomainPattern> {
        let allow = self.rules.enabled().filter(|r| r.action == Action::Allow);
        allow.flat_map(|r| r.matcher.domains.iter().cloned()).collect()
    }

    /// Starts fingerprinting app programs (a worker thread).
    pub fn enable_fingerprints(&mut self) {
        let known =
            self.identities.iter().map(|(app, fp)| (std::path::PathBuf::from(&app.0), fp.clone())).collect();
        self.hasher = Some(Hasher::new(known));
    }

    /// A program file's fingerprint was computed.
    fn fingerprint_ready(&mut self, app: AppId, fp: Fingerprint) {
        match self.identities.get(&app) {
            Some(old) if old.sha256 == fp.sha256 => return,
            Some(_) => {
                let name = self.app_name(&app);
                self.push_event(EventKind::ProgramChanged { app: app.clone(), name });
            }
            None if self.identities.len() >= MAX_PROGRAMS => return,
            None => {}
        }
        self.identities.insert(app, fp);
        self.dirty = true;
    }

    fn check_identities(&mut self, now: i64) {
        let Some(hasher) = &self.hasher else { return };
        for (path, fp) in hasher.results() {
            self.fingerprint_ready(AppId(path.display().to_string()), fp);
        }
        let Some(hasher) = &self.hasher else { return };
        // An entry older than the interval means the same as none.
        self.identity_checked.retain(|_, t| now - *t < IDENTITY_CHECK_SECS);
        let full = self.identities.len() >= MAX_PROGRAMS;
        for a in self.accountant.apps() {
            let path = std::path::Path::new(&a.app.0);
            let due = !self.identity_checked.contains_key(&a.app);
            if path.is_absolute() && due && (!full || self.identities.contains_key(&a.app)) {
                hasher.check(path.to_path_buf());
                self.identity_checked.insert(a.app.clone(), now);
            }
        }
    }

    pub fn set_catalog(&mut self, catalog: Box<dyn AppCatalog>) {
        self.catalog = Some(catalog);
        self.app_info.clear();
    }

    /// Looks up apps not seen before in the catalog.
    fn learn_apps(&mut self, apps: impl IntoIterator<Item = AppId>) {
        // A cache: past the bound, keep only apps still being counted.
        if self.app_info.len() > MAX_PROGRAMS {
            let active: std::collections::HashSet<&AppId> = self.accountant.apps().map(|a| &a.app).collect();
            self.app_info.retain(|app, _| active.contains(app));
        }
        let Some(catalog) = &mut self.catalog else { return };
        for app in apps {
            if let std::collections::hash_map::Entry::Vacant(slot) = self.app_info.entry(app) {
                let info = catalog.lookup(slot.key());
                slot.insert(info);
            }
        }
    }

    /// The app's display name: its catalog name, or the program's.
    fn app_name(&self, app: &AppId) -> String {
        match self.app_info.get(app) {
            Some(Some(info)) => info.name.clone(),
            _ => app.display_name().to_string(),
        }
    }

    /// The icon file of an app, if the catalog found one.
    pub fn icon(&self, app: &str) -> Option<std::path::PathBuf> {
        self.app_info.get(&AppId(app.to_string()))?.as_ref()?.icon.clone()
    }

    pub fn set_resolver(&mut self, resolver: Resolver) {
        self.resolver = Some(resolver);
    }

    pub fn set_api_port(&mut self, port: u16) {
        self.api_port = Some(port);
    }

    pub fn set_count_loopback(&mut self, on: bool) {
        self.count_loopback = on;
        self.accountant.count_loopback = on;
    }

    fn push_event(&mut self, kind: EventKind) {
        let event = Event { id: self.next_event_id, time: chrono::Utc::now().timestamp_millis(), kind };
        self.next_event_id += 1;
        if self.events.len() == MAX_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(event);
    }

    fn key_for(&self, period: Period) -> String {
        self.period_keys.get(period_name(period)).cloned().unwrap_or_default()
    }

    fn refresh_effective(&mut self) {
        // Domain rules apply to the addresses their domains resolve to now.
        // This runs every tick; scanning the DNS cache again is only needed
        // when it changed.
        let dns = Arc::clone(&self.dns);
        let dns = dns.lock().unwrap_or_else(|p| p.into_inner());
        if self.resolved.0 != Some(dns.generation()) {
            self.resolved = (Some(dns.generation()), HashMap::new());
        }
        let mut resolved = std::mem::take(&mut self.resolved.1);
        let now = chrono::Utc::now().timestamp();
        self.effective = self.effective_with(&self.rules, |patterns, confirmed| {
            let key = (patterns.to_vec(), confirmed);
            resolved.entry(key).or_insert_with(|| dns.addresses(patterns, now, confirmed)).clone()
        });
        self.resolved.1 = resolved;
    }

    /// The rules in effect now if `rules` were the rule set: schedules,
    /// networks and expiry applied, domains resolved, and apps waiting for
    /// an answer blocked before anything else.
    fn effective_with(
        &self,
        rules: &RuleSet,
        resolve: impl FnMut(&[nwl_core::dns::DomainPattern], bool) -> Vec<std::net::IpAddr>,
    ) -> RuleSet {
        let mut effective = match self.clock {
            Some((day, minute)) => rules.effective_at(day, minute, &self.network),
            None => rules.clone(),
        };
        // The engine's clock, which also removes expired rules.
        let now = self.clock_utc.unwrap_or_else(|| chrono::Utc::now().timestamp());
        for rule in &mut effective.rules {
            rule.enabled &= !rule.expired(now);
        }
        effective.resolve_domains(resolve);
        // A used-up quota set to slow traffic becomes a limit on what it
        // counted (the quota itself then blocks nothing).
        let throttles: Vec<Rule> = effective
            .rules
            .iter()
            .filter(|r| self.used_up.contains(&r.id))
            .filter_map(|r| match r.action {
                Action::Quota { direction, then_limit: Some(rate), .. } => Some(Rule {
                    id: THROTTLE_RULE_BASE + r.id,
                    name: if r.name.is_empty() {
                        format!("Quota {} used up", r.id)
                    } else {
                        format!("{} (used up)", r.name)
                    },
                    enabled: r.enabled,
                    matcher: r.matcher.clone(),
                    action: Action::Limit {
                        download: (direction != Direction::Out).then_some(rate),
                        upload: (direction != Direction::In).then_some(rate),
                    },
                    schedule: None,
                    network: None,
                    expires_at: None,
                    unconfirmed: None,
                    owner: r.owner,
                }),
                _ => None,
            })
            .collect();
        effective.rules.extend(throttles);
        let waiting = self.pending.iter().enumerate().map(|(i, p)| Rule {
            id: WAITING_RULE_BASE + i as RuleId,
            name: format!("Waiting for your answer: {}", p.name),
            enabled: true,
            matcher: Matcher {
                app: Some(AppPattern(nwl_core::rules::glob_escape(&p.app.0))),
                ..Matcher::default()
            },
            action: Action::Block { direction: Direction::Both },
            schedule: None,
            network: None,
            expires_at: None,
            unconfirmed: None,
            owner: None,
        });
        effective.rules.splice(0..0, waiting);
        effective
    }

    /// What `change` would do to the connections open now, without making
    /// it. An invalid change is refused as it would be when made.
    pub fn preview(&self, change: nwl_core::api::RuleChange) -> Result<nwl_core::api::Preview, RuleError> {
        use nwl_core::api::{Preview, PreviewChange, RuleChange};
        let mut candidate = self.rules.clone();
        match change {
            RuleChange::Add { rule, index } => {
                let id = candidate.add(rule)?;
                if let Some(index) = index {
                    let rule = candidate.remove(id)?;
                    candidate.rules.insert(index.min(candidate.rules.len()), rule);
                }
            }
            RuleChange::Replace { id, rule } => candidate.replace(id, rule)?,
            RuleChange::Remove { id } => drop(candidate.remove(id)?),
            RuleChange::Move { id, index } => {
                let rule = candidate.remove(id)?;
                candidate.rules.insert(index.min(candidate.rules.len()), rule);
            }
            RuleChange::All { rules } => candidate = RuleSet::new(rules)?,
        }
        let now = chrono::Utc::now().timestamp();
        let after = {
            let dns = self.dns.lock().unwrap_or_else(|p| p.into_inner());
            self.effective_with(&candidate, |patterns, confirmed| dns.addresses(patterns, now, confirmed))
        };
        let after_blocking = self.blocking_quotas(&candidate);
        let describe = |rules: &RuleSet, d: &nwl_core::rules::Decision| {
            let plain = |id: RuleId| match rules.get(id) {
                Some(r) if !r.name.is_empty() => format!("rule {id} ({})", r.name),
                _ => format!("rule {id}"),
            };
            let named = |id: RuleId| match throttled_quota(id) {
                Some(quota) => format!("{}, its quota used up", plain(quota)),
                None => plain(id),
            };
            // A direction is blocked when the rule deciding it isn't an
            // allow rule (a block rule, or a used-up quota).
            let blocking =
                |id: Option<RuleId>| id.filter(|&id| rules.get(id).is_none_or(|r| r.action != Action::Allow));
            let mut parts = vec![match (blocking(d.incoming), blocking(d.outgoing)) {
                (None, None) => "allowed".to_string(),
                (Some(a), Some(b)) if a == b => format!("blocked by {}", named(a)),
                (Some(a), Some(b)) => format!("incoming blocked by {}, outgoing by {}", named(a), named(b)),
                (Some(a), None) => format!("incoming blocked by {}", named(a)),
                (None, Some(b)) => format!("outgoing blocked by {}", named(b)),
            }];
            if !d.limits.is_empty() {
                let ids: Vec<String> = d.limits.iter().map(|id| named(*id)).collect();
                parts.push(format!("limited by {}", ids.join(", ")));
            }
            if !d.quotas.is_empty() {
                let ids: Vec<String> = d.quotas.iter().map(|id| named(*id)).collect();
                parts.push(format!("counted by {}", ids.join(", ")));
            }
            parts.join("; ")
        };

        let mut preview = Preview::default();
        let mut grouped: BTreeMap<(AppId, String, String), PreviewChange> = BTreeMap::new();
        for conn in self.snapshot.connections.iter().filter(|c| !c.closed) {
            preview.connections += 1;
            let process = conn.pid.and_then(|pid| self.snapshot.processes.get(&pid));
            let ctx = MatchCtx { conn, process };
            let was = self.effective.decide(&ctx, &self.exhausted);
            let will = after.decide(&ctx, &after_blocking);
            let (was, will) = (describe(&self.effective, &was), describe(&after, &will));
            if was == will {
                continue;
            }
            let app = process.map(|p| p.app_id()).unwrap_or_else(|| AppId("(unknown program)".into()));
            let entry =
                grouped.entry((app.clone(), was.clone(), will.clone())).or_insert_with(|| PreviewChange {
                    name: self.app_name(&app),
                    app,
                    connections: 0,
                    example: conn.key.remote,
                    before: was,
                    after: will,
                });
            entry.connections += 1;
        }
        preview.changes = grouped.into_values().collect();
        preview.changes.sort_by(|a, b| b.connections.cmp(&a.connections).then_with(|| a.name.cmp(&b.name)));
        let shadowed_now = self.rules.shadowed();
        preview.never_decide =
            candidate.shadowed().into_iter().filter(|pair| !shadowed_now.contains(pair)).collect();
        if self.status.paused {
            preview.notes.push("rules are paused: nothing is enforced until they are resumed".into());
        }
        if !self.status.enforcing {
            preview.notes.push("monitor-only: rules are evaluated but not enforced".into());
        }
        preview
            .notes
            .push("only connections open now are compared; programs not running now aren't shown".into());
        Ok(preview)
    }

    pub fn settings(&self) -> DaemonSettings {
        self.settings.clone()
    }

    pub fn set_settings(&mut self, settings: DaemonSettings) -> anyhow::Result<()> {
        // Turning asking off lets waiting apps go.
        if !settings.ask_new_apps {
            for p in std::mem::take(&mut self.pending) {
                Arc::make_mut(&mut self.known_apps).insert(p.app);
            }
            Arc::make_mut(&mut self.known_apps).extend(std::mem::take(&mut self.not_asked).into_keys());
            self.refresh_effective();
        }
        self.settings = settings;
        self.store.save(SETTINGS, &self.settings)
    }

    /// New apps to ask about. One that the user's rules block already isn't
    /// asked about, but stays held: once no rule blocks it, it is.
    pub fn prompts(&self) -> Vec<Prompt> {
        let undecided = |p: &&Prompt| self.blocking_rule(&p.app, self.app_samples.get(&p.app)).is_none();
        self.pending.iter().filter(undecided).cloned().collect()
    }

    /// The user's rule that blocks all the app's traffic, both ways, now: in
    /// each direction the first allow or block rule for it (or for every
    /// app) wins. The one for outgoing traffic when two rules do it together.
    fn blocking_rule(&self, app: &AppId, process: Option<&ProcessInfo>) -> Option<RuleId> {
        let about_it: Vec<&Rule> = self
            .effective
            .enabled()
            .filter(|r| r.id < nwl_core::rules::RESERVED_RULE_IDS && app_wide(r))
            .filter(|r| match (&r.matcher.app, process) {
                (Some(p), Some(process)) => p.matches_process(process),
                (Some(p), None) => p.matches_app(app),
                (None, _) => true,
            })
            .collect();
        let blocks = |dir: Direction| {
            about_it.iter().find_map(|r| match r.action {
                Action::Allow => Some(None),
                Action::Block { direction } if direction == dir || direction == Direction::Both => {
                    Some(Some(r.id))
                }
                _ => None,
            })
        };
        blocks(Direction::In).flatten().and(blocks(Direction::Out).flatten())
    }

    /// The address `host` was last seen at, and the rules in effect as they
    /// treat that host: rules for its name cover it even before anything
    /// looked it up (they do from the moment something does).
    fn rules_for_host(&self, host: &str) -> (Option<std::net::IpAddr>, RuleSet) {
        let now = chrono::Utc::now().timestamp();
        let dns = self.dns.lock().unwrap_or_else(|p| p.into_inner());
        let known = dns.address_of(host, now);
        let ip = known.map(|(ip, _)| ip);
        let rules = self.effective_with(&self.rules, |patterns, confirmed| {
            let mut all = dns.addresses(patterns, now, confirmed);
            // An address only a program claims isn't covered by allow rules.
            let covered = !confirmed || known.is_none_or(|(_, sure)| sure);
            if covered && patterns.iter().any(|p| p.matches(host)) {
                all.push(ip.unwrap_or(UNKNOWN_ADDRESS));
            }
            all
        });
        (ip, rules)
    }

    /// Rules that are on but not in effect now, and why.
    fn idle_rules(&self) -> Vec<IdleRule> {
        let on = |id: RuleId| self.effective.get(id).is_some_and(|r| r.enabled);
        let reason = |r: &Rule| {
            let outside = |(day, minute)| r.schedule.as_ref().is_some_and(|s| !s.active(day, minute));
            if self.clock.is_some_and(outside) {
                Some(IdleReason::Schedule)
            } else if r.network.as_ref().is_some_and(|n| !n.active(&self.network)) {
                Some(IdleReason::Network)
            } else {
                (!r.matcher.domains.is_empty()).then_some(IdleReason::NoAddress)
            }
        };
        let idle = self.rules.enabled().filter(|r| !on(r.id));
        idle.filter_map(|r| reason(r).map(|reason| IdleRule { rule: r.id, reason })).collect()
    }

    /// The user's answer about a new app.
    pub fn answer(&mut self, app: &AppId, answer: Answer) -> Result<(), String> {
        let i = self.pending.iter().position(|p| &p.app == app).ok_or("no app with this name is waiting")?;
        if let Answer::AllowFor(secs) | Answer::BlockFor(secs) = answer {
            if !(60..=Answer::MAX_SECS).contains(&secs) {
                return Err("a timed answer lasts from a minute to 30 days".into());
            }
        }
        let prompt = self.pending.remove(i);
        // The engine's clock (the last sample's), which also decides when
        // the time is up.
        let now = self.clock_utc.unwrap_or_else(|| chrono::Utc::now().timestamp());
        match answer {
            Answer::Allow => {
                Arc::make_mut(&mut self.known_apps).insert(prompt.app);
            }
            // Not remembered: asked again after a restart.
            Answer::Once => {
                self.not_asked.insert(prompt.app, None);
            }
            // Asked again once the time is up (if it is still running, it
            // waits for the answer from then on).
            Answer::AllowFor(secs) => {
                self.not_asked.insert(prompt.app, Some(now.saturating_add(secs as i64)));
            }
            Answer::BlockFor(secs) => {
                let until = now.saturating_add(secs as i64);
                self.not_asked.insert(prompt.app.clone(), Some(until));
                let rule = serde_json::json!({
                    "name": format!("Block {} for now", prompt.name),
                    "match": {"app": nwl_core::rules::glob_escape(&prompt.app.0)},
                    "action": {"type": "block"},
                    "expires_at": until,
                });
                let rule: Rule = serde_json::from_value(rule).map_err(|e| e.to_string())?;
                let id = self.add_rule(rule).map_err(|e| e.to_string())?;
                self.move_rule(id, 0).map_err(|e| e.to_string())?;
            }
            Answer::Block => {
                Arc::make_mut(&mut self.known_apps).insert(prompt.app.clone());
                let rule = serde_json::json!({
                    "name": format!("Block {}", prompt.name),
                    "match": {"app": nwl_core::rules::glob_escape(&prompt.app.0)},
                    "action": {"type": "block"},
                });
                let rule: Rule = serde_json::from_value(rule).map_err(|e| e.to_string())?;
                // First, so that no earlier allow rule overrides the answer.
                let id = self.add_rule(rule).map_err(|e| e.to_string())?;
                self.move_rule(id, 0).map_err(|e| e.to_string())?;
            }
        }
        self.refresh_effective();
        self.dirty = true;
        Ok(())
    }

    /// Takes in the latest network detection (polled by the daemon).
    pub fn set_network(&mut self, source: &str, detected: Detected) {
        let first = self.network_source.is_empty();
        self.network_source = source.to_string();
        self.detected = detected;
        self.update_network(!first);
    }

    /// Everything the user configured, for a backup file.
    pub fn export(&self) -> Backup {
        Backup {
            format: BACKUP_FORMAT.into(),
            version: BACKUP_VERSION,
            exported: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            rules: self.rules.rules.clone(),
            network: self.overrides.clone(),
        }
    }

    /// Restores a backup. `merge` adds the rules and network choices that
    /// aren't here yet; otherwise the backup replaces them. Nothing changes
    /// unless the whole backup is valid.
    pub fn import(&mut self, backup: Backup, merge: bool) -> Result<ImportResult, String> {
        if backup.format != BACKUP_FORMAT {
            return Err("this is not a NattoWok Limiter backup".into());
        }
        if backup.version > BACKUP_VERSION {
            return Err("this backup was made by a newer version of NattoWok Limiter".into());
        }
        let result = if merge {
            // A rule is already here if it does the same thing, whatever its id.
            let same = |a: &Rule, b: &Rule| {
                a.matcher == b.matcher
                    && a.action == b.action
                    && a.schedule == b.schedule
                    && a.network == b.network
            };
            let mut rules = self.rules.clone();
            let (mut added, mut skipped) = (0, 0);
            for mut rule in backup.rules {
                rule.unconfirmed = None;
                if rules.rules.iter().any(|r| same(r, &rule)) {
                    skipped += 1;
                    continue;
                }
                rule.id = 0;
                rules.add(rule).map_err(|e| e.to_string())?;
                added += 1;
            }
            self.rules = rules;
            for (name, metered) in backup.network.metered {
                self.overrides.metered.entry(name).or_insert(metered);
            }
            ImportResult { rules: added, skipped, replaced: false }
        } else {
            let rules =
                RuleSet::new(backup.rules.into_iter().map(|r| Rule { unconfirmed: None, ..r }).collect())
                    .map_err(|e| e.to_string())?;
            let count = rules.rules.len();
            self.quotas.forget_changed(&self.rules, &rules);
            self.rules = rules;
            self.overrides = backup.network;
            ImportResult { rules: count, skipped: 0, replaced: true }
        };
        self.rules_changed();
        if let Err(e) = self.store.save(NETWORK, &self.overrides) {
            tracing::error!("saving network choices: {e:#}");
        }
        self.update_network(true);
        self.push_event(EventKind::Imported { rules: result.rules, replaced: result.replaced });
        Ok(result)
    }

    /// Treats the current network as metered or not (`None`: as detected),
    /// remembered for this network.
    pub fn set_metered(&mut self, metered: Option<bool>) -> anyhow::Result<()> {
        self.overrides.set(self.detected.name.as_deref(), metered);
        self.update_network(true);
        self.store.save(NETWORK, &self.overrides)
    }

    fn update_network(&mut self, announce: bool) {
        let network = self.overrides.resolve(&self.detected);
        if network == self.network {
            return;
        }
        self.network = network;
        self.refresh_effective();
        if announce {
            let rules = self.effective.rules.iter().filter(|r| r.enabled && r.network.is_some()).count();
            let Network { name, metered } = self.network.clone();
            self.push_event(EventKind::NetworkChanged { name, metered, rules });
        }
    }

    pub fn network_view(&self) -> NetworkView {
        NetworkView {
            name: self.network.name.clone(),
            metered: self.network.metered,
            detected: self.detected.metered,
            overridden: self.overrides.get(self.detected.name.as_deref()),
            source: self.network_source.clone(),
        }
    }

    /// Moves schedules and quota periods to `now`. Part of every
    /// [`ingest`](Self::ingest); called alone when no snapshot could be taken,
    /// so a broken monitor doesn't freeze schedules or quota resets.
    pub fn advance_clock(&mut self, now: DateTime<Local>) {
        let clock_was_ahead = self.clock_utc.is_some_and(|t| now.timestamp() < t - CLOCK_STEP_BACK_SECS);
        self.clock_utc = Some(now.timestamp());
        for p in [Period::Day, Period::Week, Period::Month] {
            let current = self.period_keys.get(period_name(p)).map(String::as_str);
            let key = next_period_key(current, p, &now, clock_was_ahead);
            self.period_keys.insert(period_name(p), key);
        }
        let day = Day::from_index(now.weekday().num_days_from_monday() as usize);
        self.clock = Some((day, (now.hour() * 60 + now.minute()) as u16));
        self.revert_unconfirmed(now.timestamp());
        self.remove_expired(now.timestamp());
        self.refresh_effective();
        if self.quotas_primed {
            self.refresh_exhausted();
        }
    }

    /// A snapshot failed. After a few in a row the status says monitoring is
    /// down (enforcement carries on).
    pub fn snapshot_failed(&mut self, error: &str, now: DateTime<Local>) {
        self.snapshot_failures += 1;
        self.advance_clock(now);
        if self.snapshot_failures >= 3 {
            let message =
                format!("reading traffic failed {} times in a row: {error}", self.snapshot_failures);
            self.status.monitoring_error = Some(message.chars().take(500).collect());
        }
    }

    pub fn ingest(&mut self, snap: Snapshot, now: DateTime<Local>) {
        self.snapshot_failures = 0;
        self.status.monitoring_error = None;
        self.advance_clock(now);
        let day = self.key_for(Period::Day);
        let elapsed_ms = snap.mono_ms.saturating_sub(self.snapshot.mono_ms).max(1);
        let system_before = (self.accountant.system().total_up, self.accountant.system().total_down);
        let deltas = self.accountant.ingest(&snap);
        let system = self.accountant.system();
        let system_delta = [system.total_up - system_before.0, system.total_down - system_before.1];
        let mut app_deltas: HashMap<AppId, [u64; 2]> = HashMap::new();
        let quota_periods: Vec<(RuleId, Period)> = self
            .rules
            .enabled()
            .filter_map(|r| match r.action {
                Action::Quota { period, .. } => Some((r.id, period)),
                _ => None,
            })
            .collect();
        for (id, period) in quota_periods {
            let key = self.key_for(period);
            self.quotas.begin(id, &key, now.timestamp());
        }

        let conns: HashMap<&ConnKey, &Connection> = snap.connections.iter().map(|c| (&c.key, c)).collect();
        self.conn_rates.clear();
        for d in &deltas {
            self.conn_rates.insert(
                d.key.clone(),
                (d.up.saturating_mul(1000) / elapsed_ms, d.down.saturating_mul(1000) / elapsed_ms),
            );
            if d.loopback && !self.count_loopback {
                continue;
            }
            if let Some(app) = &d.app {
                self.usage.record(&day, app, d.up, d.down);
                let entry = app_deltas.entry(app.clone()).or_default();
                entry[0] += d.up;
                entry[1] += d.down;
                if let Some(remote) = d.key.remote {
                    self.remotes.record(app, remote, d.key.protocol, d.up, d.down, snap.mono_ms);
                }
            }
            let Some(conn) = conns.get(&d.key) else { continue };
            let ctx = MatchCtx { conn, process: snap.process_of(conn) };
            for id in self.effective.decide(&ctx, &[]).quotas {
                if let Some(Action::Quota { period, direction, .. }) =
                    self.effective.get(id).map(|r| &r.action)
                {
                    let bytes = match direction {
                        Direction::In => d.down,
                        Direction::Out => d.up,
                        Direction::Both => d.up.saturating_add(d.down),
                    };
                    let key = self.key_for(*period);
                    self.quotas.record(id, &key, bytes);
                }
            }
        }

        self.history.record(now.timestamp(), system_delta, app_deltas.iter().map(|(app, b)| (app, *b)));

        let mut new_apps = Vec::new();
        let seen: Vec<AppId> = snap.processes.values().map(|p| p.app_id()).collect();
        self.learn_apps(seen);
        let mut asked = false;
        let now_secs = now.timestamp();
        self.not_asked.retain(|_, until| until.is_none_or(|t| t > now_secs));
        // A program whose only connections are to this daemon's API (`nwl`,
        // the desktop app, with loopback counted) isn't using the network:
        // it is neither new nor asked about.
        let api_only: std::collections::HashSet<u32> = {
            let (mut api, mut other) = (std::collections::HashSet::new(), std::collections::HashSet::new());
            for c in snap.connections.iter() {
                let Some(pid) = c.pid else { continue };
                let to_api = self
                    .api_port
                    .zip(c.key.remote)
                    .is_some_and(|(port, r)| r.ip().is_loopback() && r.port() == port);
                if to_api {
                    api.insert(pid)
                } else {
                    other.insert(pid)
                };
            }
            api.difference(&other).copied().collect()
        };
        for process in snap.processes.values() {
            if api_only.contains(&process.pid) {
                continue;
            }
            let app = process.app_id();
            // Waiting apps and apps answered for a while aren't known yet
            // (and not new either): an answer, the time or a restart decides.
            let undecided = self.pending.iter().any(|p| p.app == app) || self.not_asked.contains_key(&app);
            let unknown = !undecided && !self.known_apps.contains(&app);
            if unknown && !self.room_for_known_app(now.timestamp()) {
                self.app_samples.insert(app, process.clone());
                continue;
            }
            let ask = self.settings.ask_new_apps
                && (self.settings.ask_system_services || !process.is_system_service());
            if unknown && ask && !self.suppress_new_app_events && self.pending.len() >= MAX_WAITING {
                // Not remembered either: asked once some are answered.
                self.report_limit(
                    "waiting apps",
                    format!(
                        "{MAX_WAITING} apps are waiting for an answer, the most held: newer ones run \
                         unheld until some are answered"
                    ),
                );
                self.app_samples.insert(app, process.clone());
                continue;
            }
            if unknown
                && Arc::make_mut(&mut self.known_apps).insert(app.clone())
                && !self.suppress_new_app_events
            {
                let name = self.app_name(&app);
                if ask {
                    // Known only once answered: a restart asks again.
                    Arc::make_mut(&mut self.known_apps).remove(&app);
                    let since = chrono::Utc::now().timestamp_millis();
                    self.pending.push(Prompt { app: app.clone(), name: name.clone(), since });
                    if self.blocking_rule(&app, Some(process)).is_none() {
                        self.push_event(EventKind::AskNewApp { app: app.clone(), name });
                    }
                    asked = true;
                } else {
                    new_apps.push((app.clone(), name));
                }
            }
            self.app_samples.insert(app, process.clone());
        }
        self.suppress_new_app_events = false;
        for (app, name) in new_apps {
            self.push_event(EventKind::NewApp { app, name });
        }
        if asked {
            self.refresh_effective();
        }
        self.app_samples.retain(|app, _| self.accountant.apps().any(|a| &a.app == app));

        let mut spikes = Vec::new();
        for a in self.accountant.apps() {
            spikes.extend(self.spikes.observe(&a.app, a.rate_up, a.rate_down, snap.mono_ms));
        }
        let accountant = &self.accountant;
        self.spikes.retain(|app| accountant.apps().any(|a| &a.app == app));
        for s in spikes {
            let name = self.app_name(&s.app);
            self.push_event(EventKind::TrafficSpike {
                app: s.app,
                name,
                direction: s.direction,
                rate: s.rate,
                usual: s.usual,
            });
        }

        self.check_identities(now.timestamp());
        self.refresh_exhausted();
        self.quotas_primed = true;
        self.snapshot = snap;
        self.dirty = true;
    }

    /// The used-up quotas that block if `rules` were the rule set: those
    /// not set to slow traffic instead.
    fn blocking_quotas(&self, rules: &RuleSet) -> Vec<RuleId> {
        self.used_up
            .iter()
            .copied()
            .filter(|&id| {
                !matches!(rules.get(id).map(|r| &r.action), Some(Action::Quota { then_limit: Some(_), .. }))
            })
            .collect()
    }

    fn refresh_exhausted(&mut self) {
        let keys = self.period_keys.clone();
        let status =
            self.quotas.status(&self.effective, |p| keys.get(period_name(p)).cloned().unwrap_or_default());
        let mut used_up = Vec::new();
        for s in &status {
            let name = self.rules.get(s.rule).map(|r| r.name.clone()).unwrap_or_default();
            let announce = self.quotas_primed;
            if s.exhausted {
                used_up.push(s.rule);
                if !self.used_up.contains(&s.rule) && announce {
                    self.push_event(EventKind::QuotaExhausted {
                        rule: s.rule,
                        name,
                        slowed_to: s.then_limit,
                    });
                }
            } else if u128::from(s.used) * 10 >= u128::from(s.limit) * 8
                && self.warned.get(&s.rule) != Some(&s.period_key)
            {
                self.warned.insert(s.rule, s.period_key.clone());
                if announce {
                    self.push_event(EventKind::QuotaWarning { rule: s.rule, name, percent: 80 });
                }
            }
        }
        let slowed = |used_up: &[RuleId], blocking: &[RuleId]| -> Vec<RuleId> {
            used_up.iter().copied().filter(|id| !blocking.contains(id)).collect()
        };
        let slowed_before = slowed(&self.used_up, &self.exhausted);
        self.used_up = used_up;
        self.exhausted = self.blocking_quotas(&self.rules);
        if slowed(&self.used_up, &self.exhausted) != slowed_before {
            self.refresh_effective();
        }
    }

    /// A copy of what to enforce, so the enforcer can run without holding
    /// the engine lock (installing rules can take seconds).
    pub fn policy_snapshot(&self) -> PolicySnapshot {
        let p = self.policy();
        PolicySnapshot {
            rules: p.rules.clone(),
            exhausted: p.exhausted_quotas.to_vec(),
            snapshot: self.snapshot.clone(),
            known_apps: Arc::clone(&self.known_apps),
            hold: p.hold.clone(),
            version: self.policy_version(),
        }
    }

    /// A fingerprint of the policy the rules ask for now: what is enforced,
    /// not how it was configured, so it changes exactly when enforcement must.
    pub fn policy_version(&self) -> String {
        use std::hash::{Hash, Hasher};
        let p = self.policy();
        let mut h = std::collections::hash_map::DefaultHasher::new();
        serde_json::to_string(&p.rules.rules).unwrap_or_default().hash(&mut h);
        p.exhausted_quotas.hash(&mut h);
        if let Some(hold) = &p.hold {
            hold.system_too.hash(&mut h);
            hold.allowed.iter().collect::<std::collections::BTreeSet<_>>().hash(&mut h);
        }
        format!("{:016x}", h.finish())
    }

    /// What the rules decide now for a made-up connection (nothing is sent).
    pub fn simulate(&self, req: &SimulateRequest) -> SimulateResult {
        use nwl_core::model::Protocol;
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
        let mut notes = Vec::new();
        let (mut remote, mut port) = (req.remote, req.port);
        let mut by_name = None;
        if let (None, Some(typed)) = (remote, req.domain.as_deref()) {
            match nwl_core::dns::host_and_port(typed) {
                None => notes.push(format!("{} isn't a name or an address, so it is left out", typed.trim())),
                Some((host, typed_port)) => {
                    port = port.or(typed_port);
                    match host.parse::<IpAddr>() {
                        Ok(ip) => remote = Some(ip),
                        Err(_) => {
                            let (ip, rules) = self.rules_for_host(&host);
                            notes.push(match ip {
                                Some(ip) => format!("{host} was last seen at {ip}; that address is used"),
                                None => format!(
                                    "{host} hasn't been looked up yet, so its address isn't known: rules about \
                                     names were checked, rules about addresses can't be"
                                ),
                            });
                            remote = Some(ip.unwrap_or(UNKNOWN_ADDRESS));
                            by_name = Some(rules);
                        }
                    }
                }
            }
        }
        let effective = by_name.as_ref().unwrap_or(&self.effective);
        let unspecified = match remote {
            Some(IpAddr::V6(_)) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            _ => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        };
        let conn = Connection {
            key: ConnKey {
                protocol: req.protocol.unwrap_or(Protocol::Tcp),
                local: SocketAddr::new(unspecified, req.local_port.unwrap_or(0)),
                remote: remote.map(|ip| SocketAddr::new(ip, port.unwrap_or(0))),
                cookie: 0,
            },
            state: None,
            pid: Some(0),
            uid: req.uid,
            bytes_sent: None,
            bytes_recv: None,
            rtt_us: None,
            closed: false,
        };
        let app = req.app.trim();
        let is_path = app.contains(['/', '\\']);
        let name = app.rsplit(['/', '\\']).next().unwrap_or(app).to_string();
        let process = ProcessInfo { pid: 0, name, exe: is_path.then(|| app.into()), uid: req.uid };
        if !is_path {
            notes.push("only a name was given: rules written for a program's path can't match".into());
        }
        let ctx = MatchCtx { conn: &conn, process: Some(&process) };
        let decision = effective.decide(&ctx, &self.exhausted);

        let gap = |id: RuleId| {
            let reasons: Vec<&str> =
                self.status.gaps.iter().filter(|g| g.rule == id).map(|g| g.reason.as_str()).collect();
            (!reasons.is_empty()).then(|| reasons.join("; "))
        };
        let mut rules = Vec::new();
        for rule in &effective.rules {
            if throttled_quota(rule.id).is_some() {
                // Described with the quota it stands in for.
                continue;
            }
            let own = self.rules.get(rule.id);
            let (applies, outcome) = if own.is_some_and(|r| !r.enabled) {
                (false, "off".to_string())
            } else if !rule.enabled {
                (false, "not in effect now (schedule or network)".to_string())
            } else if let Some(why) = rule.matcher.mismatch(&ctx) {
                (false, format!("doesn't apply: {why}"))
            } else {
                let (decides_in, decides_out) =
                    (decision.incoming == Some(rule.id), decision.outgoing == Some(rule.id));
                let decides = decides_in || decides_out;
                // Which traffic it decides, when only one direction.
                let which = match (decides_in, decides_out) {
                    (true, false) => " incoming traffic",
                    (false, true) => " outgoing traffic",
                    _ => "",
                };
                let outcome = match &rule.action {
                    Action::Quota { limit, period, then_limit, .. } => {
                        let used = self.quotas.used(rule.id, &self.key_for(*period));
                        let used = match period {
                            Period::Day => format!("{} of {limit} used today", format_bytes(used)),
                            p => format!("{} of {limit} used this {}", format_bytes(used), period_name(*p)),
                        };
                        if decides {
                            format!("decides: blocks, the quota is used up ({used})")
                        } else if let Some(rate) = then_limit.filter(|_| self.used_up.contains(&rule.id)) {
                            format!("slows to {rate}: the quota is used up ({used})")
                        } else {
                            format!("counts toward the quota ({used})")
                        }
                    }
                    Action::Limit { download, upload } => {
                        let rate =
                            |r: &Option<nwl_core::rate::Rate>| r.map_or("no limit".into(), |r| r.to_string());
                        format!("limits: download {}, upload {}", rate(download), rate(upload))
                    }
                    Action::Allow if decides => format!("decides: allows{which}"),
                    Action::Block { .. } if decides => format!("decides: blocks{which}"),
                    _ => match decision.access_rule {
                        Some(first) => format!("would apply, but rule {first} decides first"),
                        None => "would apply".into(),
                    },
                };
                (true, outcome)
            };
            let not_enforced = if applies { gap(rule.id) } else { None };
            rules.push(RuleTrace { rule: rule.id, name: rule.name.clone(), applies, outcome, not_enforced });
        }

        if port.is_none() && effective.rules.iter().any(|r| !r.matcher.remote_ports.is_empty()) {
            notes.push("no port was given, so rules for particular ports don't apply".into());
        }
        if self.status.monitor.starts_with("simulated") {
            notes.push("demo mode: the rules are evaluated, but nothing is really blocked".into());
        }
        let blocked_in = effective.blocks(&decision, Direction::In);
        let blocked_out = effective.blocks(&decision, Direction::Out);
        let allowed =
            |id: Option<RuleId>| id.map_or("allowed".to_string(), |id| format!("allowed by rule {id}"));
        let verdict = match (decision.incoming, decision.outgoing) {
            (Some(i), Some(o)) if blocked_in && blocked_out && i == o => format!("blocked by rule {o}"),
            (Some(i), Some(o)) if blocked_in && blocked_out => {
                format!("blocked: outgoing by rule {o}, incoming by rule {i}")
            }
            (i, Some(o)) if blocked_out => {
                format!("outgoing traffic blocked by rule {o}; incoming {}", allowed(i))
            }
            (Some(i), o) if blocked_in => {
                format!("incoming traffic blocked by rule {i}; outgoing {}", allowed(o))
            }
            _ => match decision.access_rule {
                Some(id) => format!("allowed by rule {id}"),
                None => "allowed (no allow or block rule applies)".to_string(),
            },
        };
        // A used-up quota that slows traffic is named as itself.
        let limits: Vec<RuleId> =
            decision.limits.iter().map(|&id| throttled_quota(id).unwrap_or(id)).collect();
        let verdict = if !decision.blocked && !limits.is_empty() {
            let ids: Vec<String> = limits.iter().map(|id| id.to_string()).collect();
            format!("{verdict}, limited by rule {}", ids.join(", "))
        } else {
            verdict
        };
        // What the rules say isn't what happens while they aren't applied.
        let idle = match (self.status.paused, self.status.enforcing) {
            (true, _) => Some("rules are paused"),
            (_, false) => Some("this computer only watches"),
            _ => None,
        };
        let verdict = match idle {
            Some(why) if decision.blocked || !limits.is_empty() => {
                format!("allowed for now, {why}. Otherwise: {verdict}")
            }
            _ => verdict,
        };
        // Why it may fail all the same.
        if !decision.blocked && idle.is_none() {
            let apps = self.apps();
            let service = apps.iter().find(|a| a.blocked && a.app.0 != app && a.app.keeps_computer_online());
            if let Some(a) = service {
                notes.push(format!(
                    "{} is blocked, and other programs need it to look up names or to connect: if something \
                     can't connect, that can be why",
                    a.name
                ));
            }
        }
        SimulateResult {
            verdict,
            blocked: decision.blocked,
            in_force: idle.is_none(),
            decided_by: decision.access_rule,
            limits,
            quotas: decision.quotas,
            rules,
            notes,
        }
    }

    pub fn policy(&self) -> Policy<'_> {
        if self.status.paused {
            return Policy {
                rules: &self.no_rules,
                exhausted_quotas: &[],
                snapshot: &self.snapshot,
                known_apps: &self.known_apps,
                hold: None,
            };
        }
        Policy {
            rules: &self.effective,
            exhausted_quotas: &self.exhausted,
            snapshot: &self.snapshot,
            known_apps: &self.known_apps,
            hold: self.hold(),
        }
    }

    /// Who may connect without being asked about first, when new apps are
    /// held. Not before the first sample ever (everything is new then), nor
    /// when an app that was stopped couldn't be asked about.
    fn hold(&self) -> Option<Hold> {
        let can_ask = self.settings.ask_new_apps
            && !self.suppress_new_app_events
            && self.pending.len() < MAX_WAITING
            && self.known_apps.len() < MAX_PROGRAMS;
        can_ask.then(|| Hold {
            allowed: self.not_asked.keys().cloned().collect(),
            system_too: self.settings.ask_system_services,
        })
    }

    /// Open connections the current rules block, to be closed. Firewall
    /// rules only stop new connections (Windows) or match the cgroup a
    /// socket was *created* in (Linux), so a connection opened before a
    /// block, an exhausted quota or an "ask" applied would otherwise carry
    /// on. Each connection is returned once; loopback is left alone, as
    /// the firewall does by default. Nothing while paused or failing.
    pub fn connections_to_cut(&mut self) -> Vec<ConnKey> {
        if self.status.paused || !self.status.enforcing || self.status.error.is_some() {
            return Vec::new();
        }
        let open: std::collections::HashSet<&ConnKey> =
            self.snapshot.connections.iter().filter(|c| !c.closed).map(|c| &c.key).collect();
        self.cut.retain(|k| open.contains(k));
        let mut out = Vec::new();
        for conn in &self.snapshot.connections {
            if conn.closed || conn.key.remote.is_none() || conn.is_loopback() || self.cut.contains(&conn.key)
            {
                continue;
            }
            let process = self.snapshot.process_of(conn);
            if self.effective.decide(&MatchCtx { conn, process }, &self.exhausted).blocked {
                self.cut.insert(conn.key.clone());
                out.push(conn.key.clone());
            }
        }
        out
    }

    /// Pauses or resumes all rules. While paused nothing is blocked or
    /// limited, but traffic and quotas are still counted. Not persisted: a
    /// restart resumes, so a forgotten pause cannot outlive the daemon.
    pub fn set_paused(&mut self, paused: bool) {
        if self.status.paused != paused {
            self.status.paused = paused;
            self.push_event(if paused { EventKind::Paused } else { EventKind::Resumed });
        }
    }

    pub fn record_enforcement(&mut self, version: &str, result: Result<EnforceReport, String>) {
        match result {
            Ok(report) => {
                self.status.applied_version = version.to_string();
                if self.status.error.take().is_some() {
                    self.push_event(EventKind::EnforcementRecovered);
                }
                self.status.failing_since = None;
                self.status.applied_at = Some(chrono::Utc::now().timestamp());
                let new = self.monitor_warnings.iter().filter(|w| !self.startup_warnings.contains(w));
                self.status.warnings =
                    self.startup_warnings.iter().chain(new).cloned().chain(report.warnings).collect();
                // A limit standing in for a used-up quota is reported as
                // the quota, the rule the user wrote.
                self.status.gaps = report
                    .gaps
                    .into_iter()
                    .map(|mut g| {
                        if let Some(q) = throttled_quota(g.rule) {
                            g.rule = q;
                            g.reason = format!("slowing once used up: {}", g.reason);
                        }
                        g
                    })
                    .collect();
            }
            Err(message) => {
                if self.status.error.as_deref() != Some(message.as_str()) {
                    self.push_event(EventKind::EnforcementError { message: message.clone() });
                }
                self.status.error = Some(message);
                self.status.failing_since.get_or_insert_with(|| chrono::Utc::now().timestamp());
            }
        }
    }

    /// Persists statistics if they changed. Rules are saved on every change.
    /// Saves everything (at shutdown).
    pub fn save(&mut self) -> anyhow::Result<()> {
        self.save_state(true)
    }

    fn save_state(&mut self, everything: bool) -> anyhow::Result<()> {
        for pending in self.prepare_save(everything)? {
            if let Err(e) = self.store.write(pending) {
                self.save_failed();
                return Err(e);
            }
        }
        Ok(())
    }

    /// Serializes the state that changed and counts it as saved: every few
    /// seconds quota usage and the small files (unchanged files aren't
    /// rewritten), the traffic history, which is large, at most every
    /// [`HISTORY_SAVE_SECS`]; with `everything`, all of it. The caller writes it with
    /// [`store`](Self::store) after releasing the engine lock, so API calls
    /// don't wait for the disk, and calls [`save_failed`](Self::save_failed)
    /// if that fails.
    pub fn prepare_save(&mut self, everything: bool) -> anyhow::Result<Vec<crate::store::Pending>> {
        if !self.dirty {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        out.extend(self.store.encode(QUOTAS, &self.quotas)?);
        out.extend(self.store.encode(USAGE, &self.usage)?);
        out.extend(self.store.encode(KNOWN_APPS, &*self.known_apps)?);
        out.extend(self.store.encode(IDENTITIES, &self.identities)?);
        let history_due = self.history_saved.is_none_or(|t| t.elapsed().as_secs() >= HISTORY_SAVE_SECS);
        if everything || history_due {
            out.extend(self.store.encode(HISTORY, &self.history)?);
            self.history_saved = Some(std::time::Instant::now());
        }
        self.dirty = false;
        Ok(out)
    }

    /// A prepared save couldn't be written: try everything again next time.
    pub fn save_failed(&mut self) {
        self.dirty = true;
        self.history_saved = None;
    }

    /// Where state is saved, for writing a [`prepare_save`](Self::prepare_save)
    /// outside the engine lock.
    pub fn store(&self) -> std::sync::Arc<Store> {
        self.store.clone()
    }

    fn save_rules(&self) -> anyhow::Result<()> {
        self.store.save(RULES, &self.rules.rules)
    }

    /// What a member (`uid`) may do with a rule: add one (`id` `None`) or
    /// change or remove their own. Returns the rule as it will be stored:
    /// limited to their account's traffic and marked as theirs. Blocks,
    /// limits and quotas only: they can't allow anything, so wherever they
    /// sit in the list they can't weaken another rule (limits and quotas
    /// always apply; a block only decides the member's own traffic).
    pub fn member_rule(
        &self,
        uid: u32,
        id: Option<RuleId>,
        rule: Option<Rule>,
    ) -> Result<Option<Rule>, String> {
        match id {
            Some(id) => match self.rules.get(id) {
                Some(r) if r.owner == Some(uid) => {}
                Some(_) => return Err("members can change only the rules they added".into()),
                None => return Err(format!("no rule {id}")),
            },
            None => {
                let owned = self.rules.rules.iter().filter(|r| r.owner == Some(uid)).count();
                if owned >= MAX_MEMBER_RULES {
                    return Err(format!("a member can have at most {MAX_MEMBER_RULES} rules"));
                }
            }
        }
        let Some(mut rule) = rule else { return Ok(None) };
        if matches!(rule.action, Action::Allow) {
            return Err("members can add blocks, limits and quotas, not allow rules".into());
        }
        match rule.matcher.uid {
            None => rule.matcher.uid = Some(uid),
            Some(u) if u == uid => {}
            Some(_) => return Err("a member's rules can cover only their own account's traffic".into()),
        }
        rule.owner = Some(uid);
        Ok(Some(rule))
    }

    pub fn add_rule(&mut self, mut rule: Rule) -> Result<RuleId, RuleError> {
        rule.unconfirmed = None;
        // The same quota rule coming back (an undo) gets its usage back.
        let removed = self.removed_quotas.iter().position(|(r, _)| {
            r.id == rule.id
                && r.matcher == rule.matcher
                && r.action == rule.action
                && r.schedule == rule.schedule
        });
        let id = self.rules.add(rule)?;
        if let Some((old, usage)) = removed.and_then(|i| self.removed_quotas.remove(i)) {
            if old.id == id {
                self.quotas.restore(id, usage);
            }
        }
        self.rules_changed();
        let name = self.rules.get(id).map(|r| r.name.clone()).unwrap_or_default();
        self.push_event(EventKind::RuleAdded { rule: id, name });
        Ok(id)
    }

    pub fn replace_rule(&mut self, id: RuleId, mut rule: Rule) -> Result<(), RuleError> {
        rule.unconfirmed = None;
        // Whoever edits it, a member's rule stays theirs.
        rule.owner = self.rules.get(id).and_then(|r| r.owner);
        let name = rule.name.clone();
        let old = self.rules.clone();
        self.rules.replace(id, rule)?;
        self.quotas.forget_changed(&old, &self.rules);
        self.rules_changed();
        self.push_event(EventKind::RuleChanged { rule: id, name });
        Ok(())
    }

    pub fn remove_rule(&mut self, id: RuleId) -> Result<Rule, RuleError> {
        let rule = self.rules.remove(id)?;
        if let Some(usage) = self.quotas.take(id) {
            if self.removed_quotas.len() == 16 {
                self.removed_quotas.pop_front();
            }
            self.removed_quotas.push_back((rule.clone(), usage));
        }
        self.rules_changed();
        self.push_event(EventKind::RuleRemoved { rule: id, name: rule.name.clone() });
        Ok(rule)
    }

    /// Makes the change just made to rule `id` undo itself after `secs`
    /// seconds unless confirmed. `before` is the rule as it was (`None`: the
    /// change added it); a change on top of an unconfirmed one keeps the
    /// first one's starting point.
    pub fn require_confirmation(
        &mut self,
        id: RuleId,
        secs: u64,
        before: Option<Rule>,
    ) -> Result<(), RuleError> {
        let previous = match before {
            Some(Rule { unconfirmed: Some(u), .. }) => u.previous,
            other => other.map(Box::new),
        };
        let revert_at = chrono::Utc::now().timestamp().saturating_add(secs.min(i64::MAX as u64) as i64);
        let rule = self.rules.rules.iter_mut().find(|r| r.id == id).ok_or(RuleError::NotFound(id))?;
        rule.unconfirmed = Some(Unconfirmed { revert_at, previous });
        self.rules_changed();
        Ok(())
    }

    /// Keeps an unconfirmed change. `false` when there was none to confirm.
    pub fn confirm_rule(&mut self, id: RuleId) -> Result<bool, RuleError> {
        let rule = self.rules.rules.iter_mut().find(|r| r.id == id).ok_or(RuleError::NotFound(id))?;
        let was = rule.unconfirmed.take().is_some();
        if was {
            self.rules_changed();
        }
        Ok(was)
    }

    /// Undoes changes whose confirmation didn't come in time.
    fn revert_unconfirmed(&mut self, now: i64) {
        let due = |r: &Rule| r.unconfirmed.as_ref().is_some_and(|u| u.revert_at <= now);
        if !self.rules.rules.iter().any(due) {
            return;
        }
        let old = self.rules.clone();
        let mut reverted = Vec::new();
        let mut kept = Vec::with_capacity(self.rules.rules.len());
        for mut rule in std::mem::take(&mut self.rules.rules) {
            if !due(&rule) {
                kept.push(rule);
                continue;
            }
            reverted.push((rule.id, rule.name.clone()));
            if let Some(mut previous) = rule.unconfirmed.take().and_then(|u| u.previous) {
                previous.id = rule.id;
                previous.unconfirmed = None;
                kept.push(*previous);
            }
        }
        self.rules.rules = kept;
        self.quotas.forget_changed(&old, &self.rules);
        self.rules_changed();
        for (rule, name) in reverted {
            self.push_event(EventKind::RuleReverted { rule, name });
        }
    }

    /// Removes temporary rules whose time is up.
    fn remove_expired(&mut self, now: i64) {
        let expired: Vec<Rule> = self.rules.rules.iter().filter(|r| r.expired(now)).cloned().collect();
        if expired.is_empty() {
            return;
        }
        self.rules.rules.retain(|r| !r.expired(now));
        self.rules_changed();
        for rule in expired {
            self.push_event(EventKind::RuleExpired { rule: rule.id, name: rule.name });
        }
    }

    /// Moves a rule to `index` in evaluation order.
    pub fn move_rule(&mut self, id: RuleId, index: usize) -> Result<(), RuleError> {
        let rule = self.rules.remove(id)?;
        let index = index.min(self.rules.rules.len());
        self.rules.rules.insert(index, rule);
        self.rules_changed();
        Ok(())
    }

    fn rules_changed(&mut self) {
        self.quotas.retain_rules(&self.rules);
        self.warned.retain(|id, _| self.rules.get(*id).is_some());
        self.refresh_effective();
        self.refresh_exhausted();
        if let Err(e) = self.save_rules() {
            tracing::error!("saving rules: {e:#}");
        }
    }

    pub fn apps(&self) -> Vec<AppView> {
        let mut apps: Vec<AppView> = self
            .accountant
            .apps()
            .map(|s| {
                let sample = self.app_samples.get(&s.app);
                let (scoped, off): (Vec<&Rule>, Vec<&Rule>) = self
                    .rules
                    .rules
                    .iter()
                    .filter(|r| match (&r.matcher.app, sample) {
                        (Some(p), Some(proc_)) => p.matches_process(proc_),
                        (Some(p), None) => p.matches_app(&s.app),
                        (None, _) => false,
                    })
                    .partition(|r| r.enabled);
                // The one-click toggles control unconditional app-wide rules:
                // the app's own before one for several apps.
                let own = nwl_core::rules::glob_escape(&s.app.0);
                let one_click = |wanted: fn(&Action) -> bool| {
                    let mut rules: Vec<&&Rule> = scoped
                        .iter()
                        .filter(|r| app_only(r) && r.schedule.is_none() && r.network.is_none())
                        .filter(|r| wanted(&r.action))
                        .collect();
                    rules.sort_by_key(|r| r.matcher.app.as_ref().is_none_or(|p| p.0 != own));
                    rules.first().map(|r| r.id)
                };
                let block_rule = one_click(|a| matches!(a, Action::Block { direction: Direction::Both }));
                let limit_rule = one_click(|a| matches!(a, Action::Limit { .. }));
                // Decided like enforcement decides: an exhausted quota blocks,
                // otherwise in each direction the first allow or block rule
                // for it wins. Blocked means blocked both ways.
                let used_up = self
                    .effective
                    .enabled()
                    .filter(|r| app_only(r) && scoped.iter().any(|s| s.id == r.id))
                    .find(|r| self.exhausted.contains(&r.id));
                let by_rule = self.blocking_rule(&s.app, sample);
                let blocked_by = used_up.map(|r| r.id).or(by_rule);
                let info = self.app_info.get(&s.app).and_then(Option::as_ref);
                let held = self.pending.iter().any(|p| p.app == s.app);
                AppView {
                    app: s.app.clone(),
                    name: info.map_or_else(|| s.name.clone(), |i| i.name.clone()),
                    icon: info.is_some_and(|i| i.icon.is_some()),
                    waiting: held && by_rule.is_none(),
                    sha256: self.identities.get(&s.app).map(|f| f.sha256.clone()),
                    program_since: self.identities.get(&s.app).map(|f| f.since),
                    pids: s.pids.iter().copied().collect(),
                    connections: s.connections,
                    rate_up: s.rate_up,
                    rate_down: s.rate_down,
                    total_up: s.total_up,
                    total_down: s.total_down,
                    history: s.history.samples().collect(),
                    rules: scoped.iter().map(|r| r.id).collect(),
                    block_rule,
                    limit_rule,
                    blocked: blocked_by.is_some() || held,
                    blocked_by,
                    off_rules: off.iter().map(|r| r.id).collect(),
                }
            })
            .collect();
        apps.sort_by(|a, b| {
            (b.rate_up + b.rate_down)
                .cmp(&(a.rate_up + a.rate_down))
                .then((b.total_up + b.total_down).cmp(&(a.total_up + a.total_down)))
                .then(a.name.cmp(&b.name))
        });
        apps
    }

    pub fn connections(&self, app: Option<&str>) -> Vec<ConnView> {
        let dns = self.dns.lock().unwrap_or_else(|p| p.into_inner());
        let mut out: Vec<ConnView> = self
            .snapshot
            .connections
            .iter()
            // Closed sockets are only reported so their last bytes count.
            .filter(|conn| !conn.closed)
            .filter_map(|conn| {
                let process = self.snapshot.process_of(conn);
                let app_id = process.map(|p| p.app_id());
                if let Some(filter) = app {
                    if app_id.as_ref().map(|a| a.0.as_str()) != Some(filter) {
                        return None;
                    }
                }
                let decision = self.effective.decide(&MatchCtx { conn, process }, &self.exhausted);
                let (rate_up, rate_down) = self.conn_rates.get(&conn.key).copied().unwrap_or((0, 0));
                let remote_host =
                    self.resolver.as_ref().zip(conn.key.remote).and_then(|(r, addr)| r.lookup(addr.ip()));
                let domain = conn.key.remote.and_then(|r| {
                    let now = chrono::Utc::now().timestamp();
                    dns.names(r.ip(), now).first().map(|n| n.to_string())
                });
                let location = conn.key.remote.map(|r| self.locate(r.ip())).unwrap_or_default();
                Some(ConnView {
                    conn: conn.clone(),
                    remote_host,
                    domain,
                    location,
                    name: app_id.as_ref().map(|a| self.app_name(a)),
                    app: app_id,
                    rate_up,
                    rate_down,
                    blocked: decision.blocked,
                    access_rule: decision.access_rule,
                    // A used-up quota that slows traffic is shown as itself.
                    limits: decision.limits.iter().map(|&id| throttled_quota(id).unwrap_or(id)).collect(),
                })
            })
            .collect();
        out.sort_by(|a, b| {
            (b.rate_up + b.rate_down).cmp(&(a.rate_up + a.rate_down)).then(a.conn.key.cmp(&b.conn.key))
        });
        out
    }

    /// Remote addresses by traffic: of one app (full path), or of all apps.
    pub fn remotes(&self, app: Option<&str>, limit: usize) -> Vec<RemoteView> {
        let canonical = |ip: std::net::IpAddr| match ip {
            std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map(std::net::IpAddr::V4).unwrap_or(ip),
            v4 => v4,
        };
        let open = |ip: std::net::IpAddr, app: Option<&AppId>| {
            self.snapshot
                .connections
                .iter()
                .filter(|c| !c.closed && c.key.remote.is_some_and(|r| canonical(r.ip()) == ip))
                .filter(|c| app.is_none() || self.snapshot.process_of(c).map(|p| p.app_id()).as_ref() == app)
                .count()
        };
        let dns = self.dns.lock().unwrap_or_else(|p| p.into_inner());
        let now = chrono::Utc::now().timestamp();
        let view = |ip, s: &RemoteStats, apps: Vec<AppId>, app: Option<&AppId>| RemoteView {
            ip,
            host: self.resolver.as_ref().and_then(|r| r.lookup(ip)),
            domain: dns.names(ip, now).first().map(|n| n.to_string()),
            location: self.locate(ip),
            up: s.up,
            down: s.down,
            ports: s.ports.iter().copied().collect(),
            protocols: s.protocols.iter().copied().collect(),
            apps,
            open_connections: open(ip, app),
            idle_secs: self.snapshot.mono_ms.saturating_sub(s.last_seen_ms) / 1000,
        };
        match app {
            Some(path) => {
                let app = AppId(path.to_string());
                self.remotes
                    .of_app(&app)
                    .into_iter()
                    .take(limit)
                    .map(|(ip, s)| view(ip, s, vec![], Some(&app)))
                    .collect()
            }
            None => self
                .remotes
                .all()
                .into_iter()
                .take(limit)
                .map(|(ip, s, apps)| view(ip, &s, apps, None))
                .collect(),
        }
    }

    pub fn quota_status(&self) -> Vec<QuotaStatus> {
        let keys = &self.period_keys;
        let now = chrono::Local::now();
        let mut status =
            self.quotas.status(&self.rules, |p| keys.get(period_name(p)).cloned().unwrap_or_default());
        for q in &mut status {
            let bounds = nwl_core::quota::period_bounds(q.period, &now);
            q.forecast =
                nwl_core::quota::forecast(q.used, q.limit, bounds, q.counting_since, now.timestamp());
        }
        status
    }

    pub fn events_since(&self, after: u64) -> Vec<Event> {
        self.events.iter().filter(|e| e.id > after).cloned().collect()
    }

    /// Traffic over `range`, machine-wide or for one app (full path).
    pub fn history(&self, range: nwl_core::history::Range, app: Option<&str>) -> nwl_core::api::HistoryView {
        let now = chrono::Utc::now().timestamp();
        let app = app.map(|a| AppId(a.to_string()));
        nwl_core::api::HistoryView {
            range,
            step_secs: range.geometry().1,
            points: self.history.series(range, app.as_ref(), now),
            apps: self
                .history
                .top_apps(range, now)
                .into_iter()
                .map(|(app, [up, down])| UsageEntry { name: app.display_name().to_string(), app, up, down })
                .collect(),
        }
    }

    /// The history of `range` as CSV (see [`nwl_core::history::to_csv`]).
    pub fn history_csv(&self, range: nwl_core::history::Range, app: Option<&str>) -> String {
        let points = self.history.aggregate(range, chrono::Utc::now().timestamp());
        nwl_core::history::to_csv(&points, app.map(|a| AppId(a.to_string())).as_ref())
    }

    /// Daily usage per app as CSV: `day,app,upload_bytes,download_bytes`.
    /// Per day and app; only one app's rows when `app` is given.
    pub fn usage_csv(&self, days: usize, app: Option<&str>) -> String {
        let mut out = String::from("day,app,upload_bytes,download_bytes\n");
        for d in self.usage(days) {
            for a in d.apps.into_iter().filter(|a| app.is_none_or(|app| a.app.0 == app)) {
                out += &format!("{},{},{},{}\n", d.day, nwl_core::history::csv_field(&a.app.0), a.up, a.down);
            }
        }
        out
    }

    pub fn usage(&self, days: usize) -> Vec<UsageDay> {
        self.usage
            .last_days(days)
            .map(|(day, apps)| {
                let mut apps: Vec<UsageEntry> = apps
                    .iter()
                    .map(|(app, [up, down])| UsageEntry {
                        name: app.display_name().to_string(),
                        app: app.clone(),
                        up: *up,
                        down: *down,
                    })
                    .collect();
                apps.sort_by_key(|a| std::cmp::Reverse(a.up + a.down));
                UsageDay { day: day.clone(), apps }
            })
            .collect()
    }

    pub fn system_history(&self) -> Vec<(u64, u64)> {
        self.accountant.system_history().samples().collect()
    }

    /// Compact per-tick state for live updates (no per-app history).
    pub fn overview(&self) -> Overview {
        let mut apps = self.apps();
        for app in &mut apps {
            app.history = Vec::new();
        }
        let status = EnforcementStatus { policy_version: self.policy_version(), ..self.status.clone() };
        Overview {
            mono_ms: self.snapshot.mono_ms,
            system: self.accountant.system().clone(),
            apps,
            quotas: self.quota_status(),
            status,
            idle: self.idle_rules(),
            last_event: self.next_event_id - 1,
            network: self.network_view(),
            prompts: self.prompts(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use nwl_core::model::{ConnKey, Protocol};
    use nwl_platform::RuleGap;

    fn temp_store(tag: &str) -> Store {
        let dir = std::env::temp_dir().join(format!("nwld-engine-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Store::open(dir).unwrap()
    }

    fn snap(ms: u64, sent: u64, recv: u64) -> Snapshot {
        let mut s = Snapshot { mono_ms: ms, ..Default::default() };
        s.processes.insert(
            9,
            ProcessInfo { pid: 9, name: "steam".into(), exe: Some("/opt/steam/steam".into()), uid: None },
        );
        s.connections.push(Connection {
            key: ConnKey {
                protocol: Protocol::Tcp,
                local: "10.0.0.2:5000".parse().unwrap(),
                remote: Some("1.2.3.4:443".parse().unwrap()),
                cookie: 1,
            },
            state: None,
            pid: Some(9),
            uid: None,
            bytes_sent: Some(sent),
            bytes_recv: Some(recv),
            rtt_us: None,
            closed: false,
        });
        s
    }

    fn at(day: u32) -> DateTime<Local> {
        Local.with_ymd_and_hms(2026, 10, day, 12, 0, 0).unwrap()
    }

    #[test]
    fn quota_exhausts_and_resets_next_day() {
        let mut e = Engine::new(temp_store("quota"), 10).unwrap();
        let id = e
            .add_rule(
                serde_json::from_str(
                    r#"{"name":"steam daily","match":{"app":"steam"},"action":{"type":"quota","limit":1000,"period":"day","direction":"in"}}"#,
                )
                .unwrap(),
            )
            .unwrap();
        e.ingest(snap(0, 0, 0), at(12));
        e.ingest(snap(1000, 50, 600), at(12));
        assert!(e.policy().exhausted_quotas.is_empty());
        assert_eq!(e.quota_status()[0].used, 600);
        e.ingest(snap(2000, 100, 1200), at(12));
        assert_eq!(e.policy().exhausted_quotas, &[id]);
        assert!(e.apps()[0].blocked);
        assert!(e.connections(None)[0].blocked);
        assert!(e.events_since(0).iter().any(|ev| matches!(ev.kind, EventKind::QuotaExhausted { .. })));

        e.ingest(snap(3000, 100, 1300), at(13));
        assert!(e.policy().exhausted_quotas.is_empty(), "new day, new quota");
        assert_eq!(e.quota_status()[0].used, 100);
    }

    #[test]
    fn used_up_quota_can_slow_instead_of_block() {
        use nwl_core::rate::Rate;
        let mut e = Engine::new(temp_store("quota-slow"), 10).unwrap();
        let slow = r#"{"name":"steam daily","match":{"app":"steam"},"action":{"type":"quota","limit":1000,"period":"day","direction":"in","then_limit":50000}}"#;
        let id = e.add_rule(rule(slow)).unwrap();
        e.ingest(snap(0, 0, 0), at(12));
        e.ingest(snap(1000, 50, 600), at(12));
        let stand_ins = |e: &Engine| -> Vec<Rule> {
            e.policy().rules.rules.iter().filter(|r| throttled_quota(r.id).is_some()).cloned().collect()
        };
        assert!(stand_ins(&e).is_empty(), "not used up yet");

        e.ingest(snap(2000, 100, 1200), at(12));
        assert!(e.policy().exhausted_quotas.is_empty(), "it doesn't block");
        let limit = &stand_ins(&e)[0];
        assert_eq!(throttled_quota(limit.id), Some(id));
        assert_eq!(limit.matcher, e.rules.get(id).unwrap().matcher);
        assert_eq!(limit.action, Action::Limit { download: Some(Rate(50_000)), upload: None });
        assert!(!e.apps()[0].blocked);
        let conn = &e.connections(None)[0];
        assert!(!conn.blocked);
        assert_eq!(conn.limits, [id], "shown as the quota");
        let status = &e.quota_status()[0];
        assert!(status.exhausted);
        assert_eq!(status.then_limit, Some(Rate(50_000)));
        assert!(e
            .events_since(0)
            .iter()
            .any(|ev| matches!(ev.kind, EventKind::QuotaExhausted { slowed_to: Some(Rate(50_000)), .. })));
        let trace = e.simulate(&nwl_core::api::SimulateRequest { app: "steam".into(), ..Default::default() });
        let quota = trace.rules.iter().find(|r| r.rule == id).unwrap();
        assert!(quota.outcome.starts_with("slows to 50.00 kB/s"), "{}", quota.outcome);
        assert!(trace.rules.iter().all(|r| throttled_quota(r.rule).is_none()));
        assert_eq!(trace.limits, [id]);
        assert!(trace.verdict.ends_with(&format!("limited by rule {id}")), "{}", trace.verdict);

        // Blocking instead, previewed and then made: the usage is kept.
        let block = rule(&slow.replace(r#","then_limit":50000"#, ""));
        let preview = e.preview(nwl_core::api::RuleChange::Replace { id, rule: block.clone() }).unwrap();
        assert_eq!(preview.changes.len(), 1);
        assert!(preview.changes[0]
            .before
            .starts_with(&format!("allowed; limited by rule {id} (steam daily), its quota used up")));
        assert!(
            preview.changes[0].after.starts_with(&format!("blocked by rule {id}")),
            "{}",
            preview.changes[0].after
        );
        e.replace_rule(id, block).unwrap();
        assert_eq!(e.policy().exhausted_quotas, &[id]);
        assert!(stand_ins(&e).is_empty());
        assert!(e.apps()[0].blocked);
        e.replace_rule(id, rule(slow)).unwrap();
        assert!(e.policy().exhausted_quotas.is_empty());
        assert_eq!(stand_ins(&e).len(), 1);

        // Gaps in enforcing the stand-in are reported against the quota.
        let version = e.policy_version();
        e.record_enforcement(
            &version,
            Ok(EnforceReport {
                gaps: vec![nwl_core::api::RuleGap { rule: limit.id, reason: "no limits here".into() }],
                ..Default::default()
            }),
        );
        assert_eq!(e.status.gaps[0].rule, id);
        assert_eq!(e.status.gaps[0].reason, "slowing once used up: no limits here");

        e.ingest(snap(3000, 100, 1300), at(13));
        assert!(stand_ins(&e).is_empty(), "new day, full speed");
        assert!(e.policy().exhausted_quotas.is_empty());
    }

    #[test]
    fn simulated_connections_are_explained_rule_by_rule() {
        let mut e = Engine::new(temp_store("simulate"), 10).unwrap();
        e.status.enforcing = true;
        let steam = "/opt/steam/steam";
        let ids: Vec<RuleId> = [
            r#"{"name":"lan ok","match":{"app":"/opt/steam/steam","remote":["10.0.0.0/8"]},"action":{"type":"allow"}}"#,
            r#"{"name":"no steam","match":{"app":"/opt/steam/steam"},"action":{"type":"block"}}"#,
            r#"{"name":"slow","match":{"app":"/opt/steam/steam"},"action":{"type":"limit","download":1000000}}"#,
            r#"{"name":"nights","match":{"app":"/opt/steam/steam"},"action":{"type":"block"},"schedule":{"days":["mon"],"from":"01:00","until":"02:00"}}"#,
            r#"{"name":"off","enabled":false,"action":{"type":"block"}}"#,
        ]
        .iter()
        .map(|json| e.add_rule(rule(json)).unwrap())
        .collect();
        e.ingest(snap(0, 0, 0), at(12));
        e.status.gaps =
            vec![nwl_core::api::RuleGap { rule: ids[2], reason: "no download limits here".into() }];

        let ask = |remote: &str| SimulateRequest {
            app: steam.into(),
            remote: Some(remote.parse().unwrap()),
            port: Some(443),
            ..Default::default()
        };
        let lan = e.simulate(&ask("10.1.2.3"));
        assert!(!lan.blocked);
        assert_eq!(lan.decided_by, Some(ids[0]));
        assert_eq!(lan.verdict, format!("allowed by rule {}, limited by rule {}", ids[0], ids[2]));
        let outcomes: Vec<&str> = lan.rules.iter().map(|r| r.outcome.as_str()).collect();
        assert_eq!(outcomes[0], "decides: allows");
        assert_eq!(outcomes[1], format!("would apply, but rule {} decides first", ids[0]));
        assert!(outcomes[2].starts_with("limits: download"));
        assert_eq!(lan.rules[2].not_enforced.as_deref(), Some("no download limits here"));
        assert_eq!(outcomes[3], "not in effect now (schedule or network)");
        assert_eq!(outcomes[4], "off");

        let wan = e.simulate(&ask("8.8.8.8"));
        assert!(wan.blocked);
        assert_eq!(wan.verdict, format!("blocked by rule {}", ids[1]));
        assert_eq!(wan.rules[0].outcome, "doesn't apply: a different remote address");

        // A rule blocking one direction leaves the other to later rules.
        let inbound = e
            .add_rule(rule(r#"{"name":"no inbound","match":{"app":"/opt/steam/steam"},"action":{"type":"block","direction":"in"}}"#))
            .unwrap();
        e.move_rule(inbound, 0).unwrap();
        let lan = e.simulate(&ask("10.1.2.3"));
        assert!(lan.blocked);
        assert_eq!(
            lan.verdict,
            format!("incoming traffic blocked by rule {inbound}; outgoing allowed by rule {}", ids[0])
        );
        assert_eq!(lan.rules[0].outcome, "decides: blocks incoming traffic");
        assert_eq!(lan.rules[1].outcome, "decides: allows outgoing traffic");
        e.remove_rule(inbound).unwrap();

        let other = e.simulate(&SimulateRequest { app: "curl".into(), ..Default::default() });
        assert_eq!(other.verdict, "allowed (no allow or block rule applies)");
        assert!(other.notes.iter().any(|n| n.contains("only a name")));
        let unknown = e.simulate(&SimulateRequest {
            app: steam.into(),
            domain: Some("example.org".into()),
            ..Default::default()
        });
        assert!(unknown.notes.iter().any(|n| n.contains("example.org hasn't been looked up yet")));
    }

    #[test]
    fn checking_a_name_finds_the_rules_about_it() {
        let mut e = Engine::new(temp_store("simulate-name"), 10).unwrap();
        e.status.enforcing = true;
        let id = e
            .add_rule(rule(
                r#"{"match":{"domains":["example.com"],"remote_ports":["443"]},"action":{"type":"block"}}"#,
            ))
            .unwrap();
        e.ingest(snap(0, 0, 0), at(12));
        let ask = |domain: &str| SimulateRequest {
            app: "/opt/steam/steam".into(),
            domain: Some(domain.into()),
            port: Some(443),
            ..Default::default()
        };
        // Nothing has looked it up yet; subdomains are covered too.
        for name in ["example.com", "www.example.com", "Example.com."] {
            let r = e.simulate(&ask(name));
            assert_eq!((r.blocked, r.decided_by, r.in_force), (true, Some(id), true), "{name}");
        }
        // The port comes from a pasted web address.
        let pasted = SimulateRequest { port: None, ..ask("https://www.example.com/some/page") };
        assert!(e.simulate(&pasted).blocked);
        assert!(!e.simulate(&SimulateRequest { port: None, ..ask("http://example.com") }).blocked);
        for name in ["example.org", "notexample.com"] {
            assert!(!e.simulate(&ask(name)).blocked, "{name}");
        }
        assert!(e.simulate(&ask("not a name")).notes.iter().any(|n| n.contains("isn't a name")));

        // Not claimed as blocked while nothing is.
        e.set_paused(true);
        let r = e.simulate(&ask("example.com"));
        assert!(r.blocked && !r.in_force);
        assert!(r.verdict.starts_with("allowed for now, rules are paused. Otherwise: blocked by rule"));
        e.set_paused(false);
        e.status.enforcing = false;
        assert!(e.simulate(&ask("example.com")).verdict.starts_with("allowed for now, this computer only"));
    }

    /// An allow rule doesn't cover an address only a program claims.
    #[test]
    fn a_check_tells_claimed_names_from_confirmed_ones() {
        let mut e = Engine::new(temp_store("simulate-claimed"), 10).unwrap();
        for r in [
            r#"{"match":{"domains":["example.com"]},"action":{"type":"allow"}}"#,
            r#"{"match":{},"action":{"type":"block"}}"#,
        ] {
            e.add_rule(rule(r)).unwrap();
        }
        e.ingest(snap(0, 0, 0), at(12));
        assert_eq!(e.allowed_domains().len(), 1);
        let blocked = |e: &mut Engine, domain: &str| {
            let app = "/opt/steam/steam".into();
            let ask = SimulateRequest { app, domain: Some(domain.into()), ..Default::default() };
            e.simulate(&ask).blocked
        };
        let says = |e: &Engine, claimed| {
            let names = vec!["www.example.com".into()];
            let answer = nwl_core::dns::Answer { ip: "192.0.2.7".parse().unwrap(), names, ttl: 600, claimed };
            e.dns_cache().lock().unwrap().insert(&answer, chrono::Utc::now().timestamp());
        };
        says(&e, true);
        assert!(blocked(&mut e, "www.example.com"));
        assert!(!blocked(&mut e, "example.com"), "will be looked up");
        says(&e, false);
        assert!(!blocked(&mut e, "www.example.com"));
    }

    /// Blocking what looks up names breaks every other app: the check says so.
    #[test]
    fn a_blocked_resolver_is_named_as_a_cause() {
        let mut e = Engine::new(temp_store("resolver"), 10).unwrap();
        e.status.enforcing = true;
        let resolver = "/usr/lib/systemd/systemd-resolved";
        e.add_rule(rule(&format!(r#"{{"match":{{"app":"{resolver}"}},"action":{{"type":"block"}}}}"#)))
            .unwrap();
        let mut s = snap(0, 0, 0);
        s.processes.get_mut(&9).unwrap().exe = Some(resolver.into());
        e.ingest(s, at(12));
        let ask = |app: &str| SimulateRequest { app: app.into(), ..Default::default() };
        let said = |r: SimulateResult| r.notes.iter().any(|n| n.contains("need it to look up names"));
        assert!(said(e.simulate(&ask("/usr/bin/firefox"))));
        assert!(!said(e.simulate(&ask(resolver))), "its own block is the answer");
        e.set_paused(true);
        assert!(!said(e.simulate(&ask("/usr/bin/firefox"))), "nothing is blocked");
    }

    #[test]
    fn schedules_run_while_traffic_cant_be_read() {
        let mut e = Engine::new(temp_store("snapfail"), 10).unwrap();
        e.add_rule(rule(
            r#"{"match":{"app":"steam"},"action":{"type":"block"},"schedule":{"days":["mon"],"from":"09:00","until":"13:00"}}"#,
        ))
        .unwrap();
        e.ingest(snap(0, 0, 0), at(12));
        assert_eq!(e.policy().rules.enabled().count(), 1);
        let later = Local.with_ymd_and_hms(2026, 10, 12, 14, 0, 0).unwrap();
        e.snapshot_failed("netlink went away", later);
        assert_eq!(e.policy().rules.enabled().count(), 0, "the window closed without a snapshot");
        assert_eq!(e.status.monitoring_error, None, "one failure isn't news");
        e.snapshot_failed("netlink went away", later);
        e.snapshot_failed("netlink went away", later);
        assert!(e.status.monitoring_error.as_deref().unwrap().contains("3 times"));
        e.ingest(snap(1000, 0, 0), later);
        assert_eq!(e.status.monitoring_error, None);
    }

    #[test]
    fn scheduled_rules_and_quota_warning() {
        let mut e = Engine::new(temp_store("schedule"), 10).unwrap();
        // 2026-10-12 is a Monday.
        e.add_rule(
            serde_json::from_str(
                r#"{"match":{"app":"steam"},"action":{"type":"block"},"schedule":{"days":["mon"],"from":"09:00","until":"13:00"}}"#,
            )
            .unwrap(),
        )
        .unwrap();
        e.ingest(snap(0, 0, 0), at(12)); // Monday 12:00: inside the window
        assert!(e.apps()[0].blocked);
        assert_eq!(e.apps()[0].block_rule, None, "scheduled rules are not one-click toggles");
        assert_eq!(e.policy().rules.enabled().count(), 1);
        assert_eq!(e.apps()[0].blocked_by, Some(1), "but it is said which rule blocks it");
        assert!(e.overview().idle.is_empty());
        e.ingest(snap(1000, 0, 0), Local.with_ymd_and_hms(2026, 10, 12, 14, 0, 0).unwrap());
        assert!(!e.apps()[0].blocked);
        assert_eq!(e.apps()[0].blocked_by, None);
        assert_eq!(e.overview().idle, [IdleRule { rule: 1, reason: IdleReason::Schedule }]);
        assert_eq!(e.policy().rules.enabled().count(), 0);

        e.add_rule(
            serde_json::from_str(
                r#"{"match":{"app":"steam"},"action":{"type":"quota","limit":1000,"period":"day"}}"#,
            )
            .unwrap(),
        )
        .unwrap();
        e.ingest(snap(2000, 0, 850), at(12));
        e.ingest(snap(3000, 0, 900), at(12));
        let warnings =
            e.events_since(0).iter().filter(|ev| matches!(ev.kind, EventKind::QuotaWarning { .. })).count();
        assert_eq!(warnings, 1, "warned once per period");
    }

    #[test]
    fn usage_rates_and_app_rules() {
        let mut e = Engine::new(temp_store("usage"), 10).unwrap();
        e.ingest(snap(0, 0, 0), at(12));
        e.ingest(snap(500, 1000, 4000), at(12));
        let apps = e.apps();
        assert_eq!((apps[0].rate_up, apps[0].rate_down), (2000, 8000));
        assert_eq!(e.connections(Some("/opt/steam/steam"))[0].rate_down, 8000);
        assert!(e.connections(Some("/nope")).is_empty());
        let usage = e.usage(7);
        assert_eq!(usage[0].day, "2026-10-12");
        assert_eq!((usage[0].apps[0].up, usage[0].apps[0].down), (1000, 4000));

        let id = e
            .add_rule(
                serde_json::from_str(r#"{"match":{"app":"/opt/steam/steam"},"action":{"type":"block"}}"#)
                    .unwrap(),
            )
            .unwrap();
        let app = &e.apps()[0];
        assert_eq!(app.block_rule, Some(id));
        assert!(app.blocked);
        // An earlier allow rule wins over the block: the app isn't blocked.
        let allow =
            e.add_rule(rule(r#"{"match":{"app":"/opt/steam/steam"},"action":{"type":"allow"}}"#)).unwrap();
        e.move_rule(allow, 0).unwrap();
        assert!(!e.apps()[0].blocked, "shown the way it is enforced");
        e.remove_rule(allow).unwrap();
        let app = &e.apps()[0];
        assert!(app.blocked);
        e.remove_rule(id).unwrap();
        assert!(!e.apps()[0].blocked);
    }

    /// What an app's row says about its rules: which one blocks it, which
    /// are off, and its own rule before one shared with other apps.
    #[test]
    fn apps_say_which_rules_restrict_them() {
        let mut e = Engine::new(temp_store("why"), 10).unwrap();
        e.ingest(snap(0, 0, 0), at(12));
        let all = e.add_rule(rule(r#"{"name":"everything","action":{"type":"block"}}"#)).unwrap();
        let app = &e.apps()[0];
        assert!(app.blocked, "a rule for every app blocks this one too");
        assert_eq!((app.blocked_by, app.block_rule), (Some(all), None));
        e.remove_rule(all).unwrap();

        let shared = e.add_rule(rule(r#"{"match":{"app":"*steam*"},"action":{"type":"block"}}"#)).unwrap();
        assert_eq!(e.apps()[0].block_rule, Some(shared));
        let own =
            e.add_rule(rule(r#"{"match":{"app":"/opt/steam/steam"},"action":{"type":"block"}}"#)).unwrap();
        let app = &e.apps()[0];
        assert_eq!((app.block_rule, app.blocked_by), (Some(own), Some(shared)));

        let mut off = e.rules.get(own).unwrap().clone();
        off.enabled = false;
        e.replace_rule(own, off).unwrap();
        let app = &e.apps()[0];
        assert_eq!((app.rules.as_slice(), app.off_rules.as_slice()), (&[shared][..], &[own][..]));

        // A used-up quota blocks too, and is named.
        e.remove_rule(shared).unwrap();
        let quota = e
            .add_rule(rule(
                r#"{"match":{"app":"steam"},"action":{"type":"quota","limit":1000,"period":"day"}}"#,
            ))
            .unwrap();
        e.ingest(snap(1000, 0, 2000), at(12));
        assert_eq!(e.apps()[0].blocked_by, Some(quota));
    }

    #[test]
    fn saves_are_prepared_then_written() {
        let mut e = Engine::new(temp_store("prepared"), 10).unwrap();
        let dir = e.store().dir().to_path_buf();
        e.dirty = true;
        let files = e.prepare_save(true).unwrap();
        assert!(!files.is_empty());
        assert!(!dir.join(HISTORY).exists(), "nothing written until the caller writes");
        assert!(e.prepare_save(true).unwrap().is_empty(), "counted as saved");
        // The write failed (say the disk is full): everything again next time.
        drop(files);
        e.save_failed();
        let files = e.prepare_save(false).unwrap();
        let names = files.len();
        assert!(names >= 2, "history is due again after a failure");
        let store = e.store();
        files.into_iter().try_for_each(|f| store.write(f)).unwrap();
        assert!(dir.join(HISTORY).exists() && dir.join(QUOTAS).exists());
        // Written and unchanged: nothing to do even when asked.
        e.dirty = true;
        assert!(e.prepare_save(true).unwrap().is_empty());
    }

    #[test]
    fn unconfirmed_changes_are_undone() {
        let mut e = Engine::new(temp_store("confirm"), 10).unwrap();
        let now = chrono::Local::now();
        let later = now + chrono::Duration::seconds(61);
        // Clients can't plant an undo of their own.
        let forged = rule(
            r#"{"name":"x","action":{"type":"block"},"unconfirmed":{"revert_at":0,"previous":{"action":{"type":"allow"}}}}"#,
        );
        let kept = e.add_rule(forged).unwrap();
        assert!(e.rules.get(kept).unwrap().unconfirmed.is_none());

        // An added rule goes away; an edited one, edited twice, goes back
        // to how it was before the first edit; a confirmed one stays.
        let added = e.add_rule(rule(r#"{"name":"lockout","action":{"type":"block"}}"#)).unwrap();
        e.require_confirmation(added, 60, None).unwrap();
        let edited = e
            .add_rule(rule(r#"{"name":"ssh","match":{"remote_ports":[22]},"action":{"type":"allow"}}"#))
            .unwrap();
        let before = e.rules.get(edited).cloned();
        e.replace_rule(
            edited,
            rule(r#"{"name":"ssh","match":{"remote_ports":[22]},"action":{"type":"block"}}"#),
        )
        .unwrap();
        e.require_confirmation(edited, 60, before).unwrap();
        let before = e.rules.get(edited).cloned();
        e.replace_rule(
            edited,
            rule(r#"{"name":"ssh2","match":{"remote_ports":[2222]},"action":{"type":"block"}}"#),
        )
        .unwrap();
        e.require_confirmation(edited, 60, before).unwrap();
        let confirmed =
            e.add_rule(rule(r#"{"name":"fine","action":{"type":"block","direction":"in"}}"#)).unwrap();
        e.require_confirmation(confirmed, 60, None).unwrap();
        assert!(e.rules.get(added).unwrap().scope_summary().contains("removed at"));
        assert!(e.rules.get(edited).unwrap().scope_summary().contains("changed back at"));
        assert_eq!(e.confirm_rule(confirmed), Ok(true));
        assert_eq!(e.confirm_rule(confirmed), Ok(false));

        e.advance_clock(now);
        assert!(e.rules.get(added).is_some(), "applies while waiting");
        // Survives a restart: the undo is stored with the rule.
        let stored: Vec<Rule> =
            serde_json::from_value(serde_json::to_value(&e.rules.rules).unwrap()).unwrap();
        assert!(stored.iter().any(|r| r.id == added && r.unconfirmed.is_some()));

        e.advance_clock(later);
        assert!(e.rules.get(added).is_none());
        let back = e.rules.get(edited).unwrap();
        assert_eq!(
            (back.name.as_str(), back.action.clone(), back.unconfirmed.is_none()),
            ("ssh", Action::Allow, true)
        );
        assert_eq!(
            e.rules.rules.iter().position(|r| r.id == edited),
            Some(1),
            "keeps its place (after kept)"
        );
        assert!(e.rules.get(confirmed).is_some() && e.rules.get(kept).is_some());
        let reverted: Vec<RuleId> = e
            .events_since(0)
            .into_iter()
            .filter_map(|ev| match ev.kind {
                EventKind::RuleReverted { rule, .. } => Some(rule),
                _ => None,
            })
            .collect();
        assert_eq!(reverted, [added, edited]);
    }

    #[test]
    fn temporary_rules_expire() {
        let mut e = Engine::new(temp_store("expire"), 10).unwrap();
        let now = chrono::Local::now();
        let temp = |name: &str, at: i64| {
            rule(&format!(r#"{{"name":"{name}","action":{{"type":"block"}},"expires_at":{at}}}"#))
        };
        let brief = e.add_rule(temp("brief", now.timestamp() + 60)).unwrap();
        let gone = e.add_rule(temp("gone", now.timestamp() - 1)).unwrap();
        e.advance_clock(now);
        assert!(e.effective.get(brief).is_some_and(|r| r.enabled), "applies until it runs out");
        assert!(e.rules.get(gone).is_none(), "already over: removed");
        assert!(e.rules.get(brief).unwrap().scope_summary().contains("until "));

        e.advance_clock(now + chrono::Duration::minutes(2));
        assert!(e.rules.get(brief).is_none());
        let expired: Vec<RuleId> = e
            .events_since(0)
            .into_iter()
            .filter_map(|ev| match ev.kind {
                EventKind::RuleExpired { rule, .. } => Some(rule),
                _ => None,
            })
            .collect();
        assert_eq!(expired, [gone, brief]);
    }

    #[test]
    fn state_persists_and_first_run_is_quiet() {
        let store = temp_store("persist");
        let dir = store.dir().to_path_buf();
        let mut e = Engine::new(store, 10).unwrap();
        e.ingest(snap(0, 0, 0), at(12));
        assert!(!e.events_since(0).iter().any(|ev| matches!(ev.kind, EventKind::NewApp { .. })));
        let before_restart = e.overview().last_event;
        e.add_rule(serde_json::from_str(r#"{"name":"x","action":{"type":"allow"}}"#).unwrap()).unwrap();
        e.save().unwrap();

        let mut e = Engine::new(Store::open(dir.clone()).unwrap(), 10).unwrap();
        assert_eq!(e.rules.rules.len(), 1);
        assert!(e.overview().last_event >= before_restart, "event ids never go backwards");
        // Programs seen before the restart stay in the policy, so backends
        // that install rules by path cover them before they run again.
        let steam = AppId("/opt/steam/steam".into());
        assert!(e.policy().known_apps.contains(&steam));
        assert!(e.policy_snapshot().policy().known_apps.contains(&steam));
        let mut s = snap(0, 0, 0);
        s.processes.insert(
            10,
            ProcessInfo { pid: 10, name: "new".into(), exe: Some("/usr/bin/new".into()), uid: None },
        );
        e.ingest(s, at(12));
        let new: Vec<_> = e
            .events_since(0)
            .into_iter()
            .filter_map(|ev| match ev.kind {
                EventKind::NewApp { name, .. } => Some(name),
                _ => None,
            })
            .collect();
        assert_eq!(new, vec!["new".to_string()]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn startup_warnings_survive_enforcement_reports() {
        let mut e = Engine::new(temp_store("warn"), 10).unwrap();
        e.add_startup_warning("eBPF unavailable".into());
        e.record_enforcement(
            "v",
            Ok(EnforceReport { changed: false, warnings: vec!["rule 3: x".into()], ..Default::default() }),
        );
        assert_eq!(e.status.warnings, vec!["eBPF unavailable".to_string(), "rule 3: x".to_string()]);
        e.record_enforcement("v", Ok(EnforceReport::default()));
        assert_eq!(e.status.warnings, vec!["eBPF unavailable".to_string()]);
        // What the monitor says now, once, for as long as it says it.
        let says = ["eBPF unavailable".to_string(), "the trace stopped".to_string()];
        e.set_backends("driver", Default::default(), says.to_vec());
        e.record_enforcement("v", Ok(EnforceReport::default()));
        assert_eq!((&e.status.warnings[..], e.status.enforcer.as_str()), (&says[..], "driver"));
        e.set_backends("driver", Default::default(), vec![]);
        e.record_enforcement("v", Ok(EnforceReport::default()));
        assert_eq!(e.status.warnings, says[..1]);
    }

    #[test]
    fn connections_a_new_block_covers_are_cut_once() {
        let mut e = Engine::new(temp_store("cut"), 10).unwrap();
        e.status.enforcing = true;
        e.ingest(snap(0, 0, 0), at(12));
        assert!(e.connections_to_cut().is_empty(), "nothing blocks it yet");
        e.add_rule(serde_json::from_str(r#"{"match":{"app":"steam"},"action":{"type":"block"}}"#).unwrap())
            .unwrap();
        let cut = e.connections_to_cut();
        assert_eq!(cut, vec![e.snapshot.connections[0].key.clone()]);
        assert!(e.connections_to_cut().is_empty(), "asked once");
        e.set_paused(true);
        e.cut.clear();
        assert!(e.connections_to_cut().is_empty(), "never while paused");
        e.set_paused(false);
        e.status.error = Some("nft failed".into());
        assert!(e.connections_to_cut().is_empty(), "never while the block itself failed");
    }

    #[test]
    fn status_says_what_is_not_enforced_and_since_when_it_fails() {
        let mut e = Engine::new(temp_store("gaps"), 10).unwrap();
        assert_eq!(e.status.applied_at, None);
        let gap = RuleGap { rule: 4, reason: "download limits aren't supported".into() };
        e.record_enforcement("v", Ok(EnforceReport { gaps: vec![gap.clone()], ..Default::default() }));
        let applied = e.status.applied_at.expect("applied");
        assert_eq!(e.status.gaps, vec![gap.clone()]);
        e.record_enforcement("v", Err("netsh failed".into()));
        e.record_enforcement("v", Err("netsh failed".into()));
        let since = e.status.failing_since.expect("failing");
        // The last success and what it couldn't do are still reported.
        assert_eq!((e.status.applied_at, e.status.gaps.len()), (Some(applied), 1));
        assert!(since >= applied);
        e.record_enforcement("v", Ok(EnforceReport::default()));
        assert_eq!((e.status.error.clone(), e.status.failing_since), (None, None));
        assert!(e.status.gaps.is_empty());
    }

    #[test]
    fn remotes_per_app() {
        let mut e = Engine::new(temp_store("remotes"), 10).unwrap();
        e.ingest(snap(0, 0, 0), at(12));
        e.ingest(snap(1000, 300, 2000), at(12));
        let r = e.remotes(Some("/opt/steam/steam"), 10);
        assert_eq!(r.len(), 1);
        assert_eq!((r[0].ip.to_string(), r[0].up, r[0].down), ("1.2.3.4".to_string(), 300, 2000));
        assert_eq!((r[0].ports.clone(), r[0].open_connections, r[0].idle_secs), (vec![443], 1, 0));
        let all = e.remotes(None, 10);
        assert_eq!(all[0].apps, vec![AppId("/opt/steam/steam".into())]);
        assert!(e.remotes(Some("/nope"), 10).is_empty());
    }

    #[test]
    fn traffic_spikes_become_events() {
        let mut e = Engine::new(temp_store("spike"), 10).unwrap();
        let (mut sent, mut ms) = (0u64, 0u64);
        // 30 s at ~1 kB/s upload, then 5 s at 8 MB/s.
        for step in 0..35 {
            sent += if step < 30 { 1_000 } else { 8_000_000 };
            e.ingest(snap(ms, sent, 0), at(12));
            ms += 1000;
        }
        let spikes: Vec<_> = e
            .events_since(0)
            .into_iter()
            .filter_map(|ev| match ev.kind {
                EventKind::TrafficSpike { name, direction, rate, .. } => Some((name, direction, rate)),
                _ => None,
            })
            .collect();
        assert_eq!(spikes, vec![("steam".to_string(), Direction::Out, 8_000_000)]);
    }

    #[test]
    fn reached_quotas_are_not_announced_again_after_a_restart() {
        let store = temp_store("quota-restart");
        let dir = store.dir().to_path_buf();
        let mut e = Engine::new(store, 10).unwrap();
        e.add_rule(
            serde_json::from_str(
                r#"{"match":{"app":"steam"},"action":{"type":"quota","limit":1000,"period":"day"}}"#,
            )
            .unwrap(),
        )
        .unwrap();
        e.ingest(snap(0, 0, 0), at(12));
        e.ingest(snap(1000, 0, 5000), at(12));
        let reached = |e: &Engine| {
            e.events_since(0).iter().filter(|ev| matches!(ev.kind, EventKind::QuotaExhausted { .. })).count()
        };
        assert_eq!(reached(&e), 1);
        e.save().unwrap();

        let mut e = Engine::new(Store::open(dir.clone()).unwrap(), 10).unwrap();
        e.ingest(snap(0, 0, 0), at(12));
        e.ingest(snap(1000, 0, 0), at(12));
        assert_eq!(e.policy().exhausted_quotas.len(), 1, "still enforced");
        assert_eq!(reached(&e), 0, "but not announced again");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pausing_lifts_all_enforcement_but_keeps_counting() {
        let mut e = Engine::new(temp_store("pause"), 10).unwrap();
        e.add_rule(serde_json::from_str(r#"{"match":{"app":"steam"},"action":{"type":"block"}}"#).unwrap())
            .unwrap();
        e.add_rule(
            serde_json::from_str(
                r#"{"match":{"app":"steam"},"action":{"type":"quota","limit":10,"period":"day"}}"#,
            )
            .unwrap(),
        )
        .unwrap();
        e.ingest(snap(0, 0, 0), at(12));
        e.ingest(snap(1000, 0, 100), at(12));
        assert_eq!(e.policy().rules.enabled().count(), 2);
        assert_eq!(e.policy().exhausted_quotas.len(), 1);

        e.set_paused(true);
        assert!(e.policy().rules.enabled().next().is_none());
        assert!(e.policy().exhausted_quotas.is_empty());
        e.ingest(snap(2000, 0, 300), at(12));
        assert_eq!(e.quota_status()[0].used, 300, "still counted while paused");

        e.set_paused(false);
        assert_eq!(e.policy().rules.enabled().count(), 2);
        let toggles = e
            .events_since(0)
            .iter()
            .filter(|ev| matches!(ev.kind, EventKind::Paused | EventKind::Resumed))
            .count();
        assert_eq!(toggles, 2);
    }

    #[test]
    fn history_and_csv_exports() {
        let mut e = Engine::new(temp_store("history"), 10).unwrap();
        let now = Local::now();
        e.ingest(snap(0, 0, 0), now);
        e.ingest(snap(1000, 300, 4000), now);
        let h = e.history(nwl_core::history::Range::Hour, Some("/opt/steam/steam"));
        assert_eq!((h.points.len(), h.step_secs), (60, 60));
        assert_eq!(
            h.points.iter().map(|p| (p.up, p.down)).fold((0, 0), |a, p| (a.0 + p.0, a.1 + p.1)),
            (300, 4000)
        );
        assert_eq!(h.apps[0].name, "steam");
        let csv = e.history_csv(nwl_core::history::Range::Hour, None);
        assert!(csv.lines().any(|l| l.ends_with(",/opt/steam/steam,300,4000")), "{csv}");
        let usage = e.usage_csv(7, None);
        assert!(usage.starts_with("day,app,upload_bytes,download_bytes\n"));
        assert!(usage.contains(",/opt/steam/steam,300,4000\n"), "{usage}");
        assert_eq!(e.usage_csv(7, Some("/opt/steam/steam")), usage, "only that app has any");
        assert_eq!(e.usage_csv(7, Some("/usr/bin/curl")).lines().count(), 1, "just the header");
    }

    #[test]
    fn rules_follow_the_network() {
        let store = temp_store("network");
        let dir = store.dir().to_path_buf();
        let mut e = Engine::new(store, 10).unwrap();
        e.add_rule(
            serde_json::from_str(
                r#"{"match":{"app":"steam"},"action":{"type":"block"},"network":{"metered":true}}"#,
            )
            .unwrap(),
        )
        .unwrap();
        let home = Detected { name: Some("Home".into()), metered: Some(false) };
        let hotspot = Detected { name: Some("Pixel".into()), metered: Some(true) };
        let changes = |e: &Engine| {
            e.events_since(0)
                .into_iter()
                .filter_map(|ev| match ev.kind {
                    EventKind::NetworkChanged { name, metered, rules } => {
                        Some((name.unwrap(), metered, rules))
                    }
                    _ => None,
                })
                .collect::<Vec<_>>()
        };

        e.set_network("test", home.clone());
        e.ingest(snap(0, 0, 0), at(12));
        assert!(!e.apps()[0].blocked);
        assert_eq!(e.apps()[0].block_rule, None, "network rules are not one-click toggles");
        assert!(changes(&e).is_empty(), "the first detection is not a change");

        e.set_network("test", hotspot.clone());
        e.ingest(snap(1000, 0, 0), at(12));
        assert!(e.apps()[0].blocked, "on the hotspot the rule applies");
        assert_eq!(changes(&e), vec![("Pixel".to_string(), true, 1)]);
        e.set_network("test", hotspot.clone());
        assert_eq!(changes(&e).len(), 1, "no event without a change");

        // The user says this hotspot is unlimited.
        e.set_metered(Some(false)).unwrap();
        assert_eq!(e.policy().rules.enabled().count(), 0);
        let view = e.network_view();
        assert_eq!((view.metered, view.detected, view.overridden), (false, Some(true), Some(false)));
        assert_eq!(changes(&e).last(), Some(&("Pixel".to_string(), false, 0)));

        // Remembered per network, across restarts.
        let mut e = Engine::new(Store::open(dir).unwrap(), 10).unwrap();
        e.set_network("test", hotspot);
        assert!(!e.network_view().metered);
        e.set_network("test", Detected { name: Some("Cafe".into()), metered: Some(true) });
        assert!(e.network_view().metered, "other networks follow detection");
        assert_eq!(e.overview().network.name.as_deref(), Some("Cafe"));
    }

    #[test]
    fn undoing_a_quota_delete_keeps_its_usage() {
        let mut e = Engine::new(temp_store("undo-quota"), 10).unwrap();
        let quota: Rule = serde_json::from_str(
            r#"{"match":{"app":"steam"},"action":{"type":"quota","limit":10000,"period":"day"}}"#,
        )
        .unwrap();
        let id = e.add_rule(quota).unwrap();
        e.ingest(snap(0, 0, 0), at(12));
        e.ingest(snap(1000, 0, 4000), at(12));
        assert_eq!(e.quota_status()[0].used, 4000);
        let removed = e.remove_rule(id).unwrap();
        assert!(e.quota_status().is_empty());
        assert_eq!(e.add_rule(removed).unwrap(), id, "same id back");
        assert_eq!(e.quota_status()[0].used, 4000, "usage restored");

        // A different rule that happens to get the same id starts from zero.
        let removed = e.remove_rule(id).unwrap();
        let mut other = removed.clone();
        other.action = Action::Quota {
            limit: nwl_core::rate::ByteSize(99),
            period: Period::Day,
            direction: Direction::Both,
            then_limit: None,
        };
        e.add_rule(other).unwrap();
        assert_eq!(e.quota_status()[0].used, 0);
    }

    #[test]
    fn apps_get_catalog_names_and_icons() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Fake(std::sync::Arc<AtomicUsize>);
        impl AppCatalog for Fake {
            fn lookup(&mut self, app: &AppId) -> Option<AppInfo> {
                self.0.fetch_add(1, Ordering::Relaxed);
                (app.0 == "/opt/steam/steam")
                    .then(|| AppInfo { name: "Steam".into(), icon: Some("/icons/steam.png".into()) })
            }
        }
        let lookups = std::sync::Arc::new(AtomicUsize::new(0));
        let mut e = Engine::new(temp_store("catalog"), 10).unwrap();
        e.set_catalog(Box::new(Fake(lookups.clone())));
        e.ingest(snap(0, 0, 0), at(12));
        e.ingest(snap(1000, 10, 10), at(12));
        let app = &e.apps()[0];
        assert_eq!((app.name.as_str(), app.icon), ("Steam", true));
        assert_eq!(e.icon("/opt/steam/steam"), Some("/icons/steam.png".into()));
        assert_eq!(e.icon("/usr/bin/other"), None);
        assert_eq!(lookups.load(Ordering::Relaxed), 1, "looked up once per app");
    }

    #[test]
    fn backups_restore_and_merge() {
        let mut e = Engine::new(temp_store("backup"), 10).unwrap();
        e.add_rule(rule(r#"{"name":"a","match":{"app":"steam"},"action":{"type":"block"}}"#)).unwrap();
        e.set_network("test", Detected { name: Some("Pixel".into()), metered: Some(false) });
        e.set_metered(Some(true)).unwrap();
        let backup = e.export();
        let text = serde_json::to_string(&backup).unwrap();
        assert!(text.contains(r#""format":"nattowok-backup""#));

        // Merge into a machine that has one of the rules already.
        let mut other = Engine::new(temp_store("backup-merge"), 10).unwrap();
        other
            .add_rule(rule(r#"{"name":"same thing","match":{"app":"steam"},"action":{"type":"block"}}"#))
            .unwrap();
        other.add_rule(rule(r#"{"name":"mine","action":{"type":"allow"}}"#)).unwrap();
        let r = other.import(serde_json::from_str(&text).unwrap(), true).unwrap();
        assert_eq!((r.rules, r.skipped, r.replaced), (0, 1, false));
        assert_eq!(other.rules.rules.len(), 2);
        assert_eq!(other.overrides.get(Some("Pixel")), Some(true), "network choices merged");

        // Replace.
        let r = other.import(backup.clone(), false).unwrap();
        assert_eq!((r.rules, r.replaced), (1, true));
        assert_eq!(other.rules.rules[0].name, "a");
        assert_eq!(other.rules.rules[0].id, backup.rules[0].id, "ids kept on replace");

        // Bad files change nothing.
        let mut bad = backup.clone();
        bad.format = "something else".into();
        assert!(other.import(bad, false).is_err());
        let mut newer = backup.clone();
        newer.version = 99;
        assert!(other.import(newer, false).unwrap_err().contains("newer version"));
        let mut invalid = backup;
        invalid.rules.push(rule(r#"{"action":{"type":"limit"}}"#));
        assert!(other.import(invalid, false).is_err());
        assert_eq!(other.rules.rules.len(), 1, "unchanged after a failed import");
    }

    #[cfg(not(windows))]
    #[test]
    fn system_services_are_not_held_unless_asked() {
        let system = |ms| {
            let mut s = snap(ms, 0, 0);
            s.processes.get_mut(&9).unwrap().uid = Some(0); // run by root
            s
        };
        let mut e = Engine::new(temp_store("ask-system"), 10).unwrap();
        e.ingest(Snapshot::default(), at(12));
        e.set_settings(DaemonSettings { ask_new_apps: true, ..DaemonSettings::default() }).unwrap();
        e.ingest(system(0), at(12));
        assert!(e.prompts().is_empty(), "a system service isn't held");
        assert!(e.events_since(0).iter().any(|ev| matches!(ev.kind, EventKind::NewApp { .. })));

        let mut e = Engine::new(temp_store("ask-system-too"), 10).unwrap();
        e.ingest(Snapshot::default(), at(12));
        let settings =
            DaemonSettings { ask_new_apps: true, ask_system_services: true, ..DaemonSettings::default() };
        e.set_settings(settings).unwrap();
        e.ingest(system(0), at(12));
        assert_eq!(e.prompts().len(), 1, "held when asked to");
    }

    #[test]
    fn talking_only_to_the_api_is_not_using_the_network() {
        let mut e = Engine::new(temp_store("ask-api"), 10).unwrap();
        e.set_api_port(7657);
        e.ingest(Snapshot::default(), at(12));
        e.set_settings(DaemonSettings { ask_new_apps: true, ..DaemonSettings::default() }).unwrap();
        let mut s = snap(0, 0, 0);
        s.connections[0].key.remote = Some("127.0.0.1:7657".parse().unwrap());
        e.ingest(s.clone(), at(12));
        assert!(e.prompts().is_empty(), "nwl talking to nwld isn't asked about");
        assert!(!e.events_since(0).iter().any(|ev| matches!(ev.kind, EventKind::NewApp { .. })));

        // The same program reaching anything else is.
        let mut other = s.connections[0].clone();
        other.key.remote = Some("127.0.0.1:8000".parse().unwrap());
        other.key.cookie = 2;
        s.connections.push(other);
        s.mono_ms = 1000;
        e.ingest(s, at(12));
        assert_eq!(e.prompts().len(), 1);
    }

    #[test]
    fn answers_for_a_while_ask_again_when_the_time_is_up() {
        let mut e = Engine::new(temp_store("ask-timed"), 10).unwrap();
        e.ingest(Snapshot::default(), at(12));
        e.set_settings(DaemonSettings { ask_new_apps: true, ..DaemonSettings::default() }).unwrap();
        let steam = AppId("/opt/steam/steam".into());
        let later = |mins: i64| at(12) + chrono::Duration::minutes(mins);
        let mut ms = 0;
        let mut tick = |e: &mut Engine, mins: i64| {
            ms += 1000;
            e.ingest(snap(ms, 0, 0), later(mins));
        };
        tick(&mut e, 0);
        assert_eq!(e.prompts().len(), 1);

        assert!(e.answer(&steam, Answer::AllowFor(10)).is_err(), "too short");
        assert!(e.answer(&steam, Answer::AllowFor(Answer::MAX_SECS + 1)).is_err(), "too long");
        assert_eq!(e.prompts().len(), 1, "a refused answer leaves it waiting");
        e.answer(&steam, Answer::AllowFor(3600)).unwrap();
        tick(&mut e, 30);
        assert!(e.prompts().is_empty() && !e.apps()[0].blocked, "allowed for the hour");
        tick(&mut e, 61);
        assert_eq!(e.prompts().len(), 1, "asked again");
        assert!(e.apps()[0].blocked, "and held until answered");

        e.answer(&steam, Answer::BlockFor(900)).unwrap();
        let block = e.rules.rules[0].clone();
        assert_eq!(block.action, Action::Block { direction: Direction::Both });
        assert!(block.expires_at.is_some(), "a rule that expires");
        tick(&mut e, 70);
        assert!(e.prompts().is_empty() && e.apps()[0].blocked, "blocked for now, not asked");
        tick(&mut e, 77);
        assert!(e.rules.get(block.id).is_none(), "the rule is gone");
        assert_eq!(e.prompts().len(), 1, "asked again");

        e.answer(&steam, Answer::Allow).unwrap();
        tick(&mut e, 200);
        assert!(e.prompts().is_empty(), "allowed for good");
    }

    /// Where the system can stop a program nobody knows (Windows), what it
    /// stopped comes in as a connection that is already closed.
    #[test]
    fn programs_stopped_before_they_connect_are_asked_about() {
        let mut e = Engine::new(temp_store("ask-hold"), 10).unwrap();
        e.ingest(Snapshot::default(), at(12));
        assert!(e.policy().hold.is_none(), "not asking: nobody is held");
        let version = e.policy_version();
        e.set_settings(DaemonSettings { ask_new_apps: true, ..DaemonSettings::default() }).unwrap();
        let hold = e.policy().hold.expect("asking");
        assert!(hold.allowed.is_empty() && !hold.system_too);
        assert_ne!(e.policy_version(), version, "enforcement must change");

        let steam = AppId("/opt/steam/steam".into());
        let mut attempt = snap(1000, 0, 0);
        attempt.connections[0].closed = true;
        e.ingest(attempt, at(12));
        assert_eq!(e.prompts().len(), 1);
        assert_eq!(e.prompts()[0].app, steam);
        assert!(e.policy().hold.unwrap().allowed.is_empty(), "still held");

        // Allowed for an hour: let through, though it stays undecided.
        e.answer(&steam, Answer::AllowFor(3600)).unwrap();
        assert_eq!(e.policy().hold.unwrap().allowed, std::slice::from_ref(&steam));
        let later = at(12) + chrono::Duration::minutes(61);
        e.ingest(snap(2000, 0, 0), later);
        assert!(e.policy().hold.unwrap().allowed.is_empty(), "the hour is over");
        e.answer(&steam, Answer::Allow).unwrap();
        e.ingest(snap(3000, 0, 0), later);
        let policy = e.policy();
        let known = policy.known_apps.contains(&steam);
        assert!(known || policy.hold.unwrap().allowed.contains(&steam), "for good");

        e.set_paused(true);
        assert!(e.policy().hold.is_none(), "paused: nothing is held");
    }

    #[test]
    fn new_apps_wait_for_an_answer() {
        let store = temp_store("ask");
        let dir = store.dir().to_path_buf();
        let mut e = Engine::new(store, 10).unwrap();
        e.ingest(Snapshot::default(), at(12)); // first run: nothing is new
        e.set_settings(DaemonSettings { ask_new_apps: true, ..DaemonSettings::default() }).unwrap();
        e.ingest(snap(0, 0, 0), at(12));
        let steam = AppId("/opt/steam/steam".into());
        assert_eq!(e.prompts().len(), 1);
        assert!(e.apps()[0].waiting && e.apps()[0].blocked);
        let rules = e.policy().rules.enabled().map(|r| r.id).collect::<Vec<_>>();
        assert_eq!(rules, [WAITING_RULE_BASE], "held by a temporary rule");
        assert!(e.events_since(0).iter().any(|ev| matches!(ev.kind, EventKind::AskNewApp { .. })));
        e.ingest(snap(1000, 0, 0), at(12));
        assert_eq!(e.prompts().len(), 1, "asked once");
        e.save().unwrap();

        // Unanswered when nwld restarts: asked again.
        let mut e = Engine::new(Store::open(dir.clone()).unwrap(), 10).unwrap();
        e.ingest(snap(0, 0, 0), at(12));
        assert_eq!(e.prompts().len(), 1);
        e.answer(&steam, Answer::Once).unwrap();
        assert!(e.prompts().is_empty() && !e.apps()[0].blocked);
        assert_eq!(e.policy().rules.enabled().count(), 0);
        let before = e.events_since(0).len();
        e.ingest(snap(2000, 0, 0), at(12));
        assert!(
            !e.events_since(0)[before..].iter().any(|ev| matches!(ev.kind, EventKind::NewApp { .. })),
            "allowed this time is not a new app"
        );
        e.save().unwrap();

        // "This time" is forgotten on restart; "Block" adds a rule.
        let mut e = Engine::new(Store::open(dir.clone()).unwrap(), 10).unwrap();
        e.ingest(snap(0, 0, 0), at(12));
        assert_eq!(e.prompts().len(), 1);
        e.add_rule(rule(r#"{"name":"allow all","action":{"type":"allow"}}"#)).unwrap();
        e.answer(&steam, Answer::Block).unwrap();
        assert_eq!(e.rules.rules[0].name, "Block steam", "before the allow rule");
        assert!(e.apps()[0].blocked);
        assert!(e.answer(&steam, Answer::Allow).is_err(), "nothing waiting any more");
        e.save().unwrap();
        let mut e = Engine::new(Store::open(dir).unwrap(), 10).unwrap();
        e.ingest(snap(0, 0, 0), at(12));
        assert!(e.prompts().is_empty(), "a blocked app is known");

        // Turning asking off releases waiting apps.
        let mut e = Engine::new(temp_store("ask-off"), 10).unwrap();
        e.ingest(Snapshot::default(), at(12));
        e.set_settings(DaemonSettings { ask_new_apps: true, ..DaemonSettings::default() }).unwrap();
        e.ingest(snap(0, 0, 0), at(12));
        e.set_settings(DaemonSettings { ask_new_apps: false, ..DaemonSettings::default() }).unwrap();
        assert!(e.prompts().is_empty() && e.policy().rules.enabled().count() == 0);
    }

    /// An app the user's own rule blocks isn't asked about, but is never let
    /// go because of it either.
    #[test]
    fn apps_a_rule_blocks_are_not_asked_about() {
        let mut e = Engine::new(temp_store("ask-blocked"), 10).unwrap();
        e.ingest(Snapshot::default(), at(12));
        e.set_settings(DaemonSettings { ask_new_apps: true, ..DaemonSettings::default() }).unwrap();
        e.ingest(snap(0, 0, 0), at(12));
        assert_eq!(e.prompts().len(), 1);

        // Rules that don't block all of it leave the question open.
        for json in [
            r#"{"name":"","match":{"app":"steam"},"action":{"type":"block","direction":"out"}}"#,
            r#"{"name":"","match":{"app":"steam","remote_ports":[443]},"action":{"type":"block"}}"#,
            r#"{"name":"","match":{"app":"steam"},"enabled":false,"action":{"type":"block"}}"#,
            r#"{"name":"","match":{"app":"steam"},"action":{"type":"allow"}}"#,
        ] {
            let id = e.add_rule(rule(json)).unwrap();
            assert!(e.prompts().len() == 1 && e.apps()[0].waiting && e.apps()[0].blocked, "{json}");
            e.remove_rule(id).unwrap();
        }

        let id =
            e.add_rule(rule(r#"{"name":"","match":{"app":"steam"},"action":{"type":"block"}}"#)).unwrap();
        assert!(e.prompts().is_empty() && e.overview().prompts.is_empty(), "answered by the rule");
        assert!(!e.apps()[0].waiting && e.apps()[0].blocked);
        e.remove_rule(id).unwrap();
        assert_eq!(e.prompts().len(), 1, "asked again without the rule");
        assert!(e.apps()[0].blocked, "and held all along");

        // Blocked before it was first seen: no question, no notification.
        let mut e = Engine::new(temp_store("ask-blocked-before"), 10).unwrap();
        e.ingest(Snapshot::default(), at(12));
        e.set_settings(DaemonSettings { ask_new_apps: true, ..DaemonSettings::default() }).unwrap();
        e.add_rule(rule(r#"{"name":"","match":{"app":"steam"},"action":{"type":"block"}}"#)).unwrap();
        e.ingest(snap(0, 0, 0), at(12));
        assert!(e.prompts().is_empty() && e.apps()[0].blocked);
        assert!(!e.events_since(0).iter().any(|ev| matches!(ev.kind, EventKind::AskNewApp { .. })));
    }

    /// A change is previewed against the connections open now, and nothing
    /// changes.
    #[test]
    fn rule_changes_are_previewed() {
        use nwl_core::api::RuleChange;
        let mut e = Engine::new(temp_store("preview"), 10).unwrap();
        e.ingest(snap(0, 0, 0), at(12));
        let block =
            rule(r#"{"name":"no steam","match":{"app":"/opt/steam/steam"},"action":{"type":"block"}}"#);
        let p = e.preview(RuleChange::Add { rule: block.clone(), index: None }).unwrap();
        assert_eq!(p.connections, 1);
        assert_eq!(p.changes.len(), 1);
        let ch = &p.changes[0];
        assert_eq!((ch.name.as_str(), ch.connections), ("steam", 1));
        assert_eq!((ch.before.as_str(), ch.after.as_str()), ("allowed", "blocked by rule 1 (no steam)"));
        assert_eq!(ch.example, Some("1.2.3.4:443".parse().unwrap()));
        assert!(e.rules.rules.is_empty(), "nothing was changed");

        // Made for real: removing it and adding a limit are previewed too.
        let id = e.add_rule(block).unwrap();
        let p = e.preview(RuleChange::Remove { id }).unwrap();
        assert_eq!(
            (p.changes[0].before.as_str(), p.changes[0].after.as_str()),
            ("blocked by rule 1 (no steam)", "allowed")
        );
        let limit = rule(r#"{"name":"slow","action":{"type":"limit","download":"1MB/s"}}"#);
        let p = e.preview(RuleChange::Add { rule: limit, index: None }).unwrap();
        assert_eq!(p.changes[0].after, "blocked by rule 1 (no steam); limited by rule 2 (slow)");
        // An allow placed first lets it through; one placed last changes nothing.
        let allow = rule(r#"{"name":"ok","action":{"type":"allow"}}"#);
        let p = e.preview(RuleChange::Add { rule: allow.clone(), index: Some(0) }).unwrap();
        assert_eq!(p.changes[0].after, "allowed");
        let p = e.preview(RuleChange::Add { rule: allow, index: None }).unwrap();
        assert!(p.changes.is_empty() && p.never_decide.is_empty(), "{p:?}");
        // A narrower block after it would never decide anything.
        let narrower =
            rule(r#"{"match":{"app":"/opt/steam/steam","remote":["1.2.3.0/24"]},"action":{"type":"block"}}"#);
        let p = e.preview(RuleChange::Add { rule: narrower, index: None }).unwrap();
        assert!(p.changes.is_empty(), "{p:?}");
        assert_eq!(p.never_decide, [(2, 1)], "rule 1 takes all its traffic");
        let out = rule(r#"{"match":{"app":"/opt/steam/steam"},"action":{"type":"block","direction":"out"}}"#);
        let p = e.preview(RuleChange::Replace { id, rule: out }).unwrap();
        assert_eq!(p.changes[0].after, "outgoing blocked by rule 1");
        // Invalid changes are refused as they would be when made.
        assert!(e.preview(RuleChange::Remove { id: 99 }).is_err());
        let bad = rule(r#"{"action":{"type":"limit"}}"#);
        assert!(e.preview(RuleChange::Add { rule: bad, index: None }).is_err());
        assert_eq!(e.rules.rules.len(), 1);
    }

    /// Someone starting endless distinct programs: waiting apps and known
    /// apps stop growing at their bounds, and the status says so once.
    #[test]
    fn per_app_state_is_bounded() {
        let many = |n: usize, prefix: &str| {
            let mut s = Snapshot { mono_ms: 1000, ..Default::default() };
            for i in 0..n as u32 {
                let exe = format!("{prefix}{i}");
                s.processes.insert(
                    i + 100,
                    ProcessInfo { pid: i + 100, name: "p".into(), exe: Some(exe.into()), uid: None },
                );
            }
            s
        };
        let limits = |e: &Engine| e.status.warnings.iter().filter(|w| w.contains("the most")).count();

        let mut e = Engine::new(temp_store("bounded-waiting"), 10).unwrap();
        e.ingest(Snapshot::default(), at(12));
        e.set_settings(DaemonSettings { ask_new_apps: true, ..DaemonSettings::default() }).unwrap();
        e.ingest(many(MAX_WAITING + 50, "/nonexistent/a"), at(12));
        e.ingest(many(MAX_WAITING + 50, "/nonexistent/a"), at(12));
        assert_eq!(e.prompts().len(), MAX_WAITING);
        assert_eq!(limits(&e), 1, "reported once: {:?}", e.status.warnings);
        assert_eq!(e.known_apps.len(), 0, "the ones not held aren't remembered either");

        // A full list: programs that no longer exist make room...
        let mut e = Engine::new(temp_store("bounded-known"), 10).unwrap();
        e.ingest(Snapshot::default(), at(12));
        let gone_dir = std::env::temp_dir().join("nwl-no-such-dir");
        let gone = (0..MAX_PROGRAMS).map(|i| AppId(gone_dir.join(format!("old{i}")).display().to_string()));
        e.known_apps = Arc::new(gone.collect());
        e.ingest(snap(1000, 0, 0), at(12));
        assert!(e.known_apps.contains(&AppId("/opt/steam/steam".into())));
        assert_eq!(e.known_apps.len(), 1);
        assert!(e.events_since(0).iter().any(|ev| matches!(ev.kind, EventKind::NewApp { .. })));
        // ...names that can't be checked don't, and newer apps go unrecorded.
        let mut e = Engine::new(temp_store("bounded-full"), 10).unwrap();
        e.ingest(Snapshot::default(), at(12));
        e.known_apps = Arc::new((0..MAX_PROGRAMS).map(|i| AppId(format!("name{i}"))).collect());
        e.ingest(snap(1000, 0, 0), at(12));
        assert_eq!(e.known_apps.len(), MAX_PROGRAMS);
        assert!(!e.events_since(0).iter().any(|ev| matches!(ev.kind, EventKind::NewApp { .. })));
        assert_eq!(limits(&e), 1);
    }

    #[test]
    fn changed_programs_are_reported() {
        let mut e = Engine::new(temp_store("identity"), 10).unwrap();
        let steam = AppId("/opt/steam/steam".into());
        let fp = |sha: &str| Fingerprint { sha256: sha.into(), size: 1, modified: 1, since: 1 };
        e.fingerprint_ready(steam.clone(), fp("aaa"));
        e.fingerprint_ready(steam.clone(), fp("aaa"));
        let changes = |e: &Engine| {
            e.events_since(0).iter().filter(|ev| matches!(ev.kind, EventKind::ProgramChanged { .. })).count()
        };
        assert_eq!(changes(&e), 0, "first sight and unchanged programs aren't news");
        e.fingerprint_ready(steam.clone(), fp("bbb"));
        assert_eq!(changes(&e), 1);
        e.ingest(snap(0, 0, 0), at(12));
        assert_eq!(e.apps()[0].sha256.as_deref(), Some("bbb"));
    }

    #[test]
    fn domain_rules_follow_dns_answers() {
        let mut e = Engine::new(temp_store("domains"), 10).unwrap();
        e.add_rule(
            serde_json::from_str(r#"{"match":{"domains":["example.com"]},"action":{"type":"block"}}"#)
                .unwrap(),
        )
        .unwrap();
        e.ingest(snap(0, 0, 0), at(12));
        assert_eq!(e.policy().rules.enabled().count(), 0, "off until the domain resolves");
        assert!(!e.connections(None)[0].blocked);
        assert_eq!(e.rule_domains(), ["example.com"]);

        let answer = nwl_core::dns::Answer {
            ip: "1.2.3.4".parse().unwrap(),
            names: vec!["cdn.example.com".into()],
            ttl: 300,
            claimed: false,
        };
        e.dns_cache().lock().unwrap().insert(&answer, chrono::Utc::now().timestamp());
        e.ingest(snap(1000, 0, 0), at(12));
        let conn = &e.connections(None)[0];
        assert!(conn.blocked, "the app's connection to that address is blocked");
        assert_eq!(conn.domain.as_deref(), Some("cdn.example.com"));
    }

    fn rule(json: &str) -> Rule {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn period_keys() {
        let t = at(12);
        assert_eq!(period_key(Period::Day, &t), "2026-10-12");
        assert_eq!(period_key(Period::Week, &t), "2026-W42");
        assert_eq!(period_key(Period::Month, &t), "2026-10");
        let next = |current: &str, t: DateTime<Local>, was_ahead| {
            next_period_key(Some(current), Period::Day, &t, was_ahead)
        };
        let late = Local.with_ymd_and_hms(2026, 10, 11, 23, 59, 0).unwrap();
        assert_eq!(next("2026-10-12", late, false), "2026-10-12", "a small step back keeps the day");
        assert_eq!(
            next("2026-10-12", late - chrono::Duration::hours(9), false),
            "2026-10-12",
            "a time zone to the west keeps it too"
        );
        assert_eq!(next("2027-03-01", t, true), "2026-10-12", "a clock far ahead was wrong");
        assert_eq!(next("2026-10-11", t, false), "2026-10-12");

        // Through the engine: the clock (UTC) decides, not the local date.
        let mut e = Engine::new(temp_store("tz"), 10).unwrap();
        let early = Local.with_ymd_and_hms(2026, 10, 12, 0, 30, 0).unwrap();
        e.advance_clock(early);
        assert_eq!(e.key_for(Period::Day), "2026-10-12");
        e.advance_clock(early - chrono::Duration::hours(1));
        assert_eq!(e.key_for(Period::Day), "2026-10-12", "an NTP step back");
        e.advance_clock(early - chrono::Duration::days(30));
        assert_eq!(e.key_for(Period::Day), "2026-09-12", "the clock had been a month ahead");
    }
}
