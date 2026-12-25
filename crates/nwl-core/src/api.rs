//! Types exchanged over the daemon's HTTP API, shared by the daemon and its
//! clients (CLI, desktop app).

use crate::accounting::SystemStats;
use crate::model::{AppId, Connection, Protocol};
use crate::quota::QuotaStatus;
use crate::rules::RuleId;
use serde::{Deserialize, Serialize};

/// A remote address an application exchanged data with this session
/// (`GET /api/remotes`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteView {
    pub ip: std::net::IpAddr,
    /// Reverse-DNS name, once resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// The domain apps looked up for it (from DNS answers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(flatten)]
    pub location: Location,
    pub up: u64,
    pub down: u64,
    pub ports: Vec<u16>,
    pub protocols: Vec<Protocol>,
    /// Applications that talked to it (only when not filtered by app).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub apps: Vec<AppId>,
    /// Sockets connected to it right now.
    pub open_connections: usize,
    /// Seconds since the last traffic.
    pub idle_secs: u64,
}

/// `GET /api/status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Status {
    pub version: String,
    pub uptime_secs: u64,
    pub enforcement: EnforcementStatus,
    /// Country/ASN database files in use (empty: none installed).
    #[serde(default)]
    pub geoip: Vec<String>,
}

/// Where a remote address is: country and network owner, when a GeoIP
/// database is installed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    /// ISO 3166 country code, e.g. `DE`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    /// The network's owner, e.g. `Google LLC`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EventKind {
    /// An application used the network for the first time.
    NewApp {
        app: AppId,
        name: String,
    },
    QuotaExhausted {
        rule: RuleId,
        name: String,
        /// Its traffic is slowed to this rate; `None`: it is blocked.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        slowed_to: Option<crate::rate::Rate>,
    },
    /// An app is moving data far above its usual rate.
    TrafficSpike {
        app: AppId,
        name: String,
        /// `in` for downloads, `out` for uploads.
        direction: crate::model::Direction,
        /// Bytes/s now.
        rate: u64,
        /// Bytes/s before the spike.
        usual: u64,
    },
    /// A quota passed 80% of its cap in the current period.
    QuotaWarning {
        rule: RuleId,
        name: String,
        percent: u8,
    },
    RuleAdded {
        rule: RuleId,
        name: String,
    },
    RuleChanged {
        rule: RuleId,
        name: String,
    },
    RuleRemoved {
        rule: RuleId,
        name: String,
    },
    /// A temporary rule ran out and was removed.
    RuleExpired {
        rule: RuleId,
        name: String,
    },
    /// A change wasn't confirmed in time and was undone.
    RuleReverted {
        rule: RuleId,
        name: String,
    },
    EnforcementError {
        message: String,
    },
    EnforcementRecovered,
    /// The user paused all rules: nothing is blocked or limited.
    Paused,
    /// The user resumed all rules.
    Resumed,
    /// A new app wants to use the network and is held until the user
    /// answers ("ask about new apps" is on).
    AskNewApp {
        app: AppId,
        name: String,
    },
    /// An app's program file changed: usually an update, possibly a
    /// replaced binary.
    ProgramChanged {
        app: AppId,
        name: String,
    },
    /// Rules were restored from a backup.
    Imported {
        /// Rules added (merge) or now in place (replace).
        rules: usize,
        replaced: bool,
    },
    /// The machine moved to another network, or its metered state changed.
    NetworkChanged {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        metered: bool,
        /// Rules with a network condition that apply now.
        rules: usize,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub id: u64,
    /// Unix time in milliseconds.
    pub time: i64,
    #[serde(flatten)]
    pub kind: EventKind,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EnforcementStatus {
    pub monitor: String,
    pub enforcer: String,
    pub enforcing: bool,
    pub warnings: Vec<String>,
    pub error: Option<String>,
    /// All rules are paused by the user (traffic is still counted).
    #[serde(default)]
    pub paused: bool,
    /// Enabled rules, or parts of them, the backend does not enforce, and
    /// why. A rule listed here was accepted but is not (fully) in force.
    #[serde(default)]
    pub gaps: Vec<RuleGap>,
    /// When the backend last installed the full policy successfully (Unix
    /// time, seconds). `None` until the first success.
    #[serde(default)]
    pub applied_at: Option<i64>,
    /// Since when every attempt has failed (Unix time, seconds), while
    /// `error` is set. What was installed before (if anything) may still be
    /// in force.
    #[serde(default)]
    pub failing_since: Option<i64>,
    /// Fingerprint of the policy the rules currently ask for.
    #[serde(default)]
    pub policy_version: String,
    /// Fingerprint of the policy last installed successfully. Differs from
    /// `policy_version` while a change is being applied or failing.
    #[serde(default)]
    pub applied_version: String,
    /// Set while traffic can't be read (several snapshots in a row failed):
    /// rules stay installed and schedules keep running, but usage, quotas,
    /// new-app detection and the connection list are not being updated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monitoring_error: Option<String>,
}

/// A rule, or part of it, that isn't enforced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleGap {
    pub rule: RuleId,
    pub reason: String,
}

/// An application row in the UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppView {
    pub app: AppId,
    /// Display name: the app's own ("Firefox") when known, else the program's.
    pub name: String,
    /// Whether `GET /api/icon?app=` has an icon for it.
    #[serde(default)]
    pub icon: bool,
    /// Held until the user answers whether it may use the network.
    #[serde(default)]
    pub waiting: bool,
    /// SHA-256 of its program file, once computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// When that program first appeared (unix seconds): changes when the
    /// program is updated or replaced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_since: Option<i64>,
    pub pids: Vec<u32>,
    pub connections: usize,
    pub rate_up: u64,
    pub rate_down: u64,
    pub total_up: u64,
    pub total_down: u64,
    /// Recent `(up, down)` rate samples; omitted in live updates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<(u64, u64)>,
    /// Rules scoped to this app.
    pub rules: Vec<RuleId>,
    /// The app-wide block rule, if any (what the UI's block toggle controls).
    pub block_rule: Option<RuleId>,
    /// The app-wide limit rule, if any.
    pub limit_rule: Option<RuleId>,
    pub blocked: bool,
    /// The user's rule that blocks all its traffic now, both ways: a block
    /// rule, or a quota that is used up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_by: Option<RuleId>,
    /// Rules scoped to this app that are switched off.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub off_rules: Vec<RuleId>,
}

/// A rule that is on but not in effect right now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdleRule {
    pub rule: RuleId,
    pub reason: IdleReason,
}

/// Why a rule that is on isn't in effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdleReason {
    /// Outside its days or hours.
    Schedule,
    /// The current network isn't one it is for.
    Network,
    /// No address is known for its domains yet.
    NoAddress,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnView {
    #[serde(flatten)]
    pub conn: Connection,
    /// Reverse-DNS name of the remote address, once resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_host: Option<String>,
    /// The domain the app looked up for this address (from DNS answers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(flatten)]
    pub location: Location,
    pub app: Option<AppId>,
    pub name: Option<String>,
    pub rate_up: u64,
    pub rate_down: u64,
    pub blocked: bool,
    pub access_rule: Option<RuleId>,
    pub limits: Vec<RuleId>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Overview {
    pub mono_ms: u64,
    pub system: SystemStats,
    pub apps: Vec<AppView>,
    pub quotas: Vec<QuotaStatus>,
    pub status: EnforcementStatus,
    pub last_event: u64,
    #[serde(default)]
    pub network: NetworkView,
    /// New apps waiting for the user's answer, oldest first.
    #[serde(default)]
    pub prompts: Vec<Prompt>,
    /// Rules that are on but not in effect right now, and why.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub idle: Vec<IdleRule>,
}

/// A new app held until the user decides (`GET /api/prompts`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prompt {
    pub app: AppId,
    pub name: String,
    /// When it was first seen, unix milliseconds.
    pub since: i64,
}

/// The user's answer to a [`Prompt`] (`POST /api/prompts/answer`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    /// Allow it from now on.
    Allow,
    /// Allow it until nwld restarts; ask again after that.
    Once,
    /// Block it (adds a rule).
    Block,
    /// Allow it for this many seconds, then ask again (`{"allow_for": 3600}`).
    AllowFor(u64),
    /// Block it for this many seconds (a rule that expires), then ask again.
    BlockFor(u64),
}

impl Answer {
    /// The longest a timed answer can last: 30 days.
    pub const MAX_SECS: u64 = 30 * 24 * 3600;
}

/// Daemon settings (`GET/PUT /api/settings`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonSettings {
    /// Hold apps using the network for the first time until the user answers.
    #[serde(default)]
    pub ask_new_apps: bool,
    /// Ask about system services too (see `ProcessInfo::is_system_service`).
    /// Off by default: holding a DHCP client, time sync or the resolver
    /// until someone answers can take the machine off the network.
    #[serde(default)]
    pub ask_system_services: bool,
    /// Local accounts in these groups get administrator sessions on Unix:
    /// they can change rules. (`root`, and the account the daemon runs as,
    /// always can.) Windows uses membership of Administrators instead.
    #[serde(default = "default_admin_groups")]
    pub admin_groups: Vec<String>,
    /// Let every other local account watch (read-only). Off by default: what
    /// apps connect to is private.
    #[serde(default)]
    pub local_viewers: bool,
    /// Let every other local account watch and manage blocks, limits and
    /// quotas on its own traffic ([`Role::Member`]). Unix only: Windows
    /// rules can't be limited to one account.
    #[serde(default)]
    pub local_members: bool,
}

impl Default for DaemonSettings {
    fn default() -> Self {
        Self {
            ask_new_apps: false,
            ask_system_services: false,
            admin_groups: default_admin_groups(),
            local_viewers: false,
            local_members: false,
        }
    }
}

/// `nattowok-limiter` (created by the packages), plus the groups that can
/// already use sudo on common distributions.
pub fn default_admin_groups() -> Vec<String> {
    ["nattowok-limiter", "sudo", "wheel", "admin"].map(String::from).to_vec()
}

/// Who is signed in (`GET /api/session`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    pub role: Role,
    pub user: String,
    /// The account's uid (Unix): a member's rules cover only its traffic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
}

/// What a session may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Read the overview, apps, connections, history and rules.
    Viewer,
    /// A viewer who may also add, change and remove blocks, limits and
    /// quotas on their own account's traffic (rules they own; Unix only).
    /// Such a rule can't allow anything, so it can't weaken anyone else's.
    Member,
    /// Everything, including changing rules and settings.
    Admin,
}

/// What the daemon hands out on its local authentication channel: a bearer
/// token (`Authorization: Bearer …`), or a one-time code for the browser
/// (`/login?code=…`, valid for a minute).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub secret: String,
    pub role: Role,
    /// The local account it was issued to.
    pub user: String,
}

/// The current network, what was detected and what the user overrode
/// (`GET /api/network`; part of the overview).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Whether rules treat it as metered.
    pub metered: bool,
    /// What the operating system says (`None`: it can't tell).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected: Option<bool>,
    /// The user's choice for this network (`None`: follow detection).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overridden: Option<bool>,
    /// How the network is detected, e.g. `NetworkManager`.
    #[serde(default)]
    pub source: String,
}

/// `GET /api/history`: traffic over a time range.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryView {
    pub range: crate::history::Range,
    /// Seconds each point covers.
    pub step_secs: i64,
    /// The machine's traffic, or one app's when filtered, oldest first.
    pub points: Vec<crate::history::Point>,
    /// Per-app totals over the range, most traffic first.
    pub apps: Vec<UsageEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageDay {
    pub day: String,
    pub apps: Vec<UsageEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageEntry {
    pub app: AppId,
    pub name: String,
    pub up: u64,
    pub down: u64,
}

/// Recognizes a backup file.
pub const BACKUP_FORMAT: &str = "nattowok-backup";
/// The newest backup version this build reads.
pub const BACKUP_VERSION: u32 = 1;

/// `GET /api/export`, `POST /api/import`: everything the user configured,
/// to keep a copy or move to another computer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Backup {
    /// Always [`BACKUP_FORMAT`].
    pub format: String,
    pub version: u32,
    /// When it was made (RFC 3339), for people reading the file.
    #[serde(default)]
    pub exported: String,
    #[serde(default)]
    pub rules: Vec<crate::rules::Rule>,
    /// Networks the user marked metered or not.
    #[serde(default)]
    pub network: crate::network::Overrides,
}

/// The outcome of `POST /api/import`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportResult {
    /// Rules added (merge) or now in place (replace).
    pub rules: usize,
    /// Rules of the backup already present (merge only).
    pub skipped: usize,
    pub replaced: bool,
}

/// How far a backend supports a capability on this machine, now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Support {
    Yes,
    /// Works with the limitation in `detail`.
    Partial,
    No,
    /// Demo backend: nothing real is monitored or enforced.
    Simulated,
}

/// One row of the capability matrix (`GET /api/capabilities`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capability {
    /// Stable identifier, the same on every platform (`block_app`, ...).
    pub id: String,
    pub name: String,
    pub support: Support,
    /// The limitation, or how it is done.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    /// How it was tested on a real system: "kernel test", "CI", ... Empty
    /// means only unit tests; code that merely compiles is never claimed.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub evidence: String,
}

/// What the running backends can do (decided at start: e.g. without eBPF
/// UDP isn't counted per app).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    pub monitor: String,
    pub enforcer: String,
    pub monitoring: Vec<Capability>,
    pub enforcement: Vec<Capability>,
    /// Windows only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packet_driver: Option<crate::driver::PacketDriver>,
}

/// Display names of the capability ids.
pub const CAPABILITY_NAMES: &[(&str, &str)] = &[
    ("sockets", "Connections and the app that owns them"),
    ("tcp_bytes", "TCP traffic per app"),
    ("udp_bytes", "UDP and QUIC traffic per app"),
    ("short_lived", "Connections that open and close between samples"),
    ("interface_totals", "Machine totals per network interface"),
    ("close_connections", "Closing a connection"),
    ("block_app", "Block an app"),
    ("block_remote", "Block by address, port or protocol"),
    ("block_user", "Block by user"),
    ("allow_before_block", "An allow rule before a broader block"),
    ("limit_download", "Download limit"),
    ("limit_upload", "Upload limit"),
    ("limit_global", "Limit without an app"),
    ("quota", "Quotas (block when used up)"),
    ("domain_rules", "Rules by domain name"),
    ("essential_traffic", "Essential traffic never blocked"),
    ("ask_first_packet", "Holds a new app before its first packet"),
    ("tamper_repair", "Detects and repairs outside changes"),
];

impl Capability {
    pub fn new(id: &str, support: Support, detail: &str, evidence: &str) -> Self {
        let name = CAPABILITY_NAMES.iter().find(|(i, _)| *i == id).map_or(id, |(_, n)| n);
        Capability {
            id: id.to_string(),
            name: name.to_string(),
            support,
            detail: detail.to_string(),
            evidence: evidence.to_string(),
        }
    }

    /// Every id of `ids` with the same support and detail (demo, monitor-only).
    pub fn all(ids: &[&str], support: Support, detail: &str) -> Vec<Self> {
        ids.iter().map(|id| Capability::new(id, support, detail, "")).collect()
    }
}

pub const MONITORING_IDS: &[&str] =
    &["sockets", "tcp_bytes", "udp_bytes", "short_lived", "interface_totals", "close_connections"];
pub const ENFORCEMENT_IDS: &[&str] = &[
    "block_app",
    "block_remote",
    "block_user",
    "allow_before_block",
    "limit_download",
    "limit_upload",
    "limit_global",
    "quota",
    "domain_rules",
    "essential_traffic",
    "ask_first_packet",
    "tamper_repair",
];

/// A connection to try against the rules (`POST /api/simulate`). Nothing is
/// sent anywhere; the answer is what the rules decide now.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulateRequest {
    /// The program's full path (or just its name).
    pub app: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<std::net::IpAddr>,
    /// Looked up among the DNS answers seen so far when `remote` is empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_port: Option<u16>,
    /// TCP when not given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<Protocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
}

/// A change to the rules, to preview before making it (`POST /api/preview`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "op", deny_unknown_fields)]
pub enum RuleChange {
    /// Add `rule` at `index` (the end when not given).
    Add {
        rule: crate::rules::Rule,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        index: Option<usize>,
    },
    Replace {
        id: crate::rules::RuleId,
        rule: crate::rules::Rule,
    },
    Remove {
        id: crate::rules::RuleId,
    },
    Move {
        id: crate::rules::RuleId,
        index: usize,
    },
    /// Every rule at once (a backup about to be imported, say).
    All {
        rules: Vec<crate::rules::Rule>,
    },
}

/// Open connections of one program whose treatment the change alters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviewChange {
    pub app: AppId,
    pub name: String,
    /// How many of its open connections change this way.
    pub connections: usize,
    /// One of them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub example: Option<std::net::SocketAddr>,
    /// What the rules do to them now, and after the change: "allowed",
    /// "blocked by rule 3", "outgoing blocked by rule 3; limited by rule 5" ...
    pub before: String,
    pub after: String,
}

/// What a rule change would do to the connections open now
/// (`POST /api/preview`). Nothing is changed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Preview {
    /// Open connections compared.
    pub connections: usize,
    pub changes: Vec<PreviewChange>,
    /// Rules the change would leave without effect, each with the earlier
    /// rule that takes its traffic.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub never_decide: Vec<(crate::rules::RuleId, crate::rules::RuleId)>,
    /// Caveats: paused, monitor-only, connections not open now aren't shown.
    pub notes: Vec<String>,
}

/// What one rule does to the simulated connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleTrace {
    pub rule: RuleId,
    pub name: String,
    /// The rule matches the connection and is in effect now.
    pub applies: bool,
    pub outcome: String,
    /// Set when the rule applies but this system doesn't (fully) enforce it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_enforced: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulateResult {
    /// One line: "blocked by rule 3", "allowed (no rule decides)", ...
    pub verdict: String,
    /// What the rules say. Nothing is blocked or limited unless `in_force`.
    pub blocked: bool,
    /// The rules are being applied: not paused, not only watching.
    #[serde(default)]
    pub in_force: bool,
    /// The allow/block rule (or used-up quota) that decides.
    pub decided_by: Option<RuleId>,
    pub limits: Vec<RuleId>,
    pub quotas: Vec<RuleId>,
    /// Every rule in evaluation order.
    pub rules: Vec<RuleTrace>,
    /// Things that change the picture: paused, monitor-only, no address for
    /// the domain, ...
    pub notes: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_in_json() {
        let json = |a: Answer| serde_json::to_string(&a).unwrap();
        assert_eq!(json(Answer::Allow), r#""allow""#, "the plain answers are unchanged");
        assert_eq!(json(Answer::AllowFor(3600)), r#"{"allow_for":3600}"#);
        let back: Answer = serde_json::from_str(r#"{"block_for":900}"#).unwrap();
        assert_eq!(back, Answer::BlockFor(900));
        assert!(serde_json::from_str::<Answer>(r#"{"allow_for":-1}"#).is_err());
    }
}
