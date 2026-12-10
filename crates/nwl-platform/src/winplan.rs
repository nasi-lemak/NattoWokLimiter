//! Translates a [`RuleSet`] into Windows Firewall rules and QoS policies.
//! Pure and platform-independent, so it is unit tested everywhere;
//! `windows::WindowsEnforcer` runs the result.
//!
//! **No data is ever part of script code.** The plan is JSON; the script is a
//! fixed ASCII program that receives the JSON base64-encoded on standard
//! input and passes every value as a parameter. Rule names and program paths
//! (which can contain any character, including the four kinds of quote marks
//! PowerShell accepts) therefore can't change what the script does, and
//! non-ASCII paths arrive intact whatever the console code page.
//!
//! **Updates are staged.** Each apply installs a new *generation* next to the
//! old one, checks that every rule and policy exists, and only then removes
//! the old generation. If anything fails, the new generation is removed and
//! the old one stays in force: there is never a moment with nothing enforced.
//! Only objects in the firewall group `NattoWokLimiter` and QoS policies named
//! `NattoWokLimiter …` are touched.
//!
//! Mapping and its limits (reported per rule, never silently changed):
//!
//! * `block` and exhausted quotas → firewall block rules.
//! * Windows Firewall applies block rules before allow rules, so it can't
//!   express "allow X, then block the rest". A block that an earlier allow
//!   rule may overlap is **not installed** and reported, rather than
//!   enforced more broadly than written.
//! * `limit` upload → a QoS throttle policy per program. Download limits need
//!   a packet driver and are reported as not enforced.
//! * App patterns resolve to the executables seen so far (and full paths
//!   without wildcards directly). A rule with no program yet is reported.

use nwl_core::model::{AppId, Direction, Protocol};
use nwl_core::rules::{Action, AppPattern, Matcher, Rule, RuleId, RuleSet};
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// Firewall rule group and QoS policy name prefix owned by NattoWokLimiter.
pub const GROUP: &str = "NattoWokLimiter";

/// One firewall block rule.
#[derive(Debug, Clone, PartialEq)]
pub struct FirewallRule {
    pub rule: RuleId,
    pub name: String,
    /// `Outbound` or `Inbound`.
    pub direction: &'static str,
    pub program: Option<String>,
    pub remote: Vec<String>,
    /// `TCP` or `UDP`.
    pub protocol: Option<&'static str>,
    pub remote_ports: Vec<String>,
    pub local_ports: Vec<String>,
}

/// One QoS upload throttle.
#[derive(Debug, Clone, PartialEq)]
pub struct QosPolicy {
    pub rule: RuleId,
    pub name: String,
    pub bits_per_sec: u64,
    pub program: Option<String>,
    pub remote: Option<String>,
    pub protocol: Option<&'static str>,
    pub ports: Option<(u16, u16)>,
}

/// Why (part of) a rule isn't enforced.
#[derive(Debug, Clone, PartialEq)]
pub struct Gap {
    pub rule: RuleId,
    pub reason: String,
}

#[derive(Debug, Default, PartialEq)]
pub struct Plan {
    pub firewall: Vec<FirewallRule>,
    pub qos: Vec<QosPolicy>,
    /// Rules, or parts of rules, Windows doesn't enforce.
    pub gaps: Vec<Gap>,
}

impl Plan {
    fn gap(&mut self, rule: RuleId, reason: impl Into<String>) {
        self.gaps.push(Gap { rule, reason: reason.into() });
    }

    /// The data the script installs (without the generation), as JSON.
    pub fn payload(&self) -> Value {
        json!({
            "firewall": self.firewall.iter().map(|f| json!({
                "name": f.name,
                "direction": f.direction,
                "program": f.program,
                "remote": f.remote,
                "protocol": f.protocol,
                "remote_ports": f.remote_ports,
                "local_ports": f.local_ports,
            })).collect::<Vec<_>>(),
            "qos": self.qos.iter().map(|q| json!({
                "name": q.name,
                "bits": q.bits_per_sec,
                "program": q.program,
                "remote": q.remote,
                "protocol": q.protocol,
                "port_start": q.ports.map(|p| p.0),
                "port_end": q.ports.map(|p| p.1),
            })).collect::<Vec<_>>(),
        })
    }
}

/// Executables a pattern refers to.
fn programs(pattern: &AppPattern, known_apps: &BTreeSet<AppId>) -> Vec<String> {
    let mut out: Vec<String> = known_apps
        .iter()
        .filter(|a| pattern.matches_app(a) && a.0.contains(['\\', '/']))
        .map(|a| a.0.clone())
        .collect();
    if out.is_empty() && pattern.is_path() && !pattern.0.contains(['*', '?']) {
        out.push(pattern.0.clone());
    }
    out
}

/// Whether two matchers might match the same traffic. Conservative: `true`
/// unless they are provably disjoint.
fn may_overlap(a: &Matcher, b: &Matcher, known: &BTreeSet<AppId>) -> bool {
    if let (Some(pa), Some(pb)) = (&a.app, &b.app) {
        let (xa, xb) = (programs(pa, known), programs(pb, known));
        let exact = |p: &AppPattern| !p.0.contains(['*', '?']);
        if exact(pa) && exact(pb) && !xa.is_empty() && !xb.is_empty() && xa.iter().all(|x| !xb.contains(x)) {
            return false;
        }
    }
    if let (Some(x), Some(y)) = (a.protocol, b.protocol) {
        if x != y {
            return false;
        }
    }
    let ports_disjoint = |p: &[nwl_core::rules::PortRange], q: &[nwl_core::rules::PortRange]| {
        !p.is_empty()
            && !q.is_empty()
            && p.iter().all(|r| q.iter().all(|s| r.end < s.start || s.end < r.start))
    };
    if ports_disjoint(&a.remote_ports, &b.remote_ports) || ports_disjoint(&a.local_ports, &b.local_ports) {
        return false;
    }
    if !a.remote.is_empty()
        && !b.remote.is_empty()
        && a.remote
            .iter()
            .all(|x| b.remote.iter().all(|y| !x.contains(&y.network()) && !y.contains(&x.network())))
    {
        return false;
    }
    true
}

pub fn plan(rules: &RuleSet, exhausted: &[RuleId], known_apps: &BTreeSet<AppId>) -> Plan {
    let mut plan = Plan::default();
    let mut allows: Vec<&Rule> = Vec::new();
    for rule in rules.enabled() {
        if rule.matcher.uid.is_some() {
            plan.gap(rule.id, "matching by user isn't supported on Windows");
            continue;
        }
        let targets: Vec<Option<String>> = match &rule.matcher.app {
            Some(p) => {
                let found = programs(p, known_apps);
                if found.is_empty() {
                    plan.gap(
                        rule.id,
                        format!("no program matching \"{}\" has been seen yet; applied once it runs", p.0),
                    );
                    continue;
                }
                found.into_iter().map(Some).collect()
            }
            None => vec![None],
        };
        let blocks = match &rule.action {
            Action::Allow => {
                allows.push(rule);
                continue;
            }
            Action::Block { direction } => Some(*direction),
            Action::Quota { .. } if exhausted.contains(&rule.id) => Some(Direction::Both),
            Action::Quota { .. } => None,
            Action::Limit { download, upload } => {
                if !rule.matcher.local_ports.is_empty() {
                    plan.gap(rule.id, "local ports are ignored for limits on Windows");
                }
                if download.is_some() {
                    plan.gap(
                        rule.id,
                        "download limits aren't supported on Windows yet (they need a packet driver)",
                    );
                }
                if let Some(rate) = upload {
                    if targets.len() > 1 {
                        plan.gap(
                            rule.id,
                            format!(
                                "the upload limit applies to each of its {} programs separately",
                                targets.len()
                            ),
                        );
                    }
                    for (i, t) in targets.iter().enumerate() {
                        let bits = rate.bytes_per_sec().saturating_mul(8);
                        qos(&mut plan, rule, bits, t.as_deref(), i + 1);
                    }
                }
                None
            }
        };
        let Some(direction) = blocks else { continue };
        if let Some(allow) = allows.iter().find(|a| may_overlap(&a.matcher, &rule.matcher, known_apps)) {
            plan.gap(
                rule.id,
                format!(
                    "not enforced: allow rule {} comes first and may match the same traffic, but Windows \
                     Firewall can't make exceptions to a block (it would block that traffic too)",
                    allow.id
                ),
            );
            continue;
        }
        for t in &targets {
            firewall(&mut plan, rule, direction, t.as_deref());
        }
    }
    plan
}

fn firewall(plan: &mut Plan, rule: &Rule, direction: Direction, program: Option<&str>) {
    let m = &rule.matcher;
    let protocols: Vec<Option<&'static str>> = match m.protocol {
        Some(p) => vec![Some(proto(p))],
        // Port filters require a concrete protocol.
        None if !m.remote_ports.is_empty() || !m.local_ports.is_empty() => vec![Some("TCP"), Some("UDP")],
        None => vec![None],
    };
    let dirs = [("Outbound", direction.includes_out()), ("Inbound", direction.includes_in())];
    for (dir, on) in dirs {
        if !on {
            continue;
        }
        for protocol in &protocols {
            plan.firewall.push(FirewallRule {
                rule: rule.id,
                name: display_name(rule),
                direction: dir,
                program: program.map(String::from),
                remote: m.remote.iter().map(|n| n.to_string()).collect(),
                protocol: *protocol,
                remote_ports: m.remote_ports.iter().map(|r| r.to_string()).collect(),
                local_ports: m.local_ports.iter().map(|r| r.to_string()).collect(),
            });
        }
    }
}

fn proto(p: Protocol) -> &'static str {
    match p {
        Protocol::Tcp => "TCP",
        Protocol::Udp => "UDP",
    }
}

fn qos(plan: &mut Plan, rule: &Rule, bits_per_sec: u64, program: Option<&str>, n: usize) {
    let m: &Matcher = &rule.matcher;
    if program.is_none() && m.remote.is_empty() && m.remote_ports.is_empty() {
        plan.gap(rule.id, "a global upload limit isn't supported on Windows; scope it to an app or network");
        return;
    }
    if m.remote.len() > 1 || m.remote_ports.len() > 1 {
        plan.gap(rule.id, "Windows QoS policies take one network and one port range; only the first is used");
    }
    plan.qos.push(QosPolicy {
        rule: rule.id,
        // QoS policy names may not hold any of `\()/#*[]` (a rule name could
        // hold a path): letters, digits and spaces only.
        name: format!("rule {} part {n}", rule.id),
        bits_per_sec,
        program: program.map(String::from),
        remote: m.remote.first().map(|n| n.to_string()),
        protocol: m.protocol.map(proto),
        ports: m.remote_ports.first().map(|r| (r.start, r.end)),
    });
}

fn display_name(rule: &Rule) -> String {
    // Control characters have no place in a firewall rule name.
    let name: String = rule.name.chars().filter(|c| !c.is_control()).take(120).collect();
    if name.is_empty() {
        format!("rule {}", rule.id)
    } else {
        format!("rule {}: {name}", rule.id)
    }
}

/// Standard base64 (no external crate needed for this one use).
pub fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The script, for `powershell.exe -EncodedCommand` (see [`encoded_command`]).
/// Reads `{"generation": "...", "firewall": [...], "qos": [...]}` as base64
/// UTF-8 JSON from standard input. ASCII only; contains no data.
pub const APPLY_SCRIPT: &str = r#"$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$group = 'NattoWokLimiter'
$d = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadToEnd().Trim())) | ConvertFrom-Json
$prefix = "$group $($d.generation) "
# Windows keeps QoS policy names in lower case, so names are compared
# ignoring case.
function Has-Prefix([string]$name, [string]$p) { $name.StartsWith($p, [StringComparison]::OrdinalIgnoreCase) }
function Remove-Generation([scriptblock]$keep) {
  Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue |
    Where-Object { -not (& $keep $_.DisplayName) } | Remove-NetFirewallRule -ErrorAction SilentlyContinue
  Get-NetQosPolicy -PolicyStore ActiveStore -ErrorAction SilentlyContinue |
    Where-Object { (Has-Prefix $_.Name "$group ") -and -not (& $keep $_.Name) } |
    Remove-NetQosPolicy -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue
}
try {
  foreach ($r in @($d.firewall)) {
    $p = @{ Group = $group; DisplayName = $prefix + $r.name; Direction = $r.direction; Action = 'Block' }
    if ($r.program) { $p.Program = [string]$r.program }
    if ($r.remote) { $p.RemoteAddress = [string[]]$r.remote }
    if ($r.protocol) { $p.Protocol = [string]$r.protocol }
    if ($r.remote_ports) { $p.RemotePort = [string[]]$r.remote_ports }
    if ($r.local_ports) { $p.LocalPort = [string[]]$r.local_ports }
    New-NetFirewallRule @p | Out-Null
  }
  foreach ($q in @($d.qos)) {
    $p = @{ Name = $prefix + $q.name; PolicyStore = 'ActiveStore'; ThrottleRateActionBitsPerSecond = [uint64]$q.bits; Confirm = $false }
    if ($q.program) { $p.AppPathNameMatchCondition = [string]$q.program }
    if ($q.remote) { $p.IPDstPrefixMatchCondition = [string]$q.remote }
    if ($q.protocol) { $p.IPProtocolMatchCondition = [string]$q.protocol }
    if ($null -ne $q.port_start) { $p.IPDstPortStartMatchCondition = [uint16]$q.port_start; $p.IPDstPortEndMatchCondition = [uint16]$q.port_end }
    New-NetQosPolicy @p | Out-Null
  }
  $fw = @(Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | Where-Object { Has-Prefix $_.DisplayName $prefix }).Count
  $qs = @(Get-NetQosPolicy -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object { Has-Prefix $_.Name $prefix }).Count
  if ($fw -ne @($d.firewall).Count -or $qs -ne @($d.qos).Count) {
    $active = @(Get-NetQosPolicy -PolicyStore ActiveStore -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }) -join '; '
    throw "installed $fw of $(@($d.firewall).Count) firewall rules and $qs of $(@($d.qos).Count) QoS policies (active QoS policies: $active)"
  }
} catch {
  # Undo this generation; the previous one stays in force.
  Remove-Generation { param($n) -not (Has-Prefix $n $prefix) }
  [Console]::Error.WriteLine("$($_.Exception.Message)")
  exit 1
}
# The new generation is complete: remove the older ones.
Remove-Generation { param($n) Has-Prefix $n $prefix }
"#;

/// Removes everything NattoWokLimiter installed (no input).
pub const CLEAR_SCRIPT: &str = r#"$group = 'NattoWokLimiter'
Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | Remove-NetFirewallRule
Get-NetQosPolicy -PolicyStore ActiveStore -ErrorAction SilentlyContinue |
  Where-Object { $_.Name.StartsWith("$group ", [StringComparison]::OrdinalIgnoreCase) } | Remove-NetQosPolicy -PolicyStore ActiveStore -Confirm:$false
"#;

/// A script as `-EncodedCommand` wants it: base64 of UTF-16LE.
pub fn encoded_command(script: &str) -> String {
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64(&bytes)
}

/// The standard input for [`APPLY_SCRIPT`]: base64 of the JSON plan with its
/// generation.
pub fn apply_input(plan: &Plan, generation: &str) -> String {
    let mut payload = plan.payload();
    payload["generation"] = json!(generation);
    base64(payload.to_string().as_bytes())
}

/// What the Windows monitor does (IP Helper, TCP EStats).
/// `udp_trace`: whether the kernel network ETW trace is running.
pub fn monitor_capabilities(udp_trace: bool) -> Vec<crate::Capability> {
    use crate::{Capability as C, Support::*};
    vec![
        C::new("sockets", Yes, "IP Helper TCP and UDP tables, IPv4 and IPv6", "CI"),
        C::new("tcp_bytes", Partial, "TCP EStats: needs Administrator; connections seen after start", ""),
        if udp_trace {
            C::new(
                "udp_bytes",
                Partial,
                "ETW kernel network trace: UDP payload bytes per process and port (no headers)",
                "Windows CI test",
            )
        } else {
            C::new("udp_bytes", No, "the ETW kernel network trace needs Administrator", "")
        },
        if udp_trace {
            C::new(
                "short_lived",
                Partial,
                "UDP sockets yes (ETW); TCP only if open at a sample",
                "Windows CI test",
            )
        } else {
            C::new("short_lived", No, "connections are only seen at samples", "")
        },
        C::new("interface_totals", Yes, "GetIfTable2", ""),
        C::new("close_connections", Partial, "IPv4 TCP only", ""),
    ]
}

/// What the Windows enforcer does (Windows Firewall, QoS policies).
pub fn enforcer_capabilities() -> Vec<crate::Capability> {
    use crate::{Capability as C, Support::*};
    vec![
        C::new(
            "block_app",
            Partial,
            "Windows Firewall program rules, for programs seen running or given as a full path",
            "CI (rules installed and read back)",
        ),
        C::new("block_remote", Yes, "Windows Firewall", ""),
        C::new("block_user", No, "not expressible in Windows Firewall rules here", ""),
        C::new(
            "allow_before_block",
            No,
            "Windows Firewall applies blocks first: such blocks are not installed and reported",
            "",
        ),
        C::new("limit_download", No, "needs a packet driver", ""),
        C::new(
            "limit_upload",
            Partial,
            "QoS throttle per program (a rule matching N programs allows N times the rate)",
            "CI (policy installed and read back)",
        ),
        C::new("limit_global", No, "needs a packet driver", ""),
        C::new("quota", Yes, "a used-up quota becomes a block", ""),
        C::new("domain_rules", Partial, "addresses from lookups only", ""),
        C::new("essential_traffic", No, "rules only cover what they name", ""),
        C::new("tamper_repair", No, "outside changes aren't detected", ""),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(json: &str) -> RuleSet {
        RuleSet::new(serde_json::from_str(json).unwrap()).unwrap()
    }

    fn apps(list: &[&str]) -> BTreeSet<AppId> {
        list.iter().map(|s| AppId(s.to_string())).collect()
    }

    #[test]
    fn blocks_and_upload_limits() {
        let set = rules(
            r#"[
            {"id":1,"name":"no steam","match":{"app":"steam.exe","remote_ports":[443]},"action":{"type":"block","direction":"out"}},
            {"id":2,"match":{"app":"Dropbox.exe"},"action":{"type":"limit","upload":"1MB/s","download":"5MB/s"}}
        ]"#,
        );
        let known = apps(&[
            r"C:\Program Files (x86)\Steam\steam.exe",
            r"C:\Users\o'neil\Dropbox\Dropbox.exe",
            "System",
        ]);
        let p = plan(&set, &[], &known);
        assert_eq!(p.firewall.len(), 2);
        assert_eq!(p.firewall[0].name, "rule 1: no steam");
        assert!(p.qos.iter().all(|q| q.name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b' ')));
        assert_eq!(p.firewall[0].direction, "Outbound");
        assert_eq!(p.firewall[0].program.as_deref(), Some(r"C:\Program Files (x86)\Steam\steam.exe"));
        assert_eq!((p.firewall[0].protocol, p.firewall[1].protocol), (Some("TCP"), Some("UDP")));
        assert_eq!(p.firewall[0].remote_ports, ["443"]);
        assert_eq!(p.qos.len(), 1);
        assert_eq!(p.qos[0].bits_per_sec, 8_000_000);
        assert_eq!(p.qos[0].program.as_deref(), Some(r"C:\Users\o'neil\Dropbox\Dropbox.exe"));
        assert_eq!(p.gaps.len(), 1, "{:?}", p.gaps);
        assert!(p.gaps[0].reason.contains("download limits"));
    }

    #[test]
    fn exhausted_quota_blocks_both_directions() {
        let set = rules(
            r#"[{"id":5,"match":{"app":"C:\\Games\\game.exe"},"action":{"type":"quota","limit":"1GB","period":"day"}}]"#,
        );
        assert!(plan(&set, &[], &BTreeSet::new()).firewall.is_empty());
        let p = plan(&set, &[5], &BTreeSet::new());
        let dirs: Vec<&str> = p.firewall.iter().map(|f| f.direction).collect();
        assert_eq!(dirs, ["Outbound", "Inbound"]);
        assert_eq!(p.firewall[0].program.as_deref(), Some(r"C:\Games\game.exe"));
    }

    #[test]
    fn allow_before_block_is_reported_not_broadened() {
        let set = rules(
            r#"[{"id":1,"match":{"remote":["10.0.0.0/8"]},"action":{"type":"allow"}},
                {"id":2,"action":{"type":"block"}},
                {"id":3,"match":{"remote":["192.168.0.0/16"]},"action":{"type":"block"}},
                {"id":4,"action":{"type":"limit","upload":"1MB/s"}}]"#,
        );
        let p = plan(&set, &[], &BTreeSet::new());
        // Rule 2 (block everything) would also block 10/8: not installed.
        assert!(p.firewall.iter().all(|f| f.rule != 2));
        assert!(p.gaps.iter().any(|g| g.rule == 2 && g.reason.contains("allow rule 1")));
        // Rule 3 can't overlap 10/8: installed.
        assert!(p.firewall.iter().any(|f| f.rule == 3));
        // A global upload limit is reported.
        assert!(p.gaps.iter().any(|g| g.rule == 4));
    }

    #[test]
    fn a_limit_on_several_programs_says_each_gets_the_rate() {
        let set = rules(r#"[{"id":1,"match":{"app":"*steam*"},"action":{"type":"limit","upload":"1MB/s"}}]"#);
        let known: BTreeSet<AppId> = [r"C:\Steam\steam.exe", r"C:\Steam\steamwebhelper.exe"]
            .iter()
            .map(|p| AppId(p.to_string()))
            .collect();
        let p = plan(&set, &[], &known);
        assert_eq!(p.qos.len(), 2, "one policy per program");
        assert!(p.gaps.iter().any(|g| g.rule == 1 && g.reason.contains("each of its 2 programs separately")));
    }

    #[test]
    fn unseen_programs_are_reported() {
        let set = rules(r#"[{"id":1,"match":{"app":"steam.exe"},"action":{"type":"block"}}]"#);
        let p = plan(&set, &[], &BTreeSet::new());
        assert!(p.firewall.is_empty());
        assert!(p.gaps[0].reason.contains("hasn't") || p.gaps[0].reason.contains("seen yet"));
    }

    #[test]
    fn data_never_reaches_script_code() {
        // Every quote PowerShell knows, `$(...)`, backticks, newlines and
        // non-ASCII text in the name and the program path.
        let evil = "x\u{2019}; Start-Process calc; \u{2018}' \" `$(calc) \u{201B}\nZ\u{00E9}";
        let set = rules(&format!(
            r#"[{{"id":1,"name":{name},"match":{{"app":{app}}},"action":{{"type":"block","direction":"out"}}}}]"#,
            name = serde_json::to_string(evil).unwrap(),
            app = serde_json::to_string(&format!(r"C:\Users\{evil}\a.exe")).unwrap(),
        ));
        let p = plan(&set, &[], &BTreeSet::new());
        assert_eq!(p.firewall.len(), 1);
        let input = apply_input(&p, "g1");
        assert!(input.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b)), "{input}");
        assert!(APPLY_SCRIPT.is_ascii() && CLEAR_SCRIPT.is_ascii());
        // Windows lower-cases QoS policy names, so a case-sensitive match
        // never finds them (and failed generations were left behind).
        for line in APPLY_SCRIPT.lines().chain(CLEAR_SCRIPT.lines()).filter(|l| l.contains("StartsWith(")) {
            assert!(line.contains("OrdinalIgnoreCase"), "case-sensitive name match: {line}");
        }
        // The JSON carries the exact strings (control characters dropped
        // from the name only).
        let payload = p.payload();
        assert_eq!(payload["firewall"][0]["program"], format!(r"C:\Users\{evil}\a.exe"));
        assert!(payload["firewall"][0]["name"].as_str().unwrap().contains("Start-Process calc"));
        assert!(!payload["firewall"][0]["name"].as_str().unwrap().contains('\n'));
    }

    #[test]
    fn base64_matches_the_standard() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        // UTF-16LE of "a" for -EncodedCommand.
        assert_eq!(encoded_command("a"), "YQA=");
    }
}
