//! Translates a [`RuleSet`] into Windows Filtering Platform (WFP) filters and
//! QoS policies. Pure and platform-independent, so it is unit tested
//! everywhere; `windows/wfp.rs` and `windows::WindowsEnforcer` install it.
//!
//! Mapping and its limits (reported per rule, never silently changed):
//!
//! * Allow and block rules and used-up quotas → filters in a sublayer of our
//!   own, at the layers where Windows authorizes connections (ALE connect and
//!   receive/accept, IPv4 and IPv6). The first filter that matches decides,
//!   as the rules read. An allow rule makes an exception to *our* blocks; it
//!   doesn't open what Windows Firewall blocks.
//! * `limit` → the packet driver when it is there (both directions, one rate
//!   per rule, see [`crate::shaper`]). Without it: uploads become a QoS
//!   throttle policy per program, downloads are reported as not enforced.
//! * App patterns resolve to the executables seen so far (and full paths
//!   without wildcards directly). A rule with no program yet is reported.
//!
//! QoS policies are installed by PowerShell. **No data is ever part of script
//! code**: the plan is JSON; the script is a fixed ASCII program that
//! receives the JSON base64-encoded on standard input and passes every value
//! as a parameter. Program paths (which can contain any character, including
//! the four kinds of quote marks PowerShell accepts) therefore can't change
//! what the script does, and non-ASCII paths arrive intact whatever the
//! console code page.
//!
//! **Updates are staged.** WFP filters are replaced in one transaction. Each
//! QoS apply installs a new *generation* next to the old one, checks that
//! every policy exists, and only then removes the old generation. If anything
//! fails, the new generation is removed and the old one stays in force. Only
//! filters of our own WFP provider and QoS policies named
//! `NattoWokLimiter …` are touched (and firewall rules in the group
//! `NattoWokLimiter`, which earlier versions used).

use ipnet::IpNet;
use nwl_core::model::{AppId, Direction, Protocol};
use nwl_core::rules::{Action, AppPattern, Matcher, PortRange, Rule, RuleId, RuleSet};
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// QoS policy name prefix owned by NattoWokLimiter (and the firewall rule
/// group of earlier versions).
pub const GROUP: &str = "NattoWokLimiter";

/// The kernel's own process, by the name WFP knows it by.
const KERNEL: &str = "System";

/// Programs (or ports, or networks) in one filter. Windows matches any of
/// the values given for one condition; more than this many go into further
/// filters.
const PER_FILTER: usize = 64;

/// Beyond this many known programs, unknown ones are no longer held before
/// their first packet (each known program is part of a filter).
pub const MAX_HOLD_PROGRAMS: usize = 10_000;

/// What a filter does about loopback traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Loopback {
    /// The filter doesn't match loopback traffic.
    Except,
    /// The filter matches it like other traffic.
    Included,
    /// The filter matches nothing else.
    Only,
}

/// One WFP filter. Filters are evaluated in the order of the list; the first
/// that matches decides. Empty lists match everything.
#[derive(Debug, Clone, PartialEq)]
pub struct Filter {
    /// The rule it stands for; `None` for the built-in ones.
    pub rule: Option<RuleId>,
    pub name: String,
    pub permit: bool,
    /// Connections this computer opens (or datagrams it sends first), or
    /// ones it accepts.
    pub outbound: bool,
    pub v6: bool,
    pub programs: Vec<String>,
    /// IP protocol numbers.
    pub protocols: Vec<u8>,
    pub remote: Vec<IpNet>,
    pub remote_ports: Vec<PortRange>,
    /// For ICMP, the message types.
    pub local_ports: Vec<PortRange>,
    pub loopback: Loopback,
    /// Only programs of someone signed in, not services.
    pub signed_in_only: bool,
    /// Holds a program nobody has decided about; what it stops is reported
    /// (see [`Hold`]).
    pub hold: bool,
}

/// Hold programs that aren't known until the user answers.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Hold {
    /// Allowed besides the known ones (allowed for a while, say).
    pub allowed: Vec<AppId>,
    /// Services and other system programs too.
    pub system_too: bool,
}

/// What the plan depends on besides the rules.
#[derive(Debug, Clone, Default)]
pub struct Options {
    pub include_loopback: bool,
    /// The daemon's own port, never blocked on loopback.
    pub api_port: Option<u16>,
    /// Limits are done by the packet driver, not by QoS policies.
    pub packet_driver: bool,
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
    pub filters: Vec<Filter>,
    /// The filters that hold new programs; they come after `filters`.
    pub hold: Vec<Filter>,
    pub qos: Vec<QosPolicy>,
    /// Rules, or parts of rules, Windows doesn't enforce.
    pub gaps: Vec<Gap>,
}

impl Plan {
    fn gap(&mut self, rule: RuleId, reason: impl Into<String>) {
        self.gaps.push(Gap { rule, reason: reason.into() });
    }

    /// The data the QoS script installs (without the generation), as JSON.
    pub fn payload(&self) -> Value {
        json!({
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
        .filter(|a| pattern.matches_app(a) && names_a_program(a))
        .map(|a| a.0.clone())
        .collect();
    if out.is_empty() && pattern.is_path() && !pattern.0.contains(['*', '?']) {
        out.push(pattern.0.clone());
    }
    out
}

/// Whether an app is something WFP can match: a program file, or the kernel.
/// (Others are processes whose file couldn't be read.)
fn names_a_program(app: &AppId) -> bool {
    app.0.contains(['\\', '/']) || app.0 == KERNEL
}

/// The devices as paths a person or program can use.
const GLOBAL_ROOT: &str = r"\\?\GLOBALROOT";
const SHARES: &str = r"\device\mup\";

/// A path for a file WFP names by its device (`\device\…`, lower case)
/// that isn't on a drive with a letter: on a share, `\\server\share\…`.
pub fn device_path(name: &str) -> Option<String> {
    let lower = name.to_lowercase();
    if let Some(share) = lower.strip_prefix(SHARES) {
        return Some(format!(r"\\{share}"));
    }
    lower.starts_with(r"\device\").then(|| format!("{GLOBAL_ROOT}{name}"))
}

/// The reverse of [`device_path`]: how WFP names such a file.
pub fn device_name(path: &str) -> Option<String> {
    if let Some(name) = path.strip_prefix(GLOBAL_ROOT) {
        return Some(name.to_lowercase());
    }
    let share = path.strip_prefix(r"\\").filter(|s| !s.starts_with(['?', '.']))?;
    Some(format!("{SHARES}{}", share.to_lowercase()))
}

/// Traffic a computer needs to stay on the network, whatever the rules say:
/// address assignment (DHCP), IPv6 neighbour discovery and multicast
/// listeners, and the ICMP errors that report unreachable hosts and packet
/// sizes. Also the daemon's own port on loopback.
fn essential(options: &Options) -> Vec<Filter> {
    const UDP: u8 = 17;
    const ICMP: u8 = 1;
    const ICMPV6: u8 = 58;
    let port = |p: u16| vec![PortRange { start: p, end: p }];
    let types = |list: &[(u16, u16)]| list.iter().map(|&(start, end)| PortRange { start, end }).collect();
    let mut out = Vec::new();
    let mut add = |name: &str, v6, protocol, local: Vec<PortRange>, remote: Vec<PortRange>| {
        for outbound in [true, false] {
            out.push(Filter {
                rule: None,
                name: format!("essential: {name}"),
                permit: true,
                outbound,
                v6,
                programs: vec![],
                protocols: vec![protocol],
                remote: vec![],
                remote_ports: remote.clone(),
                local_ports: local.clone(),
                loopback: Loopback::Included,
                signed_in_only: false,
                hold: false,
            });
        }
    };
    add("DHCP", false, UDP, port(68), port(67));
    add("DHCPv6", true, UDP, port(546), port(547));
    add("ICMP errors", false, ICMP, types(&[(3, 3), (11, 12)]), vec![]);
    add("ICMPv6 errors and neighbours", true, ICMPV6, types(&[(1, 4), (130, 137), (143, 143)]), vec![]);
    if let (true, Some(api)) = (options.include_loopback, options.api_port) {
        for v6 in [false, true] {
            for outbound in [true, false] {
                let (local, remote) = if outbound { (vec![], port(api)) } else { (port(api), vec![]) };
                out.push(Filter {
                    rule: None,
                    name: "essential: the dashboard".into(),
                    permit: true,
                    outbound,
                    v6,
                    programs: vec![],
                    protocols: vec![6],
                    remote: vec![],
                    remote_ports: remote,
                    local_ports: local,
                    loopback: Loopback::Only,
                    signed_in_only: false,
                    hold: false,
                });
            }
        }
    }
    out
}

pub fn plan(rules: &RuleSet, exhausted: &[RuleId], known_apps: &BTreeSet<AppId>, options: &Options) -> Plan {
    let mut plan = Plan::default();
    // Used-up quotas come before the allow and block rules, as in
    // `RuleSet::decide`.
    let mut quotas = Vec::new();
    let mut access = Vec::new();
    for rule in rules.enabled() {
        if rule.matcher.uid.is_some() {
            plan.gap(rule.id, "matching by user isn't supported on Windows");
            continue;
        }
        let programs = match &rule.matcher.app {
            Some(p) => {
                let found = programs(p, known_apps);
                if found.is_empty() {
                    plan.gap(
                        rule.id,
                        format!("no program matching \"{}\" has been seen yet; applied once it runs", p.0),
                    );
                    continue;
                }
                found
            }
            None => vec![],
        };
        match &rule.action {
            Action::Allow => {
                access.extend(filters(rule, true, Direction::Both, &programs, options));
            }
            Action::Block { direction } => {
                access.extend(filters(rule, false, *direction, &programs, options));
            }
            Action::Quota { .. } if exhausted.contains(&rule.id) => {
                quotas.extend(filters(rule, false, Direction::Both, &programs, options));
            }
            Action::Quota { .. } => {}
            Action::Limit { .. } if options.packet_driver => {}
            Action::Limit { download, upload } => {
                if !rule.matcher.local_ports.is_empty() {
                    plan.gap(rule.id, "local ports are ignored for limits without the packet driver");
                }
                if download.is_some() {
                    plan.gap(rule.id, "download limits need the packet driver, which isn't running");
                }
                let Some(rate) = upload else { continue };
                if programs.len() > 1 {
                    plan.gap(
                        rule.id,
                        format!(
                            "the upload limit applies to each of its {} programs separately (without the \
                             packet driver)",
                            programs.len()
                        ),
                    );
                }
                let bits = rate.bytes_per_sec().saturating_mul(8);
                if programs.is_empty() {
                    qos(&mut plan, rule, bits, None, 1);
                }
                for (i, program) in programs.iter().enumerate() {
                    qos(&mut plan, rule, bits, Some(program), i + 1);
                }
            }
        }
    }
    // With nothing blocked there is nothing to make exceptions to.
    if quotas.iter().chain(&access).any(|f| !f.permit) {
        plan.filters = essential(options);
        plan.filters.extend(quotas);
        plan.filters.extend(access);
    }
    plan
}

/// Adds the filters that hold programs not in `known`, after the rules'.
pub fn add_hold(plan: &mut Plan, hold: &Hold, known: &BTreeSet<AppId>, options: &Options) {
    plan.hold = hold_filters(hold, known, options);
    if plan.filters.is_empty() && !plan.hold.is_empty() {
        plan.filters = essential(options);
    }
}

/// The filters for a rule: per direction, address family and batch of
/// programs.
fn filters(
    rule: &Rule,
    permit: bool,
    direction: Direction,
    programs: &[String],
    options: &Options,
) -> Vec<Filter> {
    let m = &rule.matcher;
    let mut out = Vec::new();
    let protocols = match m.protocol {
        Some(p) => vec![number(p)],
        // Ports mean something for TCP and UDP only (for ICMP Windows puts
        // the message type there).
        None if !m.remote_ports.is_empty() || !m.local_ports.is_empty() => vec![6, 17],
        None => vec![],
    };
    for (outbound, on) in [(true, direction.includes_out()), (false, direction.includes_in())] {
        for v6 in [false, true] {
            let remote: Vec<IpNet> = m.remote.iter().filter(|n| n.addr().is_ipv6() == v6).copied().collect();
            if !on || (remote.is_empty() && !m.remote.is_empty()) {
                continue;
            }
            for programs in batches(programs) {
                for remote in batches(&remote) {
                    out.push(Filter {
                        rule: Some(rule.id),
                        name: display_name(rule),
                        permit,
                        outbound,
                        v6,
                        programs: programs.clone(),
                        protocols: protocols.clone(),
                        remote,
                        remote_ports: m.remote_ports.clone(),
                        local_ports: m.local_ports.clone(),
                        loopback: if options.include_loopback {
                            Loopback::Included
                        } else {
                            Loopback::Except
                        },
                        signed_in_only: false,
                        hold: false,
                    });
                }
            }
        }
    }
    out
}

/// `list` in parts of at most [`PER_FILTER`]; one empty part if it is empty
/// (which matches everything).
fn batches<T: Clone>(list: &[T]) -> Vec<Vec<T>> {
    if list.is_empty() {
        return vec![vec![]];
    }
    list.chunks(PER_FILTER).map(<[T]>::to_vec).collect()
}

/// Lets the known programs through and stops every other one.
fn hold_filters(hold: &Hold, known: &BTreeSet<AppId>, options: &Options) -> Vec<Filter> {
    let allowed: BTreeSet<&AppId> =
        known.iter().chain(&hold.allowed).filter(|a| names_a_program(a)).collect();
    if allowed.len() > MAX_HOLD_PROGRAMS {
        return vec![];
    }
    let allowed: Vec<String> = allowed.into_iter().map(|a| a.0.clone()).collect();
    let mut out = Vec::new();
    for outbound in [true, false] {
        for v6 in [false, true] {
            let filter = |name: &str, permit, programs| Filter {
                rule: None,
                name: name.into(),
                permit,
                outbound,
                v6,
                programs,
                protocols: vec![],
                remote: vec![],
                remote_ports: vec![],
                local_ports: vec![],
                loopback: if options.include_loopback { Loopback::Included } else { Loopback::Except },
                signed_in_only: !permit && !hold.system_too,
                hold: !permit,
            };
            if !allowed.is_empty() {
                out.extend(batches(&allowed).into_iter().map(|p| filter("known programs", true, p)));
            }
            out.push(filter("new programs wait for an answer", false, vec![]));
        }
    }
    out
}

fn number(p: Protocol) -> u8 {
    match p {
        Protocol::Tcp => 6,
        Protocol::Udp => 17,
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
        plan.gap(rule.id, "a global upload limit needs the packet driver, which isn't running; scope it to an app or network");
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
    // Control characters have no place in a filter name.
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
/// Reads `{"generation": "...", "qos": [...]}` as base64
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
  Get-NetQosPolicy -PolicyStore ActiveStore -ErrorAction SilentlyContinue |
    Where-Object { (Has-Prefix $_.Name "$group ") -and -not (& $keep $_.Name) } |
    Remove-NetQosPolicy -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue
}
try {
  foreach ($q in @($d.qos)) {
    $p = @{ Name = $prefix + $q.name; PolicyStore = 'ActiveStore'; ThrottleRateActionBitsPerSecond = [uint64]$q.bits; Confirm = $false }
    if ($q.program) { $p.AppPathNameMatchCondition = [string]$q.program }
    if ($q.remote) { $p.IPDstPrefixMatchCondition = [string]$q.remote }
    if ($q.protocol) { $p.IPProtocolMatchCondition = [string]$q.protocol }
    if ($null -ne $q.port_start) { $p.IPDstPortStartMatchCondition = [uint16]$q.port_start; $p.IPDstPortEndMatchCondition = [uint16]$q.port_end }
    New-NetQosPolicy @p | Out-Null
  }
  $qs = @(Get-NetQosPolicy -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object { Has-Prefix $_.Name $prefix }).Count
  if ($qs -ne @($d.qos).Count) {
    $active = @(Get-NetQosPolicy -PolicyStore ActiveStore -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }) -join '; '
    throw "installed $qs of $(@($d.qos).Count) QoS policies (active QoS policies: $active)"
  }
} catch {
  # Undo this generation; the previous one stays in force.
  Remove-Generation { param($n) -not (Has-Prefix $n $prefix) }
  [Console]::Error.WriteLine("$($_.Exception.Message)")
  exit 1
}
# The new generation is complete: remove the older ones.
Remove-Generation { param($n) Has-Prefix $n $prefix }
# Firewall rules of versions before the WFP filters.
Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
"#;

/// Removes the QoS policies (and firewall rules of earlier versions).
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
        if udp_trace {
            C::new("tcp_bytes", Yes, "TCP EStats and the ETW kernel network trace", "Windows CI test")
        } else {
            C::new("tcp_bytes", Partial, "TCP EStats: needs Administrator; connections seen after start", "")
        },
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
            C::new("short_lived", Yes, "ETW kernel network trace", "Windows CI test")
        } else {
            C::new("short_lived", No, "connections are only seen at samples", "")
        },
        C::new("interface_totals", Yes, "GetIfTable2", ""),
        C::new(
            "close_connections",
            Partial,
            "IPv4 TCP; a block also stops open IPv6 and UDP connections",
            "Windows CI test",
        ),
    ]
}

/// The file of a driver from its entry in Windows' list of services, which
/// may name it as the kernel does, or from the Windows folder on.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn driver_file(entry: &str, windows: &str) -> String {
    let path = entry.trim().trim_matches('"');
    let path = path.strip_prefix(r"\??\").or_else(|| path.strip_prefix(r"\\?\")).unwrap_or(path);
    let lower = path.to_ascii_lowercase();
    for prefix in [r"\systemroot\", r"%systemroot%\"] {
        if lower.starts_with(prefix) {
            return format!(r"{windows}\{}", &path[prefix.len()..]);
        }
    }
    let absolute = path.starts_with('\\') || path.as_bytes().get(1) == Some(&b':');
    if absolute {
        path.to_string()
    } else {
        format!(r"{windows}\{path}")
    }
}

/// What the Windows enforcer does. `packet_driver`: whether WinDivert is
/// there for limits.
pub fn enforcer_capabilities(packet_driver: bool) -> Vec<crate::Capability> {
    use crate::{Capability as C, Support::*};
    const DRIVER: &str = "needs the optional packet driver (WinDivert), which isn't running";
    vec![
        C::new(
            "block_app",
            Yes,
            "Windows Filtering Platform, by program file; one never seen yet once it runs (or by full path)",
            "Windows CI test",
        ),
        C::new("block_remote", Yes, "Windows Filtering Platform", "Windows CI test"),
        C::new("block_user", No, "rules name users by Unix number, which Windows doesn't have", ""),
        C::new(
            "allow_before_block",
            Yes,
            "first match wins; an allow rule doesn't open what Windows Firewall itself blocks",
            "Windows CI test",
        ),
        if packet_driver {
            C::new("limit_download", Yes, "queued by the packet driver (WinDivert)", "Windows CI test")
        } else {
            C::new("limit_download", No, DRIVER, "")
        },
        if packet_driver {
            C::new("limit_upload", Yes, "queued by the packet driver (WinDivert)", "Windows CI test")
        } else {
            C::new(
                "limit_upload",
                Partial,
                "QoS throttle per program (a rule matching N programs allows N times the rate)",
                "CI (policy installed and read back)",
            )
        },
        if packet_driver {
            C::new("limit_global", Yes, "queued by the packet driver (WinDivert)", "Windows CI test")
        } else {
            C::new("limit_global", No, DRIVER, "")
        },
        C::new("quota", Yes, "a used-up quota becomes a block", ""),
        C::new(
            "domain_rules",
            Partial,
            "addresses from Windows' DNS client; names looked up another way (encrypted DNS inside a browser) \
             aren't seen; allow rules apply once the service has looked the name up itself, so the first \
             connection may still be blocked",
            "Windows CI test",
        ),
        C::new(
            "essential_traffic",
            Yes,
            "DHCP, DHCPv6, neighbour discovery, MLD, ICMP errors; the API on loopback",
            "",
        ),
        C::new("ask_first_packet", Yes, "programs nobody decided about are blocked until answered", "Windows CI test"),
        C::new("tamper_repair", Yes, "filters checked every 10 s and put back", "Windows CI test"),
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
    fn driver_files() {
        let w = r"C:\Windows";
        for (entry, file) in [
            (r"\??\C:\Program Files\Some App\WinDivert64.sys", r"C:\Program Files\Some App\WinDivert64.sys"),
            (r"C:\a\WinDivert64.sys", r"C:\a\WinDivert64.sys"),
            (r#""D:\a b\WinDivert64.sys""#, r"D:\a b\WinDivert64.sys"),
            (r"\SystemRoot\System32\drivers\WinDivert.sys", r"C:\Windows\System32\drivers\WinDivert.sys"),
            (r"system32\drivers\WinDivert.sys", r"C:\Windows\system32\drivers\WinDivert.sys"),
        ] {
            assert_eq!(driver_file(entry, w), file);
        }
    }

    /// The plan without the built-in filters, without the packet driver.
    fn plan(set: &RuleSet, exhausted: &[RuleId], known: &BTreeSet<AppId>) -> Plan {
        super::plan(set, exhausted, known, &Options::default())
    }

    fn of_rule(p: &Plan, id: RuleId) -> Vec<&Filter> {
        p.filters.iter().filter(|f| f.rule == Some(id)).collect()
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
        let steam = of_rule(&p, 1);
        assert_eq!(steam.len(), 2, "IPv4 and IPv6");
        for f in &steam {
            assert_eq!(f.name, "rule 1: no steam");
            assert!(f.outbound && !f.permit);
            assert_eq!(f.programs, [r"C:\Program Files (x86)\Steam\steam.exe"]);
            assert_eq!(f.protocols, [6, 17], "ports mean TCP or UDP");
            assert_eq!(f.remote_ports, [PortRange { start: 443, end: 443 }]);
            assert_eq!(f.loopback, Loopback::Except);
        }
        assert_eq!(p.qos.len(), 1);
        assert!(p.qos.iter().all(|q| q.name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b' ')));
        assert_eq!(p.qos[0].bits_per_sec, 8_000_000);
        assert_eq!(p.qos[0].program.as_deref(), Some(r"C:\Users\o'neil\Dropbox\Dropbox.exe"));
        assert_eq!(p.gaps.len(), 1, "{:?}", p.gaps);
        assert!(p.gaps[0].reason.contains("packet driver"));

        // The packet driver does limits whole: nothing is missing.
        let with_driver = Options { packet_driver: true, ..Default::default() };
        let p = super::plan(&set, &[], &known, &with_driver);
        assert_eq!((p.qos.len(), p.gaps.len()), (0, 0));
    }

    #[test]
    fn exhausted_quota_blocks_both_directions() {
        let set = rules(
            r#"[{"id":1,"action":{"type":"allow"}},
                {"id":5,"match":{"app":"C:\\Games\\game.exe"},"action":{"type":"quota","limit":"1GB","period":"day"}}]"#,
        );
        assert!(plan(&set, &[], &BTreeSet::new()).filters.is_empty(), "nothing blocked, nothing installed");
        let p = plan(&set, &[5], &BTreeSet::new());
        let quota = of_rule(&p, 5);
        assert_eq!(quota.len(), 4);
        assert!(quota.iter().all(|f| f.programs == [r"C:\Games\game.exe"] && !f.permit));
        let first = |id| p.filters.iter().position(|f| f.rule == Some(id)).unwrap();
        assert!(first(5) < first(1), "a used-up quota comes before allow rules");
    }

    /// Whether a filter matches, as WFP decides it: every condition holds,
    /// any value of a condition.
    fn matches(f: &Filter, outbound: bool, exe: &str, conn: &nwl_core::model::Connection) -> bool {
        let remote = conn.key.remote.unwrap();
        let any = |ports: &[PortRange], port| ports.is_empty() || ports.iter().any(|r| r.contains(port));
        f.outbound == outbound
            && f.v6 == remote.is_ipv6()
            && (f.programs.is_empty() || f.programs.iter().any(|p| p.eq_ignore_ascii_case(exe)))
            && (f.protocols.is_empty() || f.protocols.contains(&number(conn.key.protocol)))
            && (f.remote.is_empty() || f.remote.iter().any(|n| n.contains(&remote.ip())))
            && any(&f.remote_ports, remote.port())
            && any(&f.local_ports, conn.key.local.port())
            && match f.loopback {
                Loopback::Except => !conn.is_loopback(),
                Loopback::Included => true,
                Loopback::Only => conn.is_loopback(),
            }
    }

    /// The first matching filter's verdict; `None` leaves it to Windows.
    fn verdict<'a>(p: &'a Plan, out: bool, exe: &str, c: &nwl_core::model::Connection) -> Option<&'a Filter> {
        p.filters.iter().chain(&p.hold).find(|f| matches(f, out, exe, c))
    }

    /// Every combination of a set of rules and of connections: the filters
    /// decide what the rule engine (and so the dashboard) says.
    #[test]
    fn filters_decide_what_the_rules_say() {
        use nwl_core::model::{ConnKey, Connection, ProcessInfo};
        use nwl_core::rules::MatchCtx;
        let programs = [r"C:\Apps\a.exe", r"C:\Apps\b.exe", r"C:\Other\c.exe"];
        let pool = [
            r#"{"action":{"type":"allow"},"match":{"remote":["10.0.0.0/8","fd00::/8"]}}"#,
            r#"{"action":{"type":"block"}}"#,
            r#"{"action":{"type":"block","direction":"out"},"match":{"app":"a.exe"}}"#,
            r#"{"action":{"type":"block","direction":"in"},"match":{"local_ports":["8000-9000"]}}"#,
            r#"{"action":{"type":"allow"},"match":{"app":"C:\\Apps\\*","remote_ports":[443],"protocol":"tcp"}}"#,
            r#"{"action":{"type":"block"},"match":{"protocol":"udp","remote_ports":[443]}}"#,
            r#"{"action":{"type":"block"},"match":{"remote":["192.0.2.0/24"]}}"#,
            r#"{"action":{"type":"quota","limit":"1GB","period":"day"},"match":{"app":"b.exe"}}"#,
        ];
        let known = apps(&programs);
        let mut blocked = 0;
        let mut checked = 0;
        for (i, first) in pool.iter().enumerate() {
            for second in &pool {
                for third in &pool {
                    let set = rules(&format!("[{first},{second},{third}]"));
                    let quotas: Vec<RuleId> = set
                        .rules
                        .iter()
                        .filter(|r| matches!(r.action, Action::Quota { .. }) && i % 2 == 1)
                        .map(|r| r.id)
                        .collect();
                    let p = plan(&set, &quotas, &known);
                    assert!(p.gaps.is_empty(), "{:?}", p.gaps);
                    for exe in programs {
                        for remote in ["10.1.1.1", "192.0.2.7", "8.8.8.8", "fd00::1", "2001:db8::1"] {
                            for (rport, lport) in [(443, 50000), (80, 8080), (443, 8443)] {
                                for protocol in [Protocol::Tcp, Protocol::Udp] {
                                    let ip: std::net::IpAddr = remote.parse().unwrap();
                                    let conn = Connection {
                                        key: ConnKey {
                                            protocol,
                                            local: ("10.0.0.2".parse::<std::net::IpAddr>().unwrap(), lport)
                                                .into(),
                                            remote: Some((ip, rport).into()),
                                            cookie: 0,
                                        },
                                        state: None,
                                        pid: Some(1),
                                        uid: None,
                                        bytes_sent: None,
                                        bytes_recv: None,
                                        rtt_us: None,
                                        closed: false,
                                    };
                                    let process = ProcessInfo {
                                        pid: 1,
                                        name: exe.rsplit('\\').next().unwrap().into(),
                                        exe: Some(exe.into()),
                                        uid: None,
                                    };
                                    let d = set
                                        .decide(&MatchCtx { conn: &conn, process: Some(&process) }, &quotas);
                                    for (out, dir) in [(true, Direction::Out), (false, Direction::In)] {
                                        let says = set.blocks(&d, dir);
                                        let got = verdict(&p, out, exe, &conn).is_some_and(|f| !f.permit);
                                        assert_eq!(
                                            got, says,
                                            "{exe} {remote}:{rport} {protocol:?} {dir:?}\n{set:#?}"
                                        );
                                        blocked += usize::from(says);
                                        checked += 1;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        assert!(blocked * 10 > checked && blocked * 10 < checked * 9, "{blocked} of {checked}");
    }

    #[test]
    fn unknown_programs_are_held() {
        use nwl_core::model::{ConnKey, Connection};
        let conn = |remote: &str| Connection {
            key: ConnKey {
                protocol: Protocol::Tcp,
                local: "10.0.0.2:50000".parse().unwrap(),
                remote: Some(remote.parse().unwrap()),
                cookie: 0,
            },
            state: None,
            pid: None,
            uid: None,
            bytes_sent: None,
            bytes_recv: None,
            rtt_us: None,
            closed: false,
        };
        let known: BTreeSet<AppId> = (0..150)
            .map(|i| AppId(format!(r"C:\Known\{i}.exe")))
            .chain(apps(&["System", "pid 77"]))
            .collect();
        let hold = Hold { allowed: vec![AppId(r"C:\Tmp\once.exe".into())], system_too: false };
        let set = rules(r#"[{"id":1,"match":{"app":"C:\\New\\blocked.exe"},"action":{"type":"block"}}]"#);
        let held = |known: &BTreeSet<AppId>, hold: &Hold| {
            let mut p = plan(&set, &[], known);
            add_hold(&mut p, hold, known, &Options::default());
            p
        };
        let p = held(&known, &hold);
        let of = |exe: &str, remote: &str| verdict(&p, true, exe, &conn(remote));
        assert!(of(r"C:\Known\149.exe", "8.8.8.8:443").unwrap().permit);
        assert!(of("System", "8.8.8.8:445").unwrap().permit);
        assert!(of(r"C:\Tmp\once.exe", "[2001:db8::1]:443").unwrap().permit);
        for remote in ["8.8.8.8:443", "[2001:db8::1]:443"] {
            let new = of(r"C:\New\app.exe", remote).unwrap();
            assert!(!new.permit && new.hold && new.signed_in_only, "services aren't held");
            // One a rule already decides about isn't asked about.
            assert_eq!(of(r"C:\New\blocked.exe", remote).unwrap().rule, Some(1));
        }
        assert!(of(r"C:\New\app.exe", "127.0.0.1:80").is_none(), "loopback is left alone");
        assert!(p.hold.iter().all(|f| f.programs.len() <= PER_FILTER));
        assert!(p.hold.iter().all(|f| f.programs.iter().all(|x| x != "pid 77")), "not a program file");

        let everyone = Hold { system_too: true, ..hold };
        let p = held(&known, &everyone);
        assert!(p.hold.iter().all(|f| !f.signed_in_only));
        // Too many programs to list: held as they are noticed instead.
        let many: BTreeSet<AppId> = (0..=MAX_HOLD_PROGRAMS).map(|i| AppId(format!(r"C:\{i}.exe"))).collect();
        assert!(held(&many, &everyone).hold.is_empty());
    }

    #[test]
    fn programs_without_a_drive_letter_have_paths() {
        for (name, path) in [
            (r"\device\mup\nas\tools\a.exe", r"\\nas\tools\a.exe"),
            (r"\device\harddiskvolume7\x\a.exe", r"\\?\GLOBALROOT\device\harddiskvolume7\x\a.exe"),
        ] {
            assert_eq!(device_path(name).as_deref(), Some(path));
            assert_eq!(device_name(path).as_deref(), Some(name));
            assert!(names_a_program(&AppId(path.into())));
        }
        assert_eq!(device_path("system"), None);
        for other in [r"C:\a.exe", "System", r"\\?\Volume{1}\a.exe"] {
            assert_eq!(device_name(other), None);
        }
    }

    #[test]
    fn a_computer_stays_on_the_network() {
        let set = rules(r#"[{"id":1,"action":{"type":"block"}}]"#);
        let options = Options { include_loopback: true, api_port: Some(7657), packet_driver: false };
        let p = super::plan(&set, &[], &BTreeSet::new(), &options);
        let first_block = p.filters.iter().position(|f| !f.permit).unwrap();
        let before = &p.filters[..first_block];
        let has = |v6: bool, protocol: u8, local: u16| {
            before.iter().any(|f| {
                f.v6 == v6 && f.protocols == [protocol] && f.local_ports.iter().any(|r| r.contains(local))
            })
        };
        assert!(has(false, 17, 68) && has(true, 17, 546), "DHCP");
        assert!((133..=137).all(|t| has(true, 58, t)), "neighbour discovery");
        assert!(has(true, 58, 2) && has(false, 1, 3), "packet too big");
        assert!(!has(true, 58, 128) && !has(false, 1, 8), "ping isn't essential");
        assert!(
            before.iter().any(|f| f.loopback == Loopback::Only
                && f.outbound
                && f.remote_ports == [PortRange { start: 7657, end: 7657 }]),
            "the dashboard"
        );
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
        assert!(p.filters.is_empty());
        assert!(p.gaps[0].reason.contains("seen yet"));
    }

    #[test]
    fn data_never_reaches_script_code() {
        // Every quote PowerShell knows, `$(...)`, backticks, newlines and
        // non-ASCII text in the name and the program path.
        let evil = "x\u{2019}; Start-Process calc; \u{2018}' \" `$(calc) \u{201B}\nZ\u{00E9}";
        let set = rules(&format!(
            r#"[{{"id":1,"name":{name},"match":{{"app":{app}}},"action":{{"type":"limit","upload":"1MB/s"}}}},
                {{"id":2,"name":{name},"match":{{"app":{app}}},"action":{{"type":"block"}}}}]"#,
            name = serde_json::to_string(evil).unwrap(),
            app = serde_json::to_string(&format!(r"C:\Users\{evil}\a.exe")).unwrap(),
        ));
        let p = plan(&set, &[], &BTreeSet::new());
        assert_eq!(p.qos.len(), 1);
        let input = apply_input(&p, "g1");
        assert!(input.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b)), "{input}");
        assert!(APPLY_SCRIPT.is_ascii() && CLEAR_SCRIPT.is_ascii());
        // Windows lower-cases QoS policy names, so a case-sensitive match
        // never finds them (and failed generations were left behind).
        for line in APPLY_SCRIPT.lines().chain(CLEAR_SCRIPT.lines()).filter(|l| l.contains("StartsWith(")) {
            assert!(line.contains("OrdinalIgnoreCase"), "case-sensitive name match: {line}");
        }
        // The JSON and the filters carry the exact strings (control
        // characters dropped from the name only).
        let path = format!(r"C:\Users\{evil}\a.exe");
        assert_eq!(p.payload()["qos"][0]["program"], path);
        let filter = of_rule(&p, 2)[0];
        assert_eq!(filter.programs, [path]);
        assert!(filter.name.contains("Start-Process calc") && !filter.name.contains('\n'));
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
