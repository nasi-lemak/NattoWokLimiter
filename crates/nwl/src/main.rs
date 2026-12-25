//! `nwl`: command-line client for the NattoWokLimiter daemon.

use anyhow::{bail, Context};
use clap::{Parser, Subcommand, ValueEnum};
use nwl_core::rate::{format_bytes, ByteSize, Rate};
use nwl_core::rules::{Day, Rule, TimeOfDay};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser)]
#[command(version, long_version = nwl_core::LONG_VERSION, about = "Control NattoWokLimiter: see who uses your network, block, limit and cap apps")]
struct Cli {
    /// Daemon address.
    #[arg(long, global = true, default_value = "http://127.0.0.1:7657", env = "NWL_SERVER")]
    server: String,
    /// Print raw JSON instead of tables.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum Dir {
    In,
    Out,
    Both,
}

impl Dir {
    fn as_str(self) -> &'static str {
        match self {
            Dir::In => "in",
            Dir::Out => "out",
            Dir::Both => "both",
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum Per {
    Day,
    Week,
    Month,
}

/// When a rule applies. Without any of these it always applies.
#[derive(clap::Args)]
struct When {
    /// Days the rule is active: `mon,tue,...`, `weekdays` or `weekends`.
    #[arg(long, value_delimiter = ',')]
    days: Vec<String>,
    /// Start of the daily window, `HH:MM` (needs --until).
    #[arg(long, requires = "until")]
    from: Option<TimeOfDay>,
    /// End of the daily window, `HH:MM`; before --from means overnight.
    #[arg(long, requires = "from")]
    until: Option<TimeOfDay>,
    /// Only on metered networks (phone hotspots, mobile data, or networks
    /// marked metered with `nwl network metered`).
    #[arg(long, conflicts_with = "unmetered")]
    metered: bool,
    /// Only on unmetered networks.
    #[arg(long)]
    unmetered: bool,
    /// Only on the network with this name (Wi-Fi: its SSID); repeat for several.
    #[arg(long = "network", value_name = "NAME")]
    networks: Vec<String>,
    /// A temporary rule, removed after this long: `30m`, `2h`, `1h30m`, `3d`.
    #[arg(long = "for", value_name = "DURATION", value_parser = parse_duration)]
    lasting: Option<u64>,
    #[command(flatten)]
    confirm: Confirm,
}

#[derive(clap::Args, Debug, Clone, Copy)]
struct Confirm {
    /// Undo this change after DURATION (10s to 1h) unless `nwl confirm <id>`
    /// keeps it: for changes that could cut off the session you make them
    /// from, such as over SSH.
    #[arg(long, value_name = "DURATION", value_parser = parse_confirm)]
    confirm: Option<u64>,
    /// Show what the change would do to the connections open now, without
    /// making it.
    #[arg(long)]
    dry_run: bool,
}

impl Confirm {
    fn query(self) -> String {
        self.confirm.map(|s| format!("?confirm={s}")).unwrap_or_default()
    }
}

/// A confirmation window: `30s`, `2m` (10 seconds to an hour).
fn parse_confirm(text: &str) -> Result<u64, String> {
    let secs = parse_span(text)?;
    if !nwl_core::rules::CONFIRM_SECS.contains(&secs) {
        return Err(format!("'{text}': confirmation waits from 10 seconds to an hour"));
    }
    Ok(secs)
}

/// `90s`, `30m`, `2h`, `1h30m`, `3d` as seconds (at least a minute, at most a year).
fn parse_duration(text: &str) -> Result<u64, String> {
    let total = parse_span(text)?;
    if !(60..=366 * 86_400).contains(&total) {
        return Err(format!("'{text}': a temporary rule lasts from a minute to a year"));
    }
    Ok(total)
}

fn parse_span(text: &str) -> Result<u64, String> {
    let bad = || format!("'{text}' isn't a duration like 30m, 2h, 1h30m or 3d");
    let (mut total, mut number) = (0u64, String::new());
    for c in text.trim().chars() {
        if c.is_ascii_digit() {
            number.push(c);
            continue;
        }
        let unit = match c.to_ascii_lowercase() {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86_400,
            _ => return Err(bad()),
        };
        let n: u64 = number.parse().map_err(|_| bad())?;
        total = total.saturating_add(n.saturating_mul(unit));
        number.clear();
    }
    if !number.is_empty() || total == 0 {
        return Err(bad());
    }
    Ok(total)
}

impl When {
    fn schedule(&self) -> anyhow::Result<Value> {
        let mut days = Vec::new();
        for d in &self.days {
            match d.to_ascii_lowercase().as_str() {
                "weekdays" => days.extend(&Day::ALL[..5]),
                "weekends" => days.extend(&Day::ALL[5..]),
                other => days.push(other.parse::<Day>().map_err(anyhow::Error::msg)?),
            }
        }
        if days.is_empty() && self.from.is_none() {
            return Ok(Value::Null);
        }
        days.sort();
        days.dedup();
        Ok(json!({"days": days, "from": self.from, "until": self.until}))
    }

    fn network(&self) -> Value {
        let metered = if self.metered {
            Some(true)
        } else if self.unmetered {
            Some(false)
        } else {
            None
        };
        if metered.is_none() && self.networks.is_empty() {
            return Value::Null;
        }
        json!({"metered": metered, "names": self.networks})
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum OnOff {
    On,
    Off,
}

#[derive(Clone, Copy, ValueEnum)]
enum AnswerArg {
    /// Allow it from now on.
    Allow,
    /// Allow it until nwld restarts.
    Once,
    /// Block it (adds a rule).
    Block,
}

#[derive(Clone, Copy, ValueEnum)]
enum PresetAction {
    Add,
    Remove,
}

#[derive(Clone, Copy, ValueEnum)]
enum Treat {
    /// Treat the current network as metered.
    Metered,
    /// Treat it as not metered.
    Unmetered,
    /// Go by what the system detects.
    Auto,
}

#[derive(Subcommand)]
enum Cmd {
    /// Daemon and enforcement status.
    Status,
    /// Applications using the network, busiest first.
    Top {
        /// Refresh every second until interrupted.
        #[arg(short, long)]
        watch: bool,
        /// Show at most this many applications.
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: usize,
    },
    /// Open sockets with their owner, rates and applied policy.
    Conns {
        /// Only sockets of this application (full path, as shown by `top`).
        #[arg(long)]
        app: Option<String>,
        /// Include listening sockets.
        #[arg(short, long)]
        all: bool,
    },
    /// Data quotas: use so far, and where each is heading at this pace.
    Quotas,
    /// List rules in evaluation order.
    Rules,
    /// Block an application (name, path or glob).
    Block {
        app: String,
        #[arg(long, value_enum, default_value_t = Dir::Both)]
        direction: Dir,
        #[command(flatten)]
        when: When,
    },
    /// Block domains (and their subdomains) for all apps or one, e.g.
    /// `nwl block-domain doubleclick.net`. Matched by the addresses DNS
    /// answers gave for them.
    BlockDomain {
        #[arg(required = true)]
        domains: Vec<String>,
        /// Only for this application.
        #[arg(long)]
        app: Option<String>,
        #[command(flatten)]
        when: When,
    },
    /// Limit an application's bandwidth, e.g. `nwl limit steam --down 5MB/s`.
    Limit {
        app: String,
        /// Download limit (e.g. 2MB/s, 500kB/s, 20Mbit).
        #[arg(long)]
        down: Option<Rate>,
        /// Upload limit.
        #[arg(long)]
        up: Option<Rate>,
        #[command(flatten)]
        when: When,
    },
    /// Give an application a data quota per period, e.g. `nwl quota steam 50GB --per month`.
    Quota {
        app: String,
        limit: ByteSize,
        #[arg(long, value_enum, default_value_t = Per::Month)]
        per: Per,
        /// Which traffic counts against the quota.
        #[arg(long, value_enum, default_value_t = Dir::Both)]
        direction: Dir,
        /// Once it is used up, slow its traffic to this rate instead of
        /// blocking it, e.g. `--then 100kB/s`.
        #[arg(long, value_name = "RATE")]
        then: Option<Rate>,
        #[command(flatten)]
        when: When,
    },
    /// Add a rule from JSON, e.g. `nwl add '{"match":{"remote":["10.0.0.0/8"]},"action":{"type":"block"}}'`.
    Add {
        /// The rule as JSON (named `rule`: `json` would clash with `--json`).
        #[arg(value_name = "JSON")]
        rule: String,
        #[command(flatten)]
        confirm: Confirm,
    },
    /// Delete a rule.
    Rm {
        id: u64,
        /// Show what removing it would do to the connections open now,
        /// without removing it.
        #[arg(long)]
        dry_run: bool,
    },
    /// Enable a rule.
    Enable {
        id: u64,
        #[command(flatten)]
        confirm: Confirm,
    },
    /// Disable a rule without deleting it.
    Disable {
        id: u64,
        #[command(flatten)]
        confirm: Confirm,
    },
    /// Keep a change made with `--confirm` (otherwise it is undone).
    Confirm { id: u64 },
    /// Pause all rules: nothing is blocked or limited until `resume` (or a
    /// daemon restart). Traffic is still counted.
    Pause,
    /// Resume all rules.
    Resume,
    /// Show the current network, or mark it metered or not (remembered per
    /// network). Rules made with `--metered` apply only on metered networks.
    Network {
        #[arg(value_enum)]
        set: Option<Treat>,
    },
    /// Data used per application over recent days.
    Usage {
        #[arg(long, default_value_t = 7)]
        days: usize,
    },
    /// Traffic over time: totals, a chart and top apps; or CSV.
    History {
        /// hour, day, week, month or quarter (also 1h, 24h, 7d, 30d, 90d).
        #[arg(long, default_value = "day")]
        range: String,
        /// Only this application (full path, as shown by `top`).
        #[arg(long)]
        app: Option<String>,
        /// Print CSV (one row per time point and app) instead.
        #[arg(long)]
        csv: bool,
    },
    /// Who apps talk to: remote hosts by traffic this session.
    Remotes {
        /// Only this application (full path, as shown by `top`).
        #[arg(long)]
        app: Option<String>,
        /// Show at most this many hosts.
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: usize,
    },
    /// Recent events (new applications, quotas reached, rule changes).
    Events,
    /// Ask before new apps use the network: show the setting and waiting
    /// apps, or turn it on or off.
    Ask {
        #[arg(value_enum)]
        set: Option<OnOff>,
        /// Ask about system services too (root and system accounts; on
        /// Windows, programs in the Windows folder). Off by default.
        #[arg(long, value_enum)]
        system_services: Option<OnOff>,
    },
    /// Answer about an app waiting to use the network.
    Answer {
        /// The app (name or path, as `nwl ask` shows it).
        app: String,
        #[arg(value_enum)]
        answer: AnswerArg,
        /// Allow or block it only this long, then ask again: `15m`, `1h`, `2d`.
        #[arg(long = "for", value_name = "DURATION", value_parser = parse_duration)]
        lasting: Option<u64>,
    },
    /// Ready-made rule sets: list them, or add or remove one, e.g.
    /// `nwl preset add hotspot-saver`.
    Preset {
        #[arg(value_enum)]
        action: Option<PresetAction>,
        /// The preset (id or name).
        name: Option<String>,
    },
    /// Open the web dashboard in the browser, signed in.
    Dashboard {
        /// Only print the sign-in link (valid once, for a minute).
        #[arg(long)]
        print: bool,
    },
    /// Show which account and role this CLI signs in with.
    Whoami,
    /// Try a connection against the rules: which rule decides and why.
    /// Nothing is sent; viewers may use it.
    Simulate {
        /// The program's full path (or just its name).
        app: String,
        /// Remote address.
        #[arg(long, conflicts_with = "domain")]
        remote: Option<std::net::IpAddr>,
        /// Remote domain (uses an address from the DNS answers seen so far).
        #[arg(long)]
        domain: Option<String>,
        /// Remote port.
        #[arg(long)]
        port: Option<u16>,
        /// UDP instead of TCP.
        #[arg(long)]
        udp: bool,
        /// Numeric user id the program runs as (Unix).
        #[arg(long)]
        uid: Option<u32>,
    },
    /// What blocking, limiting and monitoring can do on this computer.
    Capabilities,
    /// Who may use NattoWok Limiter on this computer.
    Access {
        /// Let every local account watch (read-only).
        #[arg(long, value_enum)]
        viewers: Option<OnOff>,
        /// Let every local account watch and add blocks, limits and quotas
        /// on its own traffic only (Unix).
        #[arg(long, value_enum)]
        members: Option<OnOff>,
        /// Groups whose members may change rules (Unix), comma-separated.
        #[arg(long, value_delimiter = ',')]
        admin_groups: Option<Vec<String>>,
    },
    /// Print a backup of all rules and network choices (JSON), e.g.
    /// `nwl export > backup.json`.
    Export,
    /// Restore a backup made by `nwl export` or the app.
    Import {
        /// The backup file (`-` reads standard input).
        file: PathBuf,
        /// Add the backup's rules you don't have yet, instead of replacing all rules.
        #[arg(long)]
        merge: bool,
    },
}

struct Client {
    base: String,
    agent: ureq::Agent,
    /// The session from the daemon's sign-in channel, fetched when first
    /// needed (and again if the daemon restarted).
    token: std::cell::RefCell<Option<String>>,
    /// Output goes to a person: strip control characters from responses.
    human: bool,
}

impl Client {
    fn new(base: &str) -> Self {
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(10)).build();
        Self { base: base.trim_end_matches('/').to_string(), agent, token: Default::default(), human: true }
    }

    fn token(&self, fresh: bool) -> anyhow::Result<String> {
        if !fresh {
            if let Some(t) = self.token.borrow().as_ref() {
                return Ok(t.clone());
            }
        }
        let grant =
            nwl_core::local_auth::request(nwl_core::local_auth::Kind::Session).map_err(anyhow::Error::msg)?;
        *self.token.borrow_mut() = Some(grant.secret.clone());
        Ok(grant.secret)
    }

    /// Sends a request with the session; signs in again once if the daemon
    /// has forgotten it (restarted).
    fn send(&self, method: &str, path: &str, body: Option<&Value>) -> anyhow::Result<ureq::Response> {
        for fresh in [false, true] {
            let req = self
                .agent
                .request(method, &format!("{}{path}", self.base))
                .set("x-nwl-client", "cli")
                .set("authorization", &format!("Bearer {}", self.token(fresh)?));
            let resp = match body {
                Some(b) => req.send_json(b.clone()),
                None => req.call(),
            };
            match resp {
                Ok(r) => return Ok(r),
                Err(ureq::Error::Status(401, _)) if !fresh => continue,
                Err(ureq::Error::Status(code, r)) => {
                    let body: Value = r.into_json().unwrap_or(Value::Null);
                    let msg = body["error"].as_str().unwrap_or("request failed");
                    bail!("daemon returned {code}: {msg}")
                }
                Err(e) => {
                    return Err(anyhow::Error::new(e))
                        .with_context(|| format!("cannot reach nwld at {} (is it running?)", self.base))
                }
            }
        }
        unreachable!("the second attempt returns")
    }

    fn call(&self, method: &str, path: &str, body: Option<Value>) -> anyhow::Result<Value> {
        let mut value = self.send(method, path, body.as_ref())?.into_json().unwrap_or(Value::Null);
        if self.human {
            clean_value(&mut value);
        }
        Ok(value)
    }

    fn get(&self, path: &str) -> anyhow::Result<Value> {
        self.call("GET", path, None)
    }

    /// A non-JSON response body (CSV).
    fn get_text(&self, path: &str) -> anyhow::Result<String> {
        let text = self.send("GET", path, None)?.into_string()?;
        Ok(text.chars().filter(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t')).collect())
    }
}

/// Text from other programs or the network (app names, domains, hosts) with
/// control characters removed, so it can't drive the terminal.
fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { '\u{FFFD}' } else { c }).collect()
}

/// [`clean`] on every string in a response.
fn clean_value(v: &mut Value) {
    match v {
        Value::String(s) if s.chars().any(char::is_control) => *s = clean(s),
        Value::Array(items) => items.iter_mut().for_each(clean_value),
        Value::Object(map) => map.values_mut().for_each(clean_value),
        _ => {}
    }
}

/// Opens `url` in the default browser; false if no opener ran.
fn open_browser(url: &str) -> bool {
    let mut cmd = if cfg!(windows) {
        // `start` treats its first quoted argument as a window title.
        let mut c = std::process::Command::new("cmd");
        c.args(["/C", "start", ""]);
        c
    } else if cfg!(target_os = "macos") {
        std::process::Command::new("open")
    } else {
        std::process::Command::new("xdg-open")
    };
    cmd.arg(url)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// A one-line bar chart of `values` at most `width` characters wide.
fn bars(values: &[u64], width: usize) -> String {
    const BLOCKS: [char; 9] = [' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let per = values.len().div_ceil(width.max(1)).max(1);
    let merged: Vec<u64> = values.chunks(per).map(|c| c.iter().sum()).collect();
    let max = merged.iter().copied().max().unwrap_or(0).max(1);
    merged
        .iter()
        .map(|&v| if v == 0 { ' ' } else { BLOCKS[((v * 8).div_ceil(max)).clamp(1, 8) as usize] })
        .collect()
}

fn u(v: &Value) -> u64 {
    v.as_u64().unwrap_or(0)
}

fn rate(v: &Value) -> String {
    match u(v) {
        0 => "-".into(),
        n => format!("{}/s", format_bytes(n)),
    }
}

/// Prints rows as left-aligned columns; columns listed in `right` are right-aligned.
fn table(headers: &[&str], rows: &[Vec<String>], right: &[usize]) {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.chars().count());
        }
    }
    let line = |cells: Vec<&str>| {
        let parts: Vec<String> = cells
            .iter()
            .enumerate()
            .map(|(i, c)| {
                if right.contains(&i) {
                    format!("{c:>w$}", w = widths[i])
                } else {
                    format!("{c:<w$}", w = widths[i])
                }
            })
            .collect();
        println!("{}", parts.join("  ").trim_end());
    };
    line(headers.to_vec());
    for row in rows {
        line(row.iter().map(String::as_str).collect());
    }
}

fn describe_rule(r: &Value) -> String {
    match serde_json::from_value::<Rule>(r.clone()) {
        Ok(rule) => format!("{} · {}", rule.action_summary(), rule.scope_summary()),
        Err(_) => r.to_string(),
    }
}

/// Adds `schedule` and `network` conditions to a rule when given.
fn with_schedule(mut rule: Value, when: &When) -> anyhow::Result<Value> {
    let schedule = when.schedule()?;
    if !schedule.is_null() {
        rule["schedule"] = schedule;
    }
    let network = when.network();
    if !network.is_null() {
        rule["network"] = network;
    }
    if let Some(secs) = when.lasting {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
        rule["expires_at"] = json!(now + secs);
    }
    Ok(rule)
}

fn print_network(n: &Value) {
    let name = n["name"].as_str().unwrap_or("(unnamed)");
    let metered = if n["metered"] == true { "metered" } else { "not metered" };
    let how = match (n["overridden"].as_bool(), n["detected"].as_bool()) {
        (Some(_), _) => "set by you".to_string(),
        (None, Some(_)) => format!("detected by {}", n["source"].as_str().unwrap_or("the system")),
        (None, None) => "can't be detected; mark it with `nwl network metered`".to_string(),
    };
    println!("network   {name}: {metered} ({how})");
}

fn print_top(c: &Client, limit: usize) -> anyhow::Result<()> {
    let o = c.get("/api/overview")?;
    let sys = &o["system"];
    println!(
        "total  down {}  up {}  (session {} down, {} up)\n",
        rate(&sys["rate_down"]),
        rate(&sys["rate_up"]),
        format_bytes(u(&sys["total_down"])),
        format_bytes(u(&sys["total_up"]))
    );
    let rows: Vec<Vec<String>> = o["apps"]
        .as_array()
        .into_iter()
        .flatten()
        .take(limit)
        .map(|a| {
            let flag = if a["blocked"].as_bool() == Some(true) {
                "blocked"
            } else if !a["limit_rule"].is_null() {
                "limited"
            } else {
                ""
            };
            vec![
                a["name"].as_str().unwrap_or("?").to_string(),
                rate(&a["rate_down"]),
                rate(&a["rate_up"]),
                format_bytes(u(&a["total_down"]) + u(&a["total_up"])),
                a["connections"].to_string(),
                flag.to_string(),
                a["app"].as_str().unwrap_or("").to_string(),
            ]
        })
        .collect();
    table(&["APP", "DOWN", "UP", "SESSION", "CONNS", "POLICY", "PATH"], &rows, &[1, 2, 3, 4]);
    Ok(())
}

/// Asks the daemon what a rule change would do, and prints it.
fn preview(c: &Client, change: Value) -> anyhow::Result<()> {
    let p = c.call("POST", "/api/preview", Some(change))?;
    if !c.human {
        println!("{}", serde_json::to_string_pretty(&p)?);
        return Ok(());
    }
    let changes = p["changes"].as_array().cloned().unwrap_or_default();
    if changes.is_empty() {
        println!("no open connection would be treated differently ({} compared)", p["connections"]);
    }
    for ch in &changes {
        let n = ch["connections"].as_u64().unwrap_or(0);
        let example = ch["example"].as_str().map(|e| format!(", e.g. to {}", clean(e))).unwrap_or_default();
        println!(
            "{} ({n} connection{}{example}):\n    now:   {}\n    after: {}",
            clean(ch["name"].as_str().unwrap_or("?")),
            if n == 1 { "" } else { "s" },
            clean(ch["before"].as_str().unwrap_or("")),
            clean(ch["after"].as_str().unwrap_or("")),
        );
    }
    for pair in p["never_decide"].as_array().into_iter().flatten() {
        println!("rule #{} would never decide anything: rule #{} takes its traffic first", pair[0], pair[1]);
    }
    for note in p["notes"].as_array().into_iter().flatten() {
        println!("note: {}", clean(note.as_str().unwrap_or("")));
    }
    println!("nothing was changed (dry run)");
    Ok(())
}

fn add_rule(c: &Client, rule: Value, confirm: Confirm) -> anyhow::Result<()> {
    if confirm.dry_run {
        return preview(c, json!({ "op": "add", "rule": rule }));
    }
    let r = c.call("POST", &format!("/api/rules{}", confirm.query()), Some(rule))?;
    println!("added rule #{}: {}", r["id"], describe_rule(&r));
    confirm_hint(&r);
    Ok(())
}

/// How to keep an unconfirmed change.
fn confirm_hint(r: &Value) {
    if !r["unconfirmed"].is_null() {
        println!("run `nwl confirm {}` to keep this change", r["id"]);
    }
}

fn set_enabled(c: &Client, id: u64, enabled: bool, confirm: Confirm) -> anyhow::Result<()> {
    let rules = c.get("/api/rules")?;
    let mut rule = rules
        .as_array()
        .and_then(|rs| rs.iter().find(|r| r["id"].as_u64() == Some(id)).cloned())
        .with_context(|| format!("no rule #{id}"))?;
    rule["enabled"] = json!(enabled);
    if confirm.dry_run {
        return preview(c, json!({ "op": "replace", "id": id, "rule": rule }));
    }
    let r = c.call("PUT", &format!("/api/rules/{id}{}", confirm.query()), Some(rule))?;
    println!("rule #{id} {}", if enabled { "enabled" } else { "disabled" });
    confirm_hint(&r);
    Ok(())
}

fn main() -> std::process::ExitCode {
    // Behave like other CLI tools when piped into `head`: exit quietly on
    // a closed pipe instead of panicking.
    #[cfg(unix)]
    // SAFETY: restoring the default disposition of SIGPIPE before any I/O.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    match run(Cli::parse()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> anyhow::Result<()> {
    let mut c = Client::new(&cli.server);
    c.human = !cli.json;
    let raw = |path: &str| -> anyhow::Result<()> {
        println!("{}", serde_json::to_string_pretty(&c.get(path)?)?);
        Ok(())
    };
    match cli.cmd {
        Cmd::Status if cli.json => raw("/api/status")?,
        Cmd::Status => {
            let s = c.get("/api/status")?;
            let e = &s["enforcement"];
            println!("nwld {}  up {}s", s["version"].as_str().unwrap_or("?"), s["uptime_secs"]);
            println!("monitor   {}", e["monitor"].as_str().unwrap_or("?"));
            println!("enforcer  {}", e["enforcer"].as_str().unwrap_or("?"));
            println!("enforcing {}", e["enforcing"]);
            if let Some(err) = e["error"].as_str() {
                println!("ERROR     {err}");
            }
            if let Some(since) = e["failing_since"].as_i64() {
                println!(
                    "failing   for {}s (rules installed before then may still be in force)",
                    now_secs() - since
                );
            }
            let (want, have) =
                (e["policy_version"].as_str().unwrap_or(""), e["applied_version"].as_str().unwrap_or(""));
            if !want.is_empty() && e["enforcing"] == true {
                if want == have {
                    println!("policy    {want} (installed)");
                } else {
                    println!(
                        "policy    {want} (not installed yet; installed: {})",
                        if have.is_empty() { "none" } else { have }
                    );
                }
            }
            match e["applied_at"].as_i64() {
                Some(t) => println!("applied   {}s ago", (now_secs() - t).max(0)),
                None if e["enforcing"] == true => println!("applied   not yet"),
                None => {}
            }
            if let Some(m) = e["monitoring_error"].as_str() {
                println!(
                    "MONITORING DOWN  {} (rules stay in force; usage and quotas aren't counted)",
                    clean(m)
                );
            }
            for w in e["warnings"].as_array().into_iter().flatten() {
                println!("warning   {}", clean(w.as_str().unwrap_or("")));
            }
            for g in e["gaps"].as_array().into_iter().flatten() {
                println!("NOT ENFORCED  rule {}: {}", g["rule"], clean(g["reason"].as_str().unwrap_or("")));
            }
            print_network(&c.get("/api/network")?);
        }
        Cmd::Top { .. } if cli.json => raw("/api/apps")?,
        Cmd::Top { watch, limit } => loop {
            if watch {
                print!("\x1b[2J\x1b[H");
            }
            print_top(&c, limit)?;
            if !watch {
                break;
            }
            std::thread::sleep(Duration::from_secs(1));
        },
        Cmd::Conns { app, all } => {
            let path = match &app {
                Some(a) => format!("/api/connections?app={}", encode(a)),
                None => "/api/connections".into(),
            };
            let conns = c.get(&path)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&conns)?);
                return Ok(());
            }
            let rows: Vec<Vec<String>> = conns
                .as_array()
                .into_iter()
                .flatten()
                .filter(|x| all || !x["key"]["remote"].is_null())
                .map(|x| {
                    let mut policy = Vec::new();
                    if x["blocked"].as_bool() == Some(true) {
                        policy.push(format!("blocked(#{})", x["access_rule"]));
                    }
                    for l in x["limits"].as_array().into_iter().flatten() {
                        policy.push(format!("limit(#{l})"));
                    }
                    vec![
                        x["name"].as_str().unwrap_or("?").to_string(),
                        x["pid"].as_u64().map_or("-".into(), |p| p.to_string()),
                        x["key"]["protocol"].as_str().unwrap_or("").to_string(),
                        x["key"]["local"].as_str().unwrap_or("").to_string(),
                        x["key"]["remote"].as_str().unwrap_or("*").to_string(),
                        x["domain"].as_str().or(x["remote_host"].as_str()).unwrap_or("").to_string(),
                        [x["country"].as_str(), x["org"].as_str()]
                            .into_iter()
                            .flatten()
                            .collect::<Vec<_>>()
                            .join(" "),
                        x["state"].as_str().unwrap_or("").to_string(),
                        rate(&x["rate_down"]),
                        rate(&x["rate_up"]),
                        x["rtt_us"].as_u64().map_or("-".into(), |r| format!("{:.1}ms", r as f64 / 1000.0)),
                        policy.join(" "),
                    ]
                })
                .collect();
            table(
                &[
                    "APP", "PID", "PROTO", "LOCAL", "REMOTE", "HOST", "WHERE", "STATE", "DOWN", "UP", "RTT",
                    "POLICY",
                ],
                &rows,
                &[1, 8, 9, 10],
            );
        }
        Cmd::Quotas if cli.json => raw("/api/quotas")?,
        Cmd::Quotas => {
            let quotas = c.get("/api/quotas")?;
            let rules = c.get("/api/rules")?;
            let name = |id: &Value| {
                rules.as_array().into_iter().flatten().find(|r| r["id"] == *id).map_or(String::new(), |r| {
                    clean(r["name"].as_str().filter(|n| !n.is_empty()).unwrap_or(&describe_rule(r)))
                })
            };
            let when = |t: &Value| {
                t.as_i64()
                    .and_then(|t| chrono::DateTime::from_timestamp(t, 0))
                    .map(|t| t.with_timezone(&chrono::Local).format("%a %d %b %H:%M").to_string())
                    .unwrap_or_default()
            };
            let rows: Vec<Vec<String>> = quotas
                .as_array()
                .into_iter()
                .flatten()
                .map(|q| {
                    let bytes = |v: &Value| format_bytes(v.as_u64().unwrap_or(0));
                    let outlook = if q["exhausted"] == true {
                        let slowed = q["then_limit"]
                            .as_u64()
                            .map(|r| format!(", slowed to {}/s", format_bytes(r)))
                            .unwrap_or_default();
                        format!("used up{slowed}; starts over {}", when(&q["resets_at"]))
                    } else if !q["runs_out_at"].is_null() {
                        format!("runs out {} at this pace", when(&q["runs_out_at"]))
                    } else if !q["projected"].is_null() {
                        format!("on pace for {}", bytes(&q["projected"]))
                    } else {
                        "too early to tell".into()
                    };
                    vec![
                        format!("#{}", q["rule"]),
                        name(&q["rule"]),
                        bytes(&q["used"]),
                        bytes(&q["limit"]),
                        q["period"].as_str().unwrap_or("").to_string(),
                        outlook,
                    ]
                })
                .collect();
            if rows.is_empty() {
                println!("no quotas");
            } else {
                table(&["RULE", "NAME", "USED", "QUOTA", "PER", "OUTLOOK"], &rows, &[2, 3]);
            }
        }
        Cmd::Rules if cli.json => raw("/api/rules")?,
        Cmd::Rules => {
            let rules = c.get("/api/rules")?;
            let status = c.get("/api/status")?;
            let gaps: Vec<&Value> = status["enforcement"]["gaps"].as_array().into_iter().flatten().collect();
            let rows: Vec<Vec<String>> = rules
                .as_array()
                .into_iter()
                .flatten()
                .map(|r| {
                    let gap = gaps.iter().any(|g| g["rule"] == r["id"]);
                    vec![
                        format!("#{}", r["id"]),
                        match (r["enabled"].as_bool() == Some(false), gap) {
                            (true, _) => "off",
                            (false, true) => "on*",
                            (false, false) => "on",
                        }
                        .into(),
                        r["name"].as_str().unwrap_or("").to_string(),
                        describe_rule(r),
                    ]
                })
                .collect();
            if rows.is_empty() {
                println!("no rules");
            } else {
                table(&["ID", "", "NAME", "RULE"], &rows, &[]);
            }
            let parsed: Vec<Rule> = serde_json::from_value(rules.clone()).unwrap_or_default();
            if let Ok(set) = nwl_core::rules::RuleSet::new(parsed) {
                for (rule, by) in set.shadowed() {
                    println!("* rule #{rule} never decides anything: rule #{by} comes first and covers everything it matches (move it above #{by})");
                }
            }
            for g in &gaps {
                println!(
                    "* rule #{} is not (fully) enforced: {}",
                    g["rule"],
                    clean(g["reason"].as_str().unwrap_or(""))
                );
            }
        }
        Cmd::Block { app, direction, when } => add_rule(
            &c,
            with_schedule(
                json!({"name": format!("Block {app}"), "match": {"app": app}, "action": {"type": "block", "direction": direction.as_str()}}),
                &when,
            )?,
            when.confirm,
        )?,
        Cmd::BlockDomain { domains, app, when } => {
            let mut matcher = json!({ "domains": domains });
            let mut name = format!("Block {}", domains.join(", "));
            if let Some(app) = app {
                name += &format!(" for {app}");
                matcher["app"] = json!(app);
            }
            add_rule(
                &c,
                with_schedule(json!({"name": name, "match": matcher, "action": {"type": "block"}}), &when)?,
                when.confirm,
            )?
        }
        Cmd::Limit { app, down, up, when } => {
            if down.is_none() && up.is_none() {
                bail!("give --down and/or --up");
            }
            add_rule(
                &c,
                with_schedule(
                    json!({"name": format!("Limit {app}"), "match": {"app": app}, "action": {"type": "limit", "download": down.map(|r| r.0), "upload": up.map(|r| r.0)}}),
                    &when,
                )?,
                when.confirm,
            )?
        }
        Cmd::Quota { app, limit, per, direction, then, when } => {
            let period = match per {
                Per::Day => "day",
                Per::Week => "week",
                Per::Month => "month",
            };
            let mut rule = json!({"name": format!("{app} {limit} per {period}"), "match": {"app": app}, "action": {"type": "quota", "limit": limit.0, "period": period, "direction": direction.as_str()}});
            if let Some(rate) = then {
                rule["action"]["then_limit"] = json!(rate.0);
            }
            add_rule(&c, with_schedule(rule, &when)?, when.confirm)?
        }
        Cmd::Add { rule, confirm } => {
            let rule: Value = serde_json::from_str(&rule).context("rule must be JSON")?;
            add_rule(&c, rule, confirm)?
        }
        Cmd::Confirm { id } => {
            let r = c.call("POST", &format!("/api/rules/{id}/confirm"), None)?;
            if r.is_null() {
                bail!("no rule #{id}: the change was probably undone already");
            }
            println!("kept rule #{id}: {}", describe_rule(&r));
        }
        Cmd::Rm { id, dry_run: true } => preview(&c, json!({ "op": "remove", "id": id }))?,
        Cmd::Rm { id, dry_run: false } => {
            c.call("DELETE", &format!("/api/rules/{id}"), None)?;
            println!("removed rule #{id}");
        }
        Cmd::Enable { id, confirm } => set_enabled(&c, id, true, confirm)?,
        Cmd::Disable { id, confirm } => set_enabled(&c, id, false, confirm)?,
        Cmd::Pause | Cmd::Resume => {
            let paused = matches!(cli.cmd, Cmd::Pause);
            c.call("POST", "/api/pause", Some(json!({ "paused": paused })))?;
            println!(
                "{}",
                if paused { "all rules paused (resume with `nwl resume`)" } else { "rules resumed" }
            );
        }
        Cmd::Network { set } => {
            let view = match set {
                None => c.get("/api/network")?,
                Some(m) => {
                    let metered = match m {
                        Treat::Metered => json!(true),
                        Treat::Unmetered => json!(false),
                        Treat::Auto => Value::Null,
                    };
                    c.call("PUT", "/api/network", Some(json!({ "metered": metered })))?
                }
            };
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&view)?);
            } else {
                print_network(&view);
            }
        }
        Cmd::Usage { days } if cli.json => raw(&format!("/api/usage?days={days}"))?,
        Cmd::Usage { days } => {
            let usage = c.get(&format!("/api/usage?days={days}"))?;
            let mut totals: std::collections::BTreeMap<String, (String, u64, u64)> = Default::default();
            for day in usage.as_array().into_iter().flatten() {
                for a in day["apps"].as_array().into_iter().flatten() {
                    let e = totals.entry(a["app"].as_str().unwrap_or("").to_string()).or_insert((
                        a["name"].as_str().unwrap_or("").to_string(),
                        0,
                        0,
                    ));
                    e.1 += u(&a["down"]);
                    e.2 += u(&a["up"]);
                }
            }
            let mut rows: Vec<_> = totals.into_values().collect();
            rows.sort_by_key(|r| std::cmp::Reverse(r.1 + r.2));
            let rows: Vec<Vec<String>> = rows
                .into_iter()
                .map(|(name, d, up)| vec![name, format_bytes(d), format_bytes(up), format_bytes(d + up)])
                .collect();
            println!("last {days} days\n");
            table(&["APP", "DOWN", "UP", "TOTAL"], &rows, &[1, 2, 3]);
        }
        Cmd::History { range, app, csv } => {
            let mut query = format!("range={}", encode(&range));
            if let Some(a) = &app {
                query += &format!("&app={}", encode(a));
            }
            if csv {
                print!("{}", c.get_text(&format!("/api/history.csv?{query}"))?);
                return Ok(());
            }
            let h = c.get(&format!("/api/history?{query}"))?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&h)?);
                return Ok(());
            }
            let points = h["points"].as_array().cloned().unwrap_or_default();
            let ups: Vec<u64> = points.iter().map(|p| u(&p["up"])).collect();
            let downs: Vec<u64> = points.iter().map(|p| u(&p["down"])).collect();
            let (up, down) = (ups.iter().sum::<u64>(), downs.iter().sum::<u64>());
            let who = app.as_deref().map_or("all traffic".to_string(), |a| a.to_string());
            println!("{range}: {who}  down {}  up {}\n", format_bytes(down), format_bytes(up));
            println!("down |{}|", bars(&downs, 72));
            println!("up   |{}|\n", bars(&ups, 72));
            if app.is_none() {
                let rows: Vec<Vec<String>> = h["apps"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .take(15)
                    .map(|a| {
                        vec![
                            a["name"].as_str().unwrap_or("").to_string(),
                            format_bytes(u(&a["down"])),
                            format_bytes(u(&a["up"])),
                            format_bytes(u(&a["down"]) + u(&a["up"])),
                        ]
                    })
                    .collect();
                if !rows.is_empty() {
                    table(&["APP", "DOWN", "UP", "TOTAL"], &rows, &[1, 2, 3]);
                }
            }
        }
        Cmd::Remotes { app, limit } => {
            let mut path = format!("/api/remotes?limit={limit}");
            if let Some(a) = &app {
                path += &format!("&app={}", encode(a));
            }
            let remotes = c.get(&path)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&remotes)?);
                return Ok(());
            }
            let list = |v: &Value| -> String {
                v.as_array()
                    .into_iter()
                    .flatten()
                    .map(|x| x.to_string().trim_matches('"').to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let rows: Vec<Vec<String>> = remotes
                .as_array()
                .into_iter()
                .flatten()
                .map(|r| {
                    let apps: Vec<String> = r["apps"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .map(|a| a.rsplit(['/', '\\']).next().unwrap_or(a).to_string())
                        .collect();
                    let mut row = vec![
                        r["host"].as_str().unwrap_or("").to_string(),
                        r["ip"].as_str().unwrap_or("").to_string(),
                        format_bytes(u(&r["down"])),
                        format_bytes(u(&r["up"])),
                        list(&r["protocols"]),
                        list(&r["ports"]),
                        r["open_connections"].to_string(),
                    ];
                    if app.is_none() {
                        row.push(apps.join(","));
                    }
                    row
                })
                .collect();
            let mut headers = vec!["HOST", "IP", "DOWN", "UP", "PROTO", "PORTS", "OPEN"];
            if app.is_none() {
                headers.push("APPS");
            }
            if rows.is_empty() {
                println!("no traffic to remote hosts yet");
            } else {
                table(&headers, &rows, &[2, 3, 6]);
            }
        }
        Cmd::Ask { set, system_services } => {
            if set.is_some() || system_services.is_some() {
                let mut settings = c.get("/api/settings")?;
                if let Some(set) = set {
                    settings["ask_new_apps"] = json!(matches!(set, OnOff::On));
                }
                if let Some(system) = system_services {
                    settings["ask_system_services"] = json!(matches!(system, OnOff::On));
                }
                c.call("PUT", "/api/settings", Some(settings))?;
            }
            let settings = c.get("/api/settings")?;
            let on = settings["ask_new_apps"] == true;
            println!("ask before new apps use the network: {}", if on { "on" } else { "off" });
            if on {
                let system = settings["ask_system_services"] == true;
                println!("  system services too: {}", if system { "yes" } else { "no (they are allowed)" });
            }
            let prompts = c.get("/api/prompts")?;
            for p in prompts.as_array().into_iter().flatten() {
                println!(
                    "  waiting: {}  ({})",
                    p["name"].as_str().unwrap_or(""),
                    p["app"].as_str().unwrap_or("")
                );
            }
        }
        Cmd::Answer { app, answer, lasting } => {
            let prompts = c.get("/api/prompts")?;
            let found = prompts.as_array().into_iter().flatten().find(|p| {
                p["app"].as_str() == Some(app.as_str())
                    || p["name"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(&app))
            });
            let Some(p) = found else { bail!("no app called {app:?} is waiting; see `nwl ask`") };
            let answer = match (answer, lasting) {
                (AnswerArg::Allow, None) => json!("allow"),
                (AnswerArg::Once, None) => json!("once"),
                (AnswerArg::Block, None) => json!("block"),
                (AnswerArg::Allow, Some(secs)) => json!({ "allow_for": secs }),
                (AnswerArg::Block, Some(secs)) => json!({ "block_for": secs }),
                (AnswerArg::Once, Some(_)) => bail!("`once` lasts until nwld restarts; use `allow --for`"),
            };
            c.call("POST", "/api/prompts/answer", Some(json!({ "app": p["app"], "answer": answer })))?;
            let said = match (&answer, lasting) {
                (Value::String(word), _) => word.clone(),
                (_, Some(secs)) => format!(
                    "{} for {secs} s, then asked again",
                    if answer.get("allow_for").is_some() { "allowed" } else { "blocked" }
                ),
                _ => answer.to_string(),
            };
            println!("{}: {said}", p["name"].as_str().unwrap_or(""));
        }
        Cmd::Preset { action, name } => {
            use nwl_core::presets::{Preset, PRESETS};
            let rules: Vec<Rule> = serde_json::from_value(c.get("/api/rules")?)?;
            let Some(action) = action else {
                for p in &PRESETS {
                    let added = rules.iter().filter(|r| p.owns(r)).count();
                    let status = if added == 0 { String::new() } else { format!("  [{added} rules added]") };
                    println!(
                        "{:<16} {}{status}\n  {}\n  covers {}\n",
                        p.id,
                        p.name,
                        p.description,
                        p.app_labels().join(", ")
                    );
                }
                return Ok(());
            };
            let name = name.ok_or_else(|| anyhow::anyhow!("which preset? see `nwl preset`"))?;
            let preset =
                Preset::find(&name).ok_or_else(|| anyhow::anyhow!("no preset {name:?}; see `nwl preset`"))?;
            match action {
                PresetAction::Add => {
                    let backup = json!({
                        "format": nwl_core::api::BACKUP_FORMAT,
                        "version": nwl_core::api::BACKUP_VERSION,
                        "rules": preset.rules(),
                    });
                    let r = c.call("POST", "/api/import?mode=merge", Some(backup))?;
                    println!("{}: added {} rules ({} already there)", preset.name, r["rules"], r["skipped"]);
                }
                PresetAction::Remove => {
                    let owned: Vec<&Rule> = rules.iter().filter(|r| preset.owns(r)).collect();
                    for r in &owned {
                        c.call("DELETE", &format!("/api/rules/{}", r.id), None)?;
                    }
                    println!("{}: removed {} rules", preset.name, owned.len());
                }
            }
        }
        Cmd::Export => raw("/api/export")?,
        Cmd::Dashboard { print } => {
            let grant = nwl_core::local_auth::request(nwl_core::local_auth::Kind::Login)
                .map_err(anyhow::Error::msg)?;
            let url = format!("{}/login?code={}", c.base, grant.secret);
            if print || !open_browser(&url) {
                println!("{url}");
                eprintln!("(this link signs a browser in once, within a minute)");
            }
        }
        Cmd::Simulate { app, remote, domain, port, udp, uid } => {
            let req = nwl_core::api::SimulateRequest {
                app,
                remote,
                domain,
                port,
                local_port: None,
                protocol: udp.then_some(nwl_core::model::Protocol::Udp),
                uid,
            };
            let v = c.call("POST", "/api/simulate", Some(serde_json::to_value(&req)?))?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                println!("{}", clean(v["verdict"].as_str().unwrap_or("?")));
                for n in v["notes"].as_array().into_iter().flatten() {
                    println!("note      {}", clean(n.as_str().unwrap_or("")));
                }
                for r in v["rules"].as_array().into_iter().flatten() {
                    let mark = if r["applies"] == true { "*" } else { " " };
                    println!(
                        "{mark} {:>4}  {:<24}  {}",
                        r["rule"].as_u64().unwrap_or(0),
                        clean(r["name"].as_str().unwrap_or("")),
                        clean(r["outcome"].as_str().unwrap_or(""))
                    );
                    if let Some(gap) = r["not_enforced"].as_str() {
                        println!("        NOT ENFORCED on this system: {}", clean(gap));
                    }
                }
            }
        }
        Cmd::Capabilities if cli.json => raw("/api/capabilities")?,
        Cmd::Capabilities => {
            let v = c.get("/api/capabilities")?;
            println!("monitor   {}", clean(v["monitor"].as_str().unwrap_or("?")));
            println!("enforcer  {}", clean(v["enforcer"].as_str().unwrap_or("?")));
            for section in ["monitoring", "enforcement"] {
                println!("\n{section}");
                for cap in v[section].as_array().into_iter().flatten() {
                    let support = match cap["support"].as_str().unwrap_or("") {
                        "yes" => "yes",
                        "partial" => "partly",
                        "simulated" => "demo",
                        _ => "NO",
                    };
                    println!("  {support:<6}  {}", clean(cap["name"].as_str().unwrap_or("")));
                    if let Some(d) = cap["detail"].as_str() {
                        println!("          {}", clean(d));
                    }
                    if let Some(t) = cap["evidence"].as_str() {
                        println!("          tested: {}", clean(t));
                    }
                }
            }
            if let Some(d) = v["packet_driver"].as_object() {
                let state = d["state"].as_str().unwrap_or("?").replace('_', " ");
                println!("\npacket driver (optional)\n  {}", clean(&state));
                if let Some(problem) = v["packet_driver"]["problem"].as_str() {
                    println!("          {}", clean(problem));
                }
                if state == "not installed" {
                    println!("          as administrator: nwld --install-driver, or Settings in the app");
                }
            }
        }
        Cmd::Whoami => {
            let v = c.get("/api/session")?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                println!(
                    "{} ({})",
                    clean(v["user"].as_str().unwrap_or("?")),
                    v["role"].as_str().unwrap_or("?")
                );
            }
        }
        Cmd::Access { viewers, members, admin_groups } => {
            let mut settings = c.get("/api/settings")?;
            if viewers.is_some() || members.is_some() || admin_groups.is_some() {
                if let Some(v) = viewers {
                    settings["local_viewers"] = json!(matches!(v, OnOff::On));
                }
                if let Some(v) = members {
                    settings["local_members"] = json!(matches!(v, OnOff::On));
                }
                if let Some(g) = admin_groups {
                    settings["admin_groups"] = json!(g);
                }
                settings = c.call("PUT", "/api/settings", Some(settings))?;
            }
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&settings)?);
            } else {
                let groups: Vec<&str> = settings["admin_groups"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|g| g.as_str())
                    .collect();
                println!("may change rules: root, administrators and members of: {}", groups.join(", "));
                let viewers = settings["local_viewers"] == true;
                let members = settings["local_members"] == true && cfg!(unix);
                println!(
                    "other local accounts: {}",
                    if members {
                        "may watch, and block, limit or set quotas on their own traffic"
                    } else if viewers {
                        "may watch (read-only)"
                    } else {
                        "no access"
                    }
                );
            }
        }
        Cmd::Import { file, merge } => {
            let text = if file.as_os_str() == "-" {
                let mut s = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)?;
                s
            } else {
                std::fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?
            };
            let backup: Value = serde_json::from_str(&text).context("the file is not JSON")?;
            let mode = if merge { "merge" } else { "replace" };
            let r = c.call("POST", &format!("/api/import?mode={mode}"), Some(backup))?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else if merge {
                println!("added {} rules ({} already present)", r["rules"], r["skipped"]);
            } else {
                println!("restored {} rules", r["rules"]);
            }
        }
        Cmd::Events => {
            let events = c.get("/api/events")?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&events)?);
                return Ok(());
            }
            for e in events.as_array().into_iter().flatten() {
                let mut fields = e.as_object().cloned().unwrap_or_default();
                let kind =
                    fields.remove("kind").and_then(|k| k.as_str().map(String::from)).unwrap_or_default();
                fields.remove("id");
                fields.remove("time");
                let detail: Vec<String> =
                    fields.iter().map(|(k, v)| format!("{k}={}", v.to_string().trim_matches('"'))).collect();
                println!("#{:<4} {kind:<22} {}", e["id"], detail.join(" "));
            }
        }
    }
    Ok(())
}

/// Percent-encodes a query parameter value.
fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod clean_tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("30m"), Ok(1800));
        assert_eq!(parse_duration("1h30m"), Ok(5400));
        assert_eq!(parse_duration("3d"), Ok(259_200));
        assert_eq!(parse_duration("90s"), Ok(90));
        for bad in ["", "10", "5x", "30s", "h", "400d"] {
            assert!(parse_duration(bad).is_err(), "{bad}");
        }
    }

    /// Every command parses and its arguments can be read; catches clashes
    /// such as a subcommand argument named like a global flag (which made
    /// `nwl add` abort).
    #[test]
    fn command_line_is_consistent() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
        let cli = Cli::try_parse_from(["nwl", "--json", "add", r#"{"action":{"type":"block"}}"#]).unwrap();
        assert!(cli.json);
        assert!(matches!(cli.cmd, Cmd::Add { rule, .. } if rule.starts_with('{')));
        let cli = Cli::try_parse_from(["nwl", "block", "--confirm", "1m", "x"]).unwrap();
        assert!(matches!(cli.cmd, Cmd::Block { when, .. } if when.confirm.confirm == Some(60)));
        assert!(Cli::try_parse_from(["nwl", "enable", "3", "--confirm", "5s"]).is_err());
        assert!(Cli::try_parse_from(["nwl", "enable", "3", "--confirm", "2h"]).is_err());
    }

    #[test]
    fn control_characters_are_removed() {
        let mut v = json!({"name": "evil\u{1b}]0;pwned\u{7}", "list": ["ok", "a\u{1b}[2J"], "n": 1});
        clean_value(&mut v);
        assert_eq!(v["name"], "evil\u{FFFD}]0;pwned\u{FFFD}");
        assert_eq!(v["list"][1], "a\u{FFFD}[2J");
        assert_eq!(v["list"][0], "ok");
    }
}
