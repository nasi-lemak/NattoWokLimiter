# Architecture

How NattoWok Limiter is put together, and the rules the code keeps. For what each platform can do,
see [PLATFORM-CAPABILITIES.md](PLATFORM-CAPABILITIES.md); for who may do what,
[SECURITY-MODEL.md](SECURITY-MODEL.md).

## Pieces

```
                 ┌──────────────────────── nwld (root / LocalSystem) ─────────────────────────┐
                 │                                                                             │
  kernel ──────▶ │  Monitor ──▶ Snapshot ──▶ Engine ──▶ Policy ──▶ Enforcer ──────────────────│──▶ kernel
  (sockets,      │  (sock_diag,             accounting, quotas,     (nftables + cgroups,       │   (firewall,
   counters)     │   eBPF, IP Helper)       rules, events, store     WFP + packet driver/QoS)  │    limits)
                 │                              │                                              │
                 │   sign-in channel ───────────┤ sessions                                     │
                 │   (Unix socket / pipe)       │                                              │
                 │                         HTTP API + SSE + web dashboard (127.0.0.1:7657)     │
                 └──────────────────────────────┬──────────────────────────────────────────────┘
                                                │
                 nattowok-limiter (desktop) ────┼──── browser ──── nwl (CLI)
```

| Crate | Role | I/O |
|-------|------|-----|
| `nwl-core` | Data model, rule engine (matching, precedence, schedules, network conditions), accounting, quotas, history, DNS cache, API types, the client side of the sign-in channel | none, except `local_auth` |
| `nwl-platform` | Backends: a `Monitor` (observe) and an `Enforcer` (apply) per OS; app names and icons; network detection; `winplan` (the Windows plan, pure so it is tested everywhere) | kernel, OS APIs |
| `nwld` | The daemon: engine loop, persistence, API, sign-in channel, Windows service | all |
| `nwl` | CLI | HTTP |
| `nwl-gui` | Desktop app (`nattowok-limiter`), also compiled to WebAssembly as the web dashboard | HTTP |
| `xtask` | `cargo xtask web` builds the dashboard into `crates/nwld/web/`, embedded in `nwld` | build only |

## The daemon at run time

Processes (Linux, run as root by systemd): the **helper** keeps root and owns the `Monitor`, the
`Enforcer` and the DNS watcher; the **worker** (the same binary, started as the `nwld` account
with fd 3 connected to the helper) runs everything below, using stand-ins that send `snapshot`,
`apply`, `close`, `clear` and `dns` requests to the helper (`nwld/src/privsep.rs`, see
[SECURITY-MODEL.md](SECURITY-MODEL.md#privilege-separation-linux)). Elsewhere, or without the
`nwld` account, it is one process.

Threads and tasks (of the worker, or the single process):

* **engine** (one thread): every interval (1 s): `Monitor::snapshot` → `Engine::ingest` (rates,
  totals, quotas, history, events, ask-mode prompts) → `Enforcer::apply(Engine::policy())` →
  record the result → close connections a block now covers → broadcast the overview to SSE
  clients. Between ticks it answers wake-ups (`Reapply` after an API change, `Close`, `Shutdown`).
* **tokio runtime**: the HTTP API and SSE stream, and the sign-in channel listeners.
* **network**: watches which network the machine is on (metered, named), updates the engine.
* **dns** (Linux): DNS answers into the DNS cache, read from a raw socket by the root helper
  and collected from it every half second (or read directly in one-process mode).
* **domains**: looks up the domains rules name, so domain rules work without watching answers.
* **resolver-N** (4): reverse lookups for connection host names (off with `--no-resolve`).
* **fingerprints**: SHA-256 of program files for fingerprints, off the engine thread.

The engine is behind one `Mutex`. API handlers take it briefly to read or change state, then wake
the engine. The engine thread copies the policy under the lock and applies it without (`nft`,
PowerShell, or the helper), with versioned policies so an older one can't overwrite a newer one;
periodic saves are serialized under the lock and written after it (A-10).

## Rules and precedence

One semantic model on every platform (`nwl_core::rules`):

1. Rules are an ordered list. Disabled rules, rules outside their schedule and rules whose network
   condition doesn't hold are left out (`RuleSet::effective_at`).
2. **Access rules** (`allow`, `block`): the first one that matches a connection decides it.
3. **Limits**: every matching limit applies (they don't stop evaluation).
4. **Quotas** count every matching connection; once used up, the quota blocks matching traffic,
   unless an earlier access rule already decided it. A quota with `then_limit` blocks nothing:
   once used up, the engine adds a limit with the quota's match (id 2^49 + the quota's id), which
   like every limit applies whatever access rule matched. Enforcers only ever see a limit.
5. Rules waiting for an answer in ask mode are placed first, as blocks.

A backend that can't express part of a rule doesn't approximate it: it reports a *gap* for that
rule, which the API, CLI and app show (see the capability matrix).

## Enforcement lifecycle

* **Linux**: processes of apps named by rules are moved into a child cgroup `nwl-<app>-<hash>`
  *inside their own cgroup* (systemd units and app scopes still own them). One nftables table
  (`inet nattowok`) is rendered from the rules and loaded as a single transaction: loopback,
  essential traffic, limits, exhausted quotas, access rules. The table is re-checked every 10 s
  and reinstalled if someone removed or changed it. `clear` deletes the table and returns
  processes to their original cgroups.
* **Windows**: `winplan` turns rules into filters of the Windows Filtering Platform (WFP) and QoS
  policies (data). `windows/wfp.rs` installs the filters in one transaction, in a sublayer of our
  own, with weights that follow the rule order; they are persistent, so rules hold while the service
  restarts. Filters that hold unknown programs for "ask" belong to a session that ends with the
  process. Filters are re-checked every 10 s. With the packet driver, limits go through
  `windows/divert.rs`, which queues packets in `shaper` (pure token buckets); without it a fixed
  script installs QoS policies as a new generation (`NattoWokLimiter g<time> …`), checks them, then
  removes older ones. Retries back off up to 60 s.
* **Windows traces** (`windows/etw.rs`): one session on the kernel's network events feeds the byte
  counts (`tcpetw`, `udpetw`), one on the DNS client names addresses (`dnsetw`).
* Status tracks the last successful application, since when it has been failing, and gaps.

## Sign-in and sessions

See [SECURITY-MODEL.md](SECURITY-MODEL.md#authentication-and-roles). In short: clients get a
session token from a channel where the OS identifies them (Unix socket peer credentials, named
pipe client token); the browser gets a one-time code and a cookie. Roles are viewer, member (blocks, limits and quotas on the caller's own uid, owned and
checked by the daemon; Unix) and admin.

## Persistence

JSON files in the state directory (`/var/lib/nattowok-limiter`, `%ProgramData%\NattoWokLimiter`):
`rules.json`, `settings.json`, `quotas.json`, `usage.json`, `history.json`, `known_apps.json`,
`identities.json`, `network.json` (network choices). Rules and settings are saved on every change; statistics every
30 s and at shutdown. Each save writes a private temporary file, syncs it, keeps the previous
version as `.bak` and renames; the directory is synced. Loading falls back to `.bak`, and a file
that can't be read is set aside, never fatal. An exclusive lock (`nwld.lock`) keeps a second
daemon off the same state.

SQLite (WAL) for history and usage is under evaluation (backlog B-19); the JSON files would stay for
rules and settings.

## Invariants

* No user-controlled text becomes code or a shell command (nftables script built from typed
  values; Windows data only as parameters).
* Only NattoWok Limiter's own kernel objects are touched.
* The daemon never reports enforcement it didn't achieve.
* Monitoring never blocks: eBPF programs only count and always allow.
* Every collection fed by the network or by apps is bounded.
* A failed update leaves the previous policy in force.
