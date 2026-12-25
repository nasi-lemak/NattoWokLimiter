# Repository audit

Audit of the whole repository (all crates, platform backends, API, GUI, packaging, CI and docs),
started 2026-12-10 for the architecture, security and enforcement overhaul. Four independent
read-only reviews (daemon API security, Linux backend, Windows backend, engine/rules/persistence)
were merged here; findings reported by more than one review share one ID.

Each finding: **ID**, severity, evidence (file:line at commit `5264adf`), affected components,
proposed fix, acceptance criteria, and status. Status values:

* **open**: not started.
* **fixed (tested)**: changed, with an automated test that fails without the fix.
* **fixed (CI)**: changed and checked on a real platform in CI (e.g. a Windows runner).
* **fixed (unverified)**: changed, but the behaviour can only be confirmed on a real machine.
* **mitigated**: risk reduced, not removed; see the note.
* **accepted**: documented limitation, no change planned now.

Progress on each item is tracked in [IMPROVEMENT-BACKLOG.md](IMPROVEMENT-BACKLOG.md); this file
keeps the evidence.

## Status (updated as fixes land)

| ID | Status | Commit | How it was checked |
|----|--------|--------|--------------------|
| A-01 | fixed (CI, green at 9595bf0) | 3ccfc74, 53ff081 | unit test `data_never_reaches_script_code`; Windows CI installs a block and a QoS limit for a path holding every PowerShell quote mark and `$(…)`, and reads them back unchanged |
| A-02 | fixed (CI) | dff17a3 | API tests (every route needs a session; viewers can't mutate; cross-site refused); Linux and Windows CI: 401 without a session, `nwl whoami` |
| A-03 | mitigated | fe90f83 | blocks, exhausted quotas and "ask" now close already-open connections (engine test). Limits still don't apply to sockets opened before the app's process was placed; documented |
| A-04 | fixed (tested) | dff17a3 | `untrusted_entries_are_contained` |
| A-05 | fixed (tested) | dff17a3 | CSP, `nosniff`, `X-Frame-Options`, icon `sandbox` CSP; Playwright check that the dashboard still loads |
| A-07 | fixed (tested) | dff17a3 | FIFO and oversized entries in `untrusted_entries_are_contained` |
| A-06 | fixed (CI, green at 9595bf0) | a26e5c4 | the service refuses a state folder that is a link or owned by another account, then sets a protected ACL (SYSTEM, Administrators); Windows CI reads the ACL back |
| A-08 | fixed (CI, green at 9595bf0) | 3ccfc74, 53ff081 | staged generations; Windows CI checks that deleting one rule removes only its objects |
| A-09 | fixed (tested) | 3225c0c, eee02c4 | rules are filters of the Windows Filtering Platform with weights in rule order; `filters_decide_what_the_rules_say` compares them with the rule engine, Windows CI connects through an allow above a block (`windows_enforce`) |
| A-10 | fixed (tested) | 87b1fba, 1b1cf00 | the enforcer runs outside the engine lock on an owned policy copy; re-apply requests coalesced (unit test); periodic saves are serialized under the lock and written after it (`saves_are_prepared_then_written`). Rule changes still save the small rules file under the lock |
| A-11 | fixed (tested) | fe90f83 | shared runner with deadline and kill |
| A-12 | fixed (tested) | dff17a3 | `damaged_file_falls_back_to_backup`, `unreadable_without_backup_starts_empty` |
| A-13 | fixed (tested) | fe90f83 | real-kernel harness deletes the table and checks it is reinstalled and reported |
| A-14 | fixed (tested) | fe90f83 | real-kernel harness blocks a client in a `\x2d`-escaped cgroup; unusable names become per-rule gaps |
| A-15 | fixed (tested) | dff17a3 | `second_instance_is_refused`; manual run |
| A-16 | fixed (tested) | fe90f83, 3ccfc74, acb5c7c, 3225c0c | essential-traffic safelist on Linux (harness checks it loads) and Windows (`a_computer_stays_on_the_network`, unit); `nwld --clear`; ask mode skips system services unless asked to (`system_services_are_not_held_unless_asked`) |
| A-18 | fixed (tested) | 3ccfc74, a773b73 | the engine's persisted known programs go to the Windows plan, so rules cover programs seen before a restart; a program never seen is still reported per rule (an exact path in the rule is installed as is) |
| A-17 | fixed (tested) | 8cf85cf | answers believed only for this host's own queries; `believes_only_answers_to_our_queries` (real kernel) ignores forged and unsolicited answers; names validated and capped |
| A-19 | fixed (tested) | 029ef9c, 6d7906f | a real-time ETW session on the kernel network provider counts UDP payload bytes per process and port, including sockets closed between samples; Windows CI sends real loopback UDP and checks exact counts. Needs Administrator (the service has it); headers aren't counted |
| A-20 | fixed (tested) | 51329e4 | `a_missing_reading_does_not_count_the_socket_again`; failed eBPF reads are "no reading" |
| A-21 | mitigated | 51329e4 | `an_old_socket_seen_late_is_baselined`: a late socket holding more than the interfaces moved is baselined; smaller ones are still counted |
| A-22 | fixed (tested) | d06165a | `new_apps_wait_for_an_answer` checks no new-app event and nothing remembered |
| A-23 | fixed (tested) | d06165a | quick block and "Block" answer at index 0; `usage_rates_and_app_rules` checks an earlier allow shows the app unblocked |
| A-24 | fixed (tested) | ec2750e | `schedules_run_while_traffic_cant_be_read` |
| A-25 | mitigated | e7c67f9 | unchanged files aren't rewritten (`unchanged_state_is_not_rewritten`); quota usage saved every 10 s, history every 5 min and at shutdown. A crash still loses up to 10 s of usage and 5 min of history |
| A-26 | fixed (tested) | fa97f71 | each direction is decided by the first allow/block rule covering it, used-up quotas first, as nftables does (`each_direction_is_decided_like_the_firewall_does`, simulator test). On Windows too since 3225c0c |
| A-27 | fixed (tested) | 7055795 | usage is dropped when the rule under its id matches other traffic, has another period or isn't a quota; a new cap or name keeps it (`usage_stays_with_the_traffic_it_counted`) |
| A-28 | fixed (tested) | 9b4ac41 | `domains` + `remote` now both must hold: only answers inside the networks are used (`domain_rules_become_addresses`) |
| A-30 | mitigated | 7ddb6e2 | uploads are queued (tc HTB class per limit, tagged by nftables `meta priority`) on interfaces still on default queueing: kernel harness in its own network namespace measures TCP 1.00–1.04 MB/s and UDP 0.97 MB/s for 1 MB/s with no send errors, leaves a foreign qdisc alone and leaves nothing after clear. Downloads are still policed (no IFB); interfaces with their own queueing keep upload policing, reported in status |
| A-31 | fixed (tested) | fe90f83 | probe at start; without support app rules are gaps |
| A-33 | fixed (tested) | 3ccfc74 | `ExecStopPost`, prerm, rpm script; manual: `kill -9` then `nwld --clear` removes the table |
| A-29 | mitigated | 964edec | domain rules are resolved again only when the DNS cache gains or loses a name (`cache_and_patterns` checks the generation); answers last at least 5 minutes, so address changes (and nft rebuilds, which reset limit buckets) are rate-bounded. Rebuilds aren't incremental |
| A-32 | mitigated | f94051a | a rule whose app runs only in another network namespace reports it as not controlled (`apps_only_in_a_container_are_reported`). Containers and forwarded traffic still aren't filtered |
| A-34 | fixed (CI, green at 9595bf0) | 3ccfc74, 53ff081 | failure actions; uninstall leaves no rules (Windows CI); rules kept over shutdown (needs a real machine to observe) |
| A-35 | mitigated | 3ccfc74, 352a9d2, ece9a4a | with the packet driver a rule is one rate, whatever it matches (Windows CI: two downloads of one app together). Without it a limit matching several programs is reported per rule ("applies to each of its N programs separately"; `a_limit_on_several_programs_says_each_gets_the_rate`) |
| A-36 | fixed (CI, green at 9595bf0) | 3ccfc74, 53ff081 | non-ASCII quote marks in the Windows CI path |
| A-38 | fixed (CI) | ec2750e | `systemd-analyze security` 9.0 → 5.6; the packages CI job checks eBPF and nftables work under the unit (green at ec2750e) |
| A-39 | fixed | d06165a, ed668e4, e7673ef | `ids_and_sizes_are_bounded`: 2000 rules, 256-byte texts, 256-entry lists; fingerprints only for regular files up to 2 GiB, pipes refused without blocking (`hashes_and_rehashes_on_change`). Per-app state bounded (`per_app_state_is_bounded`, `programs_past_the_limit_are_added_up`): 50,000 known programs and fingerprints (programs whose file is gone are forgotten first, hourly at most), 500 apps waiting for an answer, 1000 programs per history bucket and usage day (the rest added up as "(other programs)", nothing lost), caches pruned to active apps; each limit reached is reported once in the status. Past a limit newer programs aren't remembered, asked about or reported as new: the bound wins over completeness |
| A-37 | fixed (CI) | dff17a3 | files `0600`; `.deb` CI checks the state directory is `700` |
| A-40 | fixed (tested) | dff17a3 | entries are scoped to their owner's home |
| A-41 | mitigated | d06165a | `period_keys` (small step back keeps the period), `a_clock_briefly_far_ahead_keeps_the_history`; DST/time zone untested |
| A-42 | mitigated | 0880c71 | closed sockets keep their owner's start time; a reused pid leaves the bytes unattributed (`a_reused_pid_is_not_the_old_owner`). Not changed: the microsecond window in cgroup sync between reading a process and moving it |
| A-43 | fixed | 3ccfc74 | `panic = "abort"` in release builds |
| A-44 | fixed (tested) | d06165a | ids at or above 2^48 are reassigned (`ids_and_sizes_are_bounded`) |
| A-45 | fixed (tested) | dff17a3 | `control_characters_are_removed` |
| A-46 | fixed (tested) | d06165a | `csv_fields_are_never_formulas` |
| A-47 | fixed (tested) | dff17a3 | `browser_login_and_cross_site` |
| A-48 | fixed (tested) | ec2750e | `stays_under_the_cap` (4 MiB, one older file) |
| A-49 | mitigated | 595d6d1 | only programs inside the Windows and Program Files folders (after resolving links) are parsed (`windows_paths_inside_protected_folders`; `only_programs_in_protected_folders_are_read` on Windows CI). Others show their file name and no icon (B-12.5) |
| A-50 | fixed (tested) | a6854ad | legacy-attached `nwl_*` programs are detached at start; linked ones are untouched (`stale_legacy_programs_are_detached`, real kernel as root; the legacy path itself was exercised on a 5.7+ kernel, not on an old one) |
| A-51 | fixed (tested) | 4c23394 | app cgroups carry a `trusted.` xattr mark; cleanup and sync skip unmarked `nwl-*` cgroups (`cleanup_only_touches_cgroups_nwld_made`, real-kernel `linux_enforce` as root) |
| A-52 | mitigated | 369a15f | roaming, over or near the data limit count as metered (`roaming_and_data_limits_count_as_metered`, runs on Windows CI). A VPN's own profile still decides |
| A-53 | mitigated | d06165a | saturating rate, quota and warning arithmetic; user values are not capped |
| A-54 | mitigated | d06165a | rules built from an app path escape `*`, `?`, `[`; name-only identities still match any process of that name |
| A-56 | fixed (tested) | 87b1fba | `command_line_is_consistent` fails on the old code |
| A-55 | mitigated | 3ccfc74 | Windows firewall/QoS output is now checked in CI; Linux with an existing connection isn't |
| G-01 | fixed (tested) | 3184e95, 6c23782 | [PLATFORM-CAPABILITIES.md](PLATFORM-CAPABILITIES.md); `GET /api/capabilities`, `nwl capabilities`, dashboard; `every_backend_answers_every_capability_once` |
| G-03 | fixed | | [SECURITY-MODEL.md](SECURITY-MODEL.md) |
| G-04 | fixed | e8ee4a6 | renamed to `nattowok-limiter` (binary, launcher, icons, packages) |

Every other finding is **open**. "(CI)" results are confirmed once the commit's CI run is green.

## Critical

### A-01 PowerShell injection in Windows enforcement (local privilege escalation)
* **Evidence:** `nwl-platform/src/winplan.rs:32-34` quotes strings as `'…'` and only doubles ASCII
  `'`. PowerShell also ends single-quoted strings at U+2018–U+201B. Rule names
  (`display_name`, `:188-194`) and program paths are interpolated into a script run as SYSTEM
  (`windows/mod.rs:422`). Combined with A-02, any local user could run code as SYSTEM via a rule
  named `x’; Start-Process cmd; ’`.
* **Components:** nwl-platform (winplan, windows), nwld API.
* **Fix:** never interpolate untrusted text into script source: ship all data as base64-encoded
  UTF-8 JSON (base64 has no quote characters) decoded inside a fixed script; restrict rule names
  to printable characters; reject control characters in patterns.
* **Acceptance:** a rule whose name and program path contain `’ ‘ ‚ ‛ ' " $ \` and newlines
  produces a script with none of those characters outside the base64 payload; CI on Windows
  installs such a rule and finds it in `Get-NetFirewallRule` with the exact name.
* **Status:** see backlog SEC-01.

### A-02 The local API has no authentication or authorization
* **Evidence:** `nwld/src/api.rs:102-112` (`guard` checks only the Host header and the presence of
  `X-NWL-Client`); `nwld/src/main.rs:271` ("the API has no authentication yet").
* **Impact:** any local user, sandboxed app sharing the network namespace, or process can pause
  enforcement, replace all rules, answer "new app" prompts, read every user's connection history,
  and close any connection (SOCK_DESTROY as root).
* **Components:** nwld API, nwl CLI, nwl-gui (native and web), packaging.
* **Fix:** sessions issued over an OS-authenticated local channel (Unix socket with `SO_PEERCRED`
  on Linux; on Windows a named pipe whose client token is checked), with roles *viewer* and
  *admin*; bearer token for CLI/GUI; one-time login code → `HttpOnly; SameSite=Strict` cookie for
  the browser dashboard. Non-admin local users get no access by default.
* **Acceptance:** requests without a session get 401 on every `/api/*` route except a minimal
  health check; viewer sessions get 403 on every state-changing route; tests cover each route.
* **Status:** see backlog SEC-02.

### A-03 Already-open sockets escape app rules (block, limit, quota, ask)
* **Evidence:** nftables `socket cgroupv2` matches the cgroup a socket was *created* in;
  `nwl-platform/src/linux/cgroup.rs:116` only moves the process. `tests/linux_enforce.rs:221`
  waits 700 ms before connecting, so the test never covers it. Ask mode always lets the triggering
  connection through.
* **Components:** Linux backend, engine.
* **Fix:** after moving a process for a block, exhausted quota or held ("waiting") rule, destroy its
  existing sockets that the rule matches (`sockdiag::destroy`); report it. Long term: eBPF
  enforcement by socket cookie.
* **Acceptance:** root e2e test: an app with an established connection is blocked → the
  connection is closed and reconnects fail.
* **Status:** see backlog ENF-03.

## High

| ID | Finding | Evidence | Fix |
|----|---------|----------|-----|
| A-04 | `/api/icon` reads any file as root: a user `.desktop` entry with `Icon=/etc/shadow` is served | `nwl-platform/src/appinfo.rs:158-160`, `nwld/src/api.rs:399`, user dirs searched first `appinfo.rs:90-94` | only regular `.png`/`.svg` files ≤1 MiB under icon/pixmap directories after canonicalizing; user-supplied entries only describe that user's own executables |
| A-05 | Stored XSS through SVG icons on the dashboard origin; no CSP, `nosniff`, framing protection anywhere | `api.rs:402` | CSP `sandbox` on icons, `nosniff`, `Cross-Origin-Resource-Policy: same-origin`; dashboard CSP with `frame-ancestors 'none'` |
| A-06 | Windows state directory inherits ProgramData ACL: users can pre-create or plant files read/written by SYSTEM | `nwld/src/store.rs` `default_state_dir`, `.iss` has no `Permissions` | installer and service set a protected DACL (SYSTEM, Administrators full; Users read); refuse reparse points |
| A-07 | Catalog scan reads every `*.desktop` in every home under the engine lock: a FIFO blocks forever, a huge file exhausts memory | `appinfo.rs:116`, called from `engine.rs:553` | open non-blocking, require regular files, cap size and count |
| A-08 | Non-atomic Windows rule replacement: clears then re-adds; failure leaves partial state; retried every tick (flapping) | `winplan.rs:208-216`, `windows/mod.rs:458-461` | staged: add new generation, then remove old; on failure remove new, keep old; back off |
| A-09 | Windows: allow rules are never installed and first-match-wins isn't reproduced ("allow X; block all" = lockout of X) | `winplan.rs:69-78` | install only rules whose meaning Windows Firewall preserves; report the others as *not enforced* with the reason (WFP sublayer weights later) |
| A-10 | Engine lock held across slow work: `/proc` scan, `nft`/PowerShell processes, multi-MB saves; API handlers block tokio workers | `nwld/src/main.rs:120-129`, `linux/mod.rs:327-336`, `api.rs:192` | apply and save outside the lock on an owned policy snapshot; coalesce reapply wake-ups; timeouts on child processes |
| A-11 | No timeout on `nft`/PowerShell; a hung child freezes the daemon | `linux/mod.rs` `run_nft`, `windows/mod.rs` `run_powershell` | deadline + kill; read stderr on its own thread |
| A-12 | A corrupt or empty state file aborts startup (no fsync on save) → nothing enforced, crash loop | `engine.rs:151-181`, `store.rs:39,48-49` | fsync file and directory; keep `.bak`; quarantine corrupt statistics files and start empty with an event; load rules from backup |
| A-13 | Enforcement cache trusts memory, not the kernel: an external `flush ruleset` or a recreated cgroup silently disables rules while status says "Enforcing" | `linux/mod.rs:336` | periodically verify the table exists and cgroup ids are unchanged; reinstall |
| A-14 | Unsafe cgroup paths (systemd `\x2d` escapes) move processes to the root cgroup permanently | `cgroup.rs:111,103,144` | never move a process outside its original cgroup; skip with a warning |
| A-15 | No single-instance lock: a second `nwld` tears down the first one's cgroups before failing to bind | `linux/mod.rs:292`, `main.rs:298-340` | exclusive lock file before touching kernel state |
| A-16 | No safe-list for essential traffic and no emergency path: a global block drops DHCP, ICMPv6 neighbour discovery, PMTU; `--include-loopback` drops the API; ask mode holds system daemons | `nft.rs:82-84`, `engine.rs:558-566` | always-accept preamble (DHCP, ND/RA, PMTU, the API port); ask exempts root/system services; `nwld --clear`; recovery docs |
| A-17 | DNS answers are trusted from any packet with source port 53: anyone on the network can attach IPs to domain rules; names per IP unbounded; control characters in names | `dnswatch.rs:12-33`, `dns.rs:113-116,166,236` | accept answers only to queries seen leaving this host (ID + port), cap names per IP, validate labels |
| A-18 | Windows rules for apps that haven't run yet are silently not installed; known apps not persisted | `winplan.rs:57-60`, `windows/mod.rs:412` | warn per rule; persist known programs |
| A-19 | Windows UDP/QUIC traffic is never counted per app | `windows/mod.rs:350-376` | ETW kernel network provider (planned); show as unattributed until then |

## Medium

| ID | Finding | Evidence | Fix |
|----|---------|----------|-----|
| A-20 | Transient counter read failures restart the baseline, then a socket's lifetime bytes are counted again (false quota exhaustion) | `linux/ebpf.rs:529`, `linux/mod.rs:182`, `accounting.rs:127-133`; same on Windows EStats | treat "no reading" as unknown, keep the previous baseline |
| A-21 | Late-appearing sockets are counted in full in one tick | `accounting.rs:134` | baseline sockets first seen after startup only when their age is unknown and the delta exceeds the interface delta |
| A-22 | "Allow this time" is remembered permanently and raises a spurious NewApp event | `engine.rs:381-383,558` | check `allowed_once` before recording the app as known |
| A-23 | One-click Block is appended after earlier allow rules (first match wins) while the UI shows the app as blocked | `engine.rs:392,769-773`, `rules.rs:533` | insert quick blocks first; compute "blocked" with the same evaluation as enforcement |
| A-24 | Snapshot failures stop schedules and quota rollover; status stays "Enforcing" | `main.rs:131` | keep the clock/periods running, apply anyway, mark monitoring degraded after repeated failures |
| A-25 | Saving rewrites five pretty-printed files every 30 s; a crash loses up to 30 s of quota usage | `engine.rs:603,668-672` | compact JSON, per-file dirty flags, save quotas promptly |
| A-26 | Rule direction: `decide()` stops at the first access rule for both directions; nftables falls through per direction | `rules.rs:606-608`, `nft.rs:104` | per-direction decisions in the core evaluator |
| A-27 | Quota usage follows rule ids across import-replace and matcher edits | `engine.rs:454-460`, `quota.rs:73` | reset usage when the rule's quota definition changes or on replace-import |
| A-28 | `domains` + `remote` in one rule match either (OR) instead of both | `rules.rs:583`, test `rules.rs:874` | require both, or reject the combination |
| A-29 | Domain resolution scans the whole DNS cache per rule per refresh; each new IP rebuilds the nft table (resets limit buckets) | `dns.rs:137-143`, `nft.rs:73` | index by name; nft sets updated incrementally |
| A-30 | Limits are policing (drops) in OUTPUT: UDP senders get EPERM; burst 1 s; small rates starve with GSO | `nft.rs:109-110` | tc shaping for egress (HTB + fq_codel keyed by cgroup mark); IFB for ingress; minimum rate |
| A-31 | No probe for `socket cgroupv2` (Linux ≥ 5.13): on older kernels any app rule makes nft reject the whole ruleset every tick | `linux/mod.rs` `new` | probe with `nft -c`; fall back to global rules with a capability warning |
| A-32 | Containers / other network namespaces / forwarded traffic not covered | `nft.rs:76-81` | detect and report "not enforced" for processes in other netns |
| A-33 | No cleanup after crash, SIGKILL or package removal | `packaging/nwld.service` (no `ExecStopPost`), `debian/prerm`, `postrm` | `ExecStopPost=nwld --clear`; same in package scripts and the Windows uninstaller |
| A-34 | Windows: rules cleared on system shutdown; no service failure actions; uninstall leaves rules if the service is stopped | `winservice.rs:48,95-111`, `.iss` `[UninstallRun]` | keep rules on shutdown (reconcile at start); restart on failure; `nwld --clear` at uninstall |
| A-35 | Windows upload limit applies per executable, not per rule (N programs = N × rate) | `winplan.rs:97-100` | document and warn; split rate across programs |
| A-36 | Windows: non-ASCII paths sent through stdin in the console code page are mangled | `windows/mod.rs:435` | covered by A-01 (ASCII-only script with base64 UTF-8 data) |
| A-37 | Connection history readable by any local user on disk (`0644`, no `StateDirectoryMode`) | `packaging/nwld.service:11`, `store.rs:672` | `StateDirectoryMode=0700`, `UMask=0077`, files `0600` |
| A-38 | systemd unit barely hardened | `packaging/nwld.service:12-14` | `NoNewPrivileges`, capability bounding set, address families, `Protect*` |
| A-39 | Unbounded input: rule names/patterns/count, per-app maps, hashing huge files, reapply queue | `rules.rs:617`, `identity.rs:528`, `engine.rs` | caps on names (256), rules (2000), patterns; size limit for hashing; bounded/coalesced wake-ups |
| A-40 | App names and icons from user `.desktop` files override system ones for every user | `appinfo.rs:90-94` | system entries first; user entries only for executables owned by/inside that user's home |
| A-41 | Wall-clock jumps reset quota periods backwards and can prune 90 days of history | `quota.rs:38-40`, `history.rs:142-151` | ignore older period keys; skip pruning on large forward jumps |
| A-42 | PID reuse: cgroup sync and closed-socket attribution can hit a recycled PID | `cgroup.rs:89-116`, `linux/mod.rs:112`, `windows/mod.rs:229-242` | compare process start time before and after |
| A-43 | Engine thread panic goes unnoticed; API keeps reporting the last status | `main.rs:326-328` | `panic = "abort"` in release so the service manager restarts it |
| A-44 | Rule ids from clients are trusted: `u64::MAX` wraps, ids ≥ `1<<48` collide with synthetic rules | `rules.rs:519-522`, `engine.rs:40,341,535` | assign ids server-side; reject ids in the reserved range |

## Low

| ID | Finding | Evidence | Fix |
|----|---------|----------|-----|
| A-45 | Terminal escape injection in CLI output; markup in notifications | `nwl/src/main.rs:358-377`, `nwl-gui/src/notify.rs:223` | strip control characters; escape `<`/`&` |
| A-46 | CSV formula injection in history export | `engine.rs:938-943` | prefix cells starting with `= + - @` |
| A-47 | Cross-site probing of `/api/icon` with `<img>` | `api.rs` | `Cross-Origin-Resource-Policy`, reject `Sec-Fetch-Site: cross-site` |
| A-48 | `nwld.log` grows forever on Windows | `main.rs:250` | size cap and rotation |
| A-49 | SYSTEM service parses untrusted PE resources for icons | `windows/appinfo.rs:76,121` | restrict to Program Files/Windows or a low-privilege helper |
| A-50 | Legacy (< 5.7) eBPF attach leaks after a crash | `linux/ebpf.rs:391-398` | detach stale `nwl_*` programs at start |
| A-51 | Startup cleanup removes any `nwl-*` cgroup, including ones nwld didn't create | `cgroup.rs:177` | mark own cgroups (xattr) |
| A-52 | Windows metered detection ignores roaming/over-limit; VPN profile decides | `windows/netcost.rs:12-24` | read all cost flags |
| A-53 | Overflow in quota/rate arithmetic on extreme user values | `engine.rs:519,619` | saturating arithmetic, value caps |
| A-54 | Waiting/quick-block rules built from raw app ids (glob characters; name-only ids match any process with that name) | `engine.rs:344,386-390` | escape glob characters; flag name-only identities |
| A-56 | `nwl add '<json>'` aborts: its argument is named `json`, clashing with the global `--json` flag (found while benchmarking) | `nwl/src/main.rs` `Cmd::Add` | rename; `debug_assert` the CLI in a test |
| A-55 | CI never exercises Windows firewall/QoS output or Linux enforcement with an existing connection | `.github/workflows/ci.yml` | add both |

## Product and documentation gaps (not bugs)

* **G-01** No platform capability matrix; the UI can't say which rules a backend enforces exactly.
* **G-02** No rule simulator / "why is this allowed" explanation.
* **G-03** No threat model, security model or recovery documentation.
* **G-04** Name conflicts with NattoWokScanner: both installed a `nattowok` program, a
  `nattowok.desktop` launcher and a `nattowok` icon (Scanner: `Cargo.toml` `name = "nattowok"`,
  `packaging/linux/nattowok.desktop`). Ports differ (Scanner 7878, Limiter 7657).
* **G-05** Persistence is whole-file JSON; no migrations framework, no retention controls.
* **G-06** Windows: download limits, per-app UDP/QUIC and first-connection authorization needed WFP
  or ETW, and have them now; RTT is still missing (see PLATFORM-CAPABILITIES.md).
* **G-07** macOS: only the demo backend; nothing enforced.
* **G-08** Web dashboard is a canvas (egui): no screen-reader access (still so: eframe doesn't support it in the browser; the desktop app does, untested with a real reader).
* **G-09** No localization.

## What is already done well (keep)

* nftables: one owned table replaced atomically; typed rendering; sanitized comments; cgroup path
  allow-list; only own resources touched; stale cgroups cleaned at start.
* eBPF is observe-only, uses links that detach automatically, and falls back cleanly.
* Netlink, sock_diag and DNS parsers are bounds-checked; DNS compression loops capped.
* No shell anywhere: child processes get argument lists; scripts go over stdin.
* Accounting: baseline on first snapshot, socket cookie in keys, counter decrease treated as reuse,
  closed sockets reported once more, monotonic time for rates, saturating arithmetic.
* Most collections bounded (events, remotes per app, DNS cache, resolver queue, history tiers,
  usage days). Domain rules without known addresses are disabled rather than matching everything.
* Loopback-only API with Host allow-list (DNS rebinding) and CSRF header, with tests.
* Windows rule deletion is scoped to its own group and name prefix.
