# Implementation progress

A dated log of the overhaul: what changed, how it was checked, and what's next. The backlog
([IMPROVEMENT-BACKLOG.md](IMPROVEMENT-BACKLOG.md)) holds the full list; this file is the narrative.

## Phase 0: audit and baseline

* **Audit** ([AUDIT.md](AUDIT.md)): four independent read-only reviews (API security, Linux
  backend, Windows backend, engine/rules/persistence), merged into A-01…A-55 and G-01…G-09.
  Three critical findings: PowerShell injection on Windows (A-01), an unauthenticated local API
  (A-02), and already-open sockets escaping app rules (A-03).
* **Baseline**: CI green on Linux (unit + real-kernel tests), Windows (service, installer), macOS
  (build), packages, at `5264adf`.

## Phase 1: safety and correctness

### e8ee4a6: names (G-04)

The desktop binary, launcher, icons, installer and packages are `nattowok-limiter` (NattoWokScanner
used `nattowok` for the same things). `nwl`/`nwld` unchanged. The Linux state directory moved to
`/var/lib/nattowok-limiter`, migrated automatically.
*Checked*: CI builds and packages under the new names.

### dff17a3: authenticated API (A-02, A-04, A-05, A-07, A-12, A-15, A-37, A-40, A-45, A-47)

Sessions from OS-identified channels (Unix socket peer credentials, Windows named pipes);
viewer/admin roles with admin groups; browser sign-in with one-time codes; security headers and
CSP; crash-safe state files with backups; single-instance lock; contained `.desktop`/icon reading.
*Checked*: unit tests for every route, roles, cross-site requests, login codes, damaged files,
second instance; manual multi-user run on Linux (root admin, other user refused, then viewer,
then admin via group); Playwright check that the dashboard signs in and loads under the CSP;
CI on Linux (`.deb`: 401 without a session, admin via group, state dir `700`) and Windows (service:
401, `nwl whoami`).

### 3ccfc74: Windows enforcement made safe; truthful status (A-01, A-08, A-09, A-18, A-33, A-34, A-36, A-43)

Windows rules travel as data to a fixed script and are installed as staged generations; overlapping
allow/block cases are reported, never broadened. Status reports per-rule gaps, the last successful
application and since when it fails, in the API, CLI and app. `nwld --clear` and cleanup on stop,
crash and uninstall; the Windows service restarts on failure and keeps rules over shutdown.
*Checked*: unit tests (plan, data never in script code, base64, engine status); manual Linux run of
`--clear` (refused while running; removes the table after `kill -9`); Windows CI installs a block
and a QoS limit for a path containing every PowerShell quote mark (result pending: see below).

### fe90f83: Linux safety (A-03, A-11, A-13, A-14, A-16, A-31)

Essential traffic safelist; table verification and reinstall; systemd-escaped cgroups matched in
place, nothing moved to the root cgroup; `socket cgroupv2` probe; timeouts for `nft` and
PowerShell; already-open connections closed when a block, exhausted quota or prompt applies.
*Checked*: kernel harness (root, this container and CI): block in a `\x2d` cgroup, safelist loads,
reinstall after an external `nft delete table`, limit 1 MB/s within ±15 %, clean teardown; unit
tests for rendering order and connection cutting.

### 0592ff7: CI fix

The first Windows CI run of the new firewall/QoS checks failed before reaching them: PowerShell
itself parsed the curly quote marks in the test's own literal as quotes. The test now builds that
path from code points. (A neat demonstration of A-01.)

### Engine lock, policy versions, `nwl add` (A-10, A-56)

The enforcer now installs an owned copy of the policy without holding the engine lock; re-apply
requests are coalesced; status carries desired and installed policy fingerprints (`nwl status`
prints them). Benchmarking found that `nwl add` aborted on every call (an argument named like the
global `--json` flag); fixed with a test that validates the whole command line.
*Checked*: unit tests (coalescing, versions, CLI definition); measured rule-to-kernel latency
18–34 ms and idle/2,000-connection CPU and memory ([BENCHMARKS.md](BENCHMARKS.md)).

### DNS answers must match our queries (A-17)

The DNS watcher now also sees queries, records those the kernel marks as sent by this machine,
and believes only received answers that match one. Names must be host names; at most 32 per
address; CNAME chains capped.
*Checked*: unit tests (tracker, hostile names, caps); real-kernel test with a forged answer (wrong
id) and an unsolicited one, both ignored.

### Windows QoS names (72ce867, 53ff081)

The Windows CI run got past the firewall checks and then failed every QoS update. The status only
said "the last 4 attempts failed", so the daemon now keeps the last PowerShell error in that
message, and CI prints the service log when a wait times out. That showed the cause:
`New-NetQosPolicy` refuses names holding any of `\()/#*[]`, and QoS names were built from rule
names (which can hold a program path). They are now `rule <id> part <n>`.
*Checked*: unit test (names are letters, digits, spaces); Windows CI result pending.

### Engine fixes (d06165a): A-22, A-23, A-39, A-41, A-44, A-46, A-53, A-54

"Allow this time" no longer makes an app known for good. One-click blocks and "Block" answers go
first, and the app list shows "blocked" the way enforcement decides. Rule ids in the reserved
range are reassigned; rules, names and lists are capped. Rules built from an app's path escape
glob characters. Quota periods survive a small step back of the clock; history survives a clock
that is briefly far ahead. CSV cells can't be formulas. Rate and quota arithmetic saturates.
*Checked*: unit tests for each (named in AUDIT.md).

### Snapshot failures, Windows log, systemd hardening (ec2750e): A-24, A-48, A-38

Without a snapshot, schedules and quota periods still advance and the policy is re-applied; three
failures in a row set `monitoring_error` (CLI, dashboard). The Windows service log rotates at
4 MiB. The systemd unit gained a capability bounding set and the other sandboxing options that
leave cgroup writes possible.
*Checked*: unit tests; `systemd-analyze security --offline` 9.0 → 5.6; the packages CI job checks
eBPF counting and the nftables table under the hardened unit (green at ec2750e).

### Counting edge cases (51329e4): A-20, A-21

A missing reading keeps the previous one (no double count later); a failed eBPF map read is "no
reading" for every socket; a socket first seen late that holds more than the interfaces moved is
baselined. *Checked*: unit tests; eBPF kernel test still passes.

### Rule simulator and capability matrix (3184e95, 6c23782): B-11.2, B-3.3, G-01

`POST /api/simulate` / `nwl simulate` / "Test…" in the dashboard: for a program, address or domain,
port and protocol, the verdict and each rule's outcome in order, with what this system doesn't
enforce. `GET /api/capabilities` / `nwl capabilities` / the status pill: what the running backends
do here, decided at start, with limitations and test evidence.
*Checked*: unit and API tests; Playwright screenshots of both windows against a demo daemon and a
real monitor-only daemon (which reported eBPF counting and "nothing is enforced").

### Windows state folder, system services, known programs (a26e5c4, acb5c7c, a773b73): A-06, A-16, A-18

- A-06: the service refuses a state folder that is a link or owned by anyone but SYSTEM or
  Administrators, and gives it a protected ACL (SYSTEM and Administrators only).
- A-16: ask mode doesn't hold system services (Unix uid < 1000; Windows programs under the
  system folder) unless "Also ask about system services" is on.
- A-18: programs seen before a restart stay in the Windows plan, so rules for them are
  installed before they run again.
*Checked*: A-16 and A-18 by unit tests; A-06 by the Windows CI job, which inspects the folder ACL.

### Linux lifecycle, accounting and rule semantics (ed668e4 … 964edec): A-25 … A-29, A-32, A-35, A-39, A-42, A-49 … A-52

- A-39: fingerprints only for regular files up to 2 GiB, opened without blocking (a FIFO can't
  hang the engine).
- A-51: app cgroups carry a `trusted.` xattr; cleanup and sync leave unmarked `nwl-*` cgroups alone.
- A-42: closed sockets keep their owner's start time, so a reused pid isn't billed for them.
- A-50: legacy-attached `nwl_*` eBPF programs left by a crash are detached at start.
- A-28: `domains` + `remote` in one rule both have to hold.
- A-27: quota usage is dropped when the rule under its id now matches other traffic.
- A-26: each direction is decided by its own first allow/block rule, as nftables does.
- A-25: unchanged state files aren't rewritten; history at most every 5 minutes.
- A-52: roaming and over or near a data limit count as metered on Windows.
- A-49: the SYSTEM service parses icons only from programs in protected folders.
- A-35: a limit on several Windows programs says each gets the full rate.
- A-29: domain rules are re-resolved only when the DNS cache changes.
- A-32: apps that run only in another network namespace are reported as not controlled.
*Checked*: unit tests named in AUDIT.md; A-51, A-50 on the real kernel as root.

### Windows QoS read-back (637cbb0, cfe6964, 9595bf0)

Windows stores QoS policy names in lower case, so the case-sensitive prefix match never found
our policies (and left the ones from failed attempts behind). The CI check also read a property
that doesn't exist (`ThrottleRateAction` is the right one) and read status before the apply had
finished. *Checked*: Windows CI green at 9595bf0: service up, ACL, 401 without a session, block
rules and QoS policy read back for a path full of quote marks, download gap reported, rule
deletion removes only its objects, uninstall leaves nothing.

### Temporary rules, redundant rules (a2ac652, 9595bf0): B-5.9, B-5.7

- Rules can expire (`--for 1h`, dashboard "Block for…"), and are removed with an event.
- `nwl rules` and the GUI point out allow/block rules that never decide anything because an
  earlier rule takes all their traffic.
*Checked*: unit tests; CLI against the demo daemon.

### Upload limits queued with tc (7ddb6e2): A-30

Upload limits are queued per rule (tc HTB, classified by nftables `meta priority`) on interfaces
still on default queueing; others keep policing and say so. *Checked*: kernel harness, now in its
own network namespace: TCP and UDP 1 MB/s within 15 % with no send errors (policing gave millions
of `EPERM`s), someone else's qdisc untouched, nothing left after clear. The packages CI job checks
the tree under the hardened unit.

### Timed confirmation (e9b2197): B-5.9

`--confirm 2m` on `nwl add/enable/disable/when` (and `?confirm=` on the API) applies a change that
is undone at the deadline unless `nwl confirm ID` (or the dashboard's Keep button) keeps it: a
rule that cuts off the dashboard's own access reverts by itself. *Checked*: engine and API tests;
the demo daemon reverted an unconfirmed rule with a `rule_reverted` event.

### Quotas: forecasts and periods (90f3db7, fb547c1, d768fea): B-14.3, B-14.4

`nwl quotas` and the rules list show when a quota resets, the projected use at the current pace
(counted from when counting started, not the period start), and when it would run out. Periods
follow local time across daylight-saving changes (tested in two time zones), and a period never
goes back unless the clock itself stepped back by hours. *Checked*: unit tests; CLI against the
demo daemon.

### Saves outside the engine lock (1b1cf00): A-10, B-20.1

Periodic saves are serialized under the lock and written after it. *Checked*:
`saves_are_prepared_then_written`; the demo daemon's state files.

### Windows UDP counting with ETW (029ef9c, 6d7906f): A-19

A real-time ETW session on the kernel network provider counts UDP payload bytes per process and
port; closed and short-lived sockets are reported once more, named by the program seen at their
first datagram. *Checked*: unit tests for parsing and bookkeeping; the Windows CI test sends real
loopback UDP and checks exact counts per port, green at 6d7906f.

### Privilege separation (1f9c4fb): B-4.4

On Linux the API, dashboard, rule engine and state run as the `nwld` account with no
capabilities; a root helper keeps the monitor, enforcer and DNS watcher and answers five typed,
size-limited commands. *Checked*: unit tests (framing limits, unknown commands, the worker
driving the helper, ownership hand-over that leaves links alone, as root); the real daemon as root
in a private network namespace (two processes, worker CapEff 0, an address rule installed in
nftables by the helper at the worker's request, a clean stop removes the table, a killed helper
takes the worker down); the packages CI job (result below).

### Programs placed when they start (b61f2ca): B-6.1

The Linux enforcer listens to the kernel's process events (netlink connector) and places a newly
started program named by an app rule in its cgroup at once, instead of at the next 1 s sample.
*Checked*: unit tests for the event parser; a real program reported by the kernel (as root); the
kernel harness check "blocked from its start, without waiting for a sample", which fails with the
watcher turned off (the client got 2 GB through) and passes with it. Needs the initial network
namespace; elsewhere placement falls back to the sample.

### Malformed outside data (87271e1): B-29.1

Every parser of outside data (DNS answers, captured packets, sock_diag messages, process events,
ETW records, the root helper's frames) gets 20,000–40,000 damaged and random inputs from a fixed
seed: no panic or loop, and anything accepted is well formed. *Checked*: the tests, on every CI
platform.

### Per-program state bounded (e7673ef, db3d652): A-39

Known programs and fingerprints (50,000; missing programs forgotten first), apps waiting for an
answer (500), programs per history bucket and usage day (1000, the rest added up), caches pruned;
each limit reported once. *Checked*: `per_app_state_is_bounded`,
`programs_past_the_limit_are_added_up`. The first Windows run failed on the test itself (a path
that isn't absolute on Windows), fixed in db3d652.

### Member role (db3d652): B-4.2

Optional (`nwl access --members on`, Unix): other accounts may add, change and remove blocks,
limits and quotas on their own uid's traffic, owned and checked by the daemon (no allow rules, no
other uid, at most 20 each). *Checked*: unit and API tests (`roles`,
`members_manage_only_their_own_rules`, cgroup placement by uid, shown to fail without the uid
check); the real daemon in a private network namespace with privilege separation: `nobody` is
refused, then a member after `--members on`; its block is installed with `meta skuid 65534`;
allow rules, uid 0 and removing the admin's rule are refused with their reasons.

### Preview a rule change (e3bd094): B-5.7

`POST /api/preview`, `--dry-run` and a Preview button in the rule form show what an add, edit,
removal, move or whole rule set would do to the connections open now, per program, before and
after, plus rules it would leave without effect; nothing is changed. *Checked*:
`rule_changes_are_previewed` (blocks, limits, allow placement, direction, shadowing, invalid
changes refused, rules untouched); API permissions; the CLI and the web dashboard against the
demo daemon.

### Test fixes found by CI (af0116d, 9707a80)

The new cgroup check needed root to place anything (CI runs unprivileged): the match is now a
function tested directly. `short_lived_sockets_are_attributed` counted any closed socket of the
test process, so a socket closed by a parallel test could fail it: it now checks its own
sockets by kernel cookie; five repeated runs of the kernel suite passed.

### Slow down after a quota (f946be3): B-14.2

A quota takes `then_limit`. Once it is used up the engine adds a limit rule with the quota's match
(id 2^49 + the quota's id), so every platform enforces it as a limit. Status gaps, connection
limits, `simulate` and previews name the quota rather than the stand-in id. CLI `nwl quota … --then
RATE`; dashboard "Then" field; the event, notification and quota table say what traffic is slowed
to. Verified:

* engine test `used_up_quota_can_slow_instead_of_block`: stand-in rule, not blocked, connection
  limits, event, trace, preview of switching to block, switching back, gaps mapped, new period;
* kernel harness: a limit under a reserved id measured like any other;
* the daemon in `unshare -n` with loopback counting: a 20 MB/day quota on curl with `--then
  500kB/s`: full speed (~1.3 GB/s) before, 567 kB/s once used up, full speed after removing the
  rule; no tables, queues or processes left. Only a socket created after curl was placed slows
  down: inside a private network namespace there are no process events, so the measured request
  starts 2 s after a first one (see "Already-open connections when a limit applies");
* dashboard (demo daemon): the field shows, a quota saved with it reads "quota 1.00 GB per
  month, then 100.00 kB/s".

The kernel harness's systemd-escaped cgroup check made its cgroup under `/sys/fs/cgroup`, which on
hybrid hierarchies (this container) is tmpfs: it was a plain directory and the check passed without
testing what it named. It now uses the cgroup2 mount, and so does the leftover check.

### Dashboard follows the signed-in role (36849a1): B-4.2

`GET /api/session` also returns the uid. The dashboard asks once and shows a badge for a viewer
("watching only") or member; it hides or disables what the role can't do: pause, network marking,
prompts, one-click app and connection actions (they act for every account) for anyone but an
administrator; for a member, New rule without Allow, and edit, delete, move, enable and keep only on
the rules they own ("yours"). Administrators get "Other accounts on this computer may [watch]
[manage their own traffic]"; the second only where sessions carry a uid (Unix), since elsewhere it
would do nothing. Verified with `controls_follow_the_signed_in_role`, the member API test reading
`/api/session`, and screenshots on the demo daemon as root, as `nobody` with members on (own quota
editable, the admin's block read-only, no Allow in the form) and as `nobody` with viewers on (every
Limit/Block disabled).

### Answer for a while (bc0f814): B-12.2

A waiting app can be allowed or blocked for a while (1 minute to 30 days), then asked again:
`{"allow_for": SECS}` / `{"block_for": SECS}`, `nwl answer APP allow|block --for 1h`, and "For a
while…" in the dashboard prompt (15 minutes, 1 hour, 8 hours each way). Block-for is a block rule
that expires when the answer does, and the app isn't remembered. The engine's clock now decides both
timed answers and rule expiry. With loopback counted, `nwl` talking to the daemon was itself asked
about as a new app; programs whose only connections are to the API no longer are. Verified:

* `answers_for_a_while_ask_again_when_the_time_is_up`, `talking_only_to_the_api_is_not_using_the_network`,
  `answers_in_json`, `durations_read_naturally`;
* the daemon in `unshare -n` with ask on and curl run as `nobody` (root programs count as system
  services and aren't held): curl held; `block --for 1m` added "Block curl for now" with its expiry;
  not asked again meanwhile; a request made after curl was placed got no answer; the rule expired
  (`rule_expired`) and curl was asked again; `allow --for 2m` let both requests through (200); no
  prompt for `nwl` itself; nothing left behind;
* dashboard on the demo daemon (ask on, one app known): the menu lists the six answers; "Block for
  1 hour" added the expiring rule, showed "Blocked firefox for 1 hour" and moved to the next app.

### Flow and interface (03d775b, b4a0014): B-21.1 to B-21.4, B-21.6, B-22.1, B-22.2

Found by looking at screenshots at 1180, 900 and 420 px: clicking an app seemed to do nothing (its
details opened below the list, off screen), the graph's axis said only "0", and at 420 px the header
overlapped and the table was cut off. Now:

* app details open beside the list (from 860 px) or in its place, with rules, cap, hosts and
  connections;
* the rule form, speed limit, data cap and settings are dialogs that keep what was typed and say
  what is wrong; the form says the rule in words and warns when it blocks every app;
* problems are shown above the tabs with a way to act; hideable only when they are warnings;
* sorting and search in the lists, separate layouts for narrow windows, a getting-started card;
* keyboard use throughout, names and roles for screen readers, four text sizes, 4.5:1 text contrast.

Bugs found on the way: a dialog that had grown was cut off at its old height, so clicking its lower
buttons closed it; the History tab and app details repeated their request every frame until the
answer came, which kept restarting it (with the opened view also fetched first, 1.9 s became 0.8 s on
the debug build with software rendering); events were fetched again every second when there were
none; egui announces its links as plain text; an app blocked by a rule was still asked about.

The UI tests (`crates/nwl-gui/src/app/ui_tests.rs`) drive the real window through its accessibility
tree with `egui_kittest`: clicks by name, keys, and the API calls that result. Not done: a real
screen reader, the desktop build on a real desktop (screenshots are of the web build in Chromium).

### UX audit and redesign (73a4184 and the commit after it)

Every finding, what was done, the independent review and the twelve journeys are in
[UX-REVIEW.md](UX-REVIEW.md). In short: app status in words that never claim more than is in force,
quick actions that change an app's own rule instead of adding or touching shared ones, number and unit
fields, a rule form with a sentence for the result and warnings about overlaps, one Usage tab, and
messages for every state of the service. The review also found bugs in the daemon's connection check
(`POST /api/simulate`): rules by domain were missed until the name had been looked up, and a paused or
watching-only service was reported as blocking. Its answer now has `in_force`. Verified:
`checking_a_name_finds_the_rules_about_it`, `a_blocked_resolver_is_named_as_a_cause`,
`a_check_says_what_happens_now` and the other UI tests, and with `nwl simulate` on the demo daemon.

### Windows: filters, traces, packet driver (3225c0c, eee02c4, ece9a4a and after): B-7.2 to B-7.5, B-12.1, B-15.2, B-15.4

* **Blocking** moved from Windows Firewall rules to filters of the Windows Filtering Platform: the
  first matching rule wins, as on Linux; open connections are cut; removed filters come back.
* **Ask** holds a program nobody decided about before its first packet.
* **Counting** adds the kernel's network trace to EStats, so short TCP connections are counted.
* **Names** come from the DNS client's trace. On Linux, also from TLS handshakes. Names only a program
  on this computer claims never make an allow rule apply (`Answer::claimed`).
* **Limits** in both directions through WinDivert (LGPL, already signed), which the installer
  offers unticked. Without it: uploads only, with QoS policies, and the app says so.
* Preset "No encrypted DNS".

Found by running on Windows in CI, not by compiling: a filter session that ends with the process may
not switch on the events that report held programs; a fast connection moved megabytes before its
program was looked up (892 KB/s instead of 500 KB/s; now looked up at the first packet).

An independent review of the code then found 14 more, fixed in a3be7ff. The serious ones: bytes
counted twice when a connection closed while the trace was behind EStats
(`a_trace_behind_estats_counts_nothing_twice`); block filters that no longer matched after a drive was
plugged in again; filters no longer repaired after one failed update; programs on network shares held
without a question; a trace that somebody stopped, or wrote made-up traffic into; `allow` rules by
domain that ignored subdomains on Windows.

The test for a stopped trace then showed one more, fixed in c0f9987: traces were stopped by handle, and
Windows gives the handle of a trace that somebody else stopped to the next one, so cleaning up after
the first could stop the second. They are now stopped by name.

The driver can now be added and removed later, from Settings or the command line, and is shared with
other programs. Found by running it on Windows: a window of Windows' own that the app would have waited
behind when the tool can't be started (5bd2303), and a compatible driver called too old because
WinDivert 2.2.2's file says 2.0 (932ea9f).

Not done: a real desktop; closing one IPv6 connection by hand; holding before the first packet on
Linux; QUIC and ECH names.

## Verification status

| Check | Result |
|-------|--------|
| Linux unit + kernel tests (CI) | green at d768fea (includes upload queueing, confirmation, quotas) |
| Packages (deb/rpm install, auth, state dir, hardened unit, tc tree) | green at d768fea |
| macOS build | green at d768fea |
| Windows service, firewall and QoS checks | green at d768fea (QoS policy read back with its rate and program) |
| Windows UDP counting (ETW, real loopback traffic) | green at 6d7906f (029ef9c failed and found the receive-port mix-up) |
| Privilege separation in the installed package | green at 1f9c4fb and since (worker runs as `nwld` with no capabilities, state owned by `nwld`) |
| Exec-time placement (kernel harness, CI) | green at b61f2ca, all four jobs |
| Member role, A-39 bounds, malformed-input tests, preview | green at e3bd094 on linux, packages and windows; the macOS job got no runner (cancelled after 15 min queued, no steps ran); last macOS pass b61f2ca |
| Slow down after a quota (B-14.2) | green at e969e40 on all four jobs (macOS included); kernel and daemon checks run locally (below) |
| Dashboard follows the signed-in role | green at 1546fb5 on linux, packages and windows, and at 8ec4b7b on all four jobs; screenshots as admin, member and viewer |
| Timed answers (B-12.2) | green at 8ec4b7b on all four jobs; engine and JSON tests, the daemon end to end, dashboard screenshots |
| Flow and interface | local: 220 tests, clippy for Linux, Windows and wasm, screenshots in light and dark; CI green at f5e2d72 on all four jobs |
| UX redesign | green at 73a4184 on all four jobs; the review's fixes: local tests, lints for four targets, screenshots |
| Windows real desktop (TESTING-WINDOWS.md) | not run: needs a real machine |
| Windows filters, traces, packet driver | run on Windows in CI at c0f9987 (`windows_enforce`, and the `windows::` tests with `NWL_E2E`): blocking, holding, counting, names, limits on loopback and for a real download and upload; not on a desktop |
| Optional packet driver (3834d67 to 932ea9f, [PACKET-DRIVER.md](PACKET-DRIVER.md)) | green on Windows in CI at 932ea9f: both signatures and all hashes; standard install without it; added later by download, removed, installed by the installer and kept by an update, all without a restart; a 500 KB/s download limit at 481–484 KB/s each time; the author's `netdump` as another program kept working while sharing, after removing ours and after uninstalling. Not run: the permission prompt itself (CI has none), antivirus and anti-cheat, a real desktop |

## Next

1. Download queueing on Linux (IFB; this kernel lacks the connmark action it needs, B-6.2).
2. B-12.5 / A-49: Windows icon parsing out of the SYSTEM service.
