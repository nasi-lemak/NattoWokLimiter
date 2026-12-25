# Improvement backlog

Every substantive requirement of the architecture, enforcement, security, product and UX
overhaul, with its state. IDs follow the overhaul's sections (B-4.1 = section 4.1). Findings with
evidence live in [AUDIT.md](AUDIT.md) (A-xx); this file tracks the work.

**Priority**: P0 safety/security (phase 1) · P1 competitive enforcement (phase 2) · P2 product
experience (phase 3) · P3 ecosystem (phase 4).
**Status**: done · partial · not started · declined (with the reason).
**Verified**: how it was checked. "unit" = automated test on any OS; "kernel" = real-kernel
harness (root, CI and local); "CI-Win" = Windows runner; "manual" = named manual run; "none".
Compilation alone never counts.

Each entry: *Evidence · Components · Depends on · Acceptance · Status · Verified · Limits*.

---

## 3. Audit and baseline (phase 0)

**B-3.1 Repository audit** · P0
Evidence: overhaul §3 · Components: all · Depends on: — ·
Acceptance: every crate, backend, API, UI, packaging, CI and doc reviewed; findings with ID,
severity, evidence, components, fix, acceptance, status ·
Status: done ([AUDIT.md](AUDIT.md), A-01…A-55, G-01…G-09) · Verified: findings re-checked against
code before fixing · Limits: kept current as fixes land; a final repository-wide re-audit is B-37.1.

**B-3.2 Threat model and security model** · P0 · Evidence: G-03 · Components: docs ·
Acceptance: assets, actors, roles, protections, limits written down ·
Status: done ([SECURITY-MODEL.md](SECURITY-MODEL.md)) · Verified: claims checked against code ·
Limits: —.

**B-3.3 Capability inventory** · P0 · Evidence: G-01 · Components: docs, API, UI ·
Acceptance: matrix per platform with verification level; per-rule gaps in API/CLI/UI ·
Status: done: matrix written ([PLATFORM-CAPABILITIES.md](PLATFORM-CAPABILITIES.md)); per-rule
gaps shown; `GET /api/capabilities`, `nwl capabilities` and the dashboard ("What works on this
computer", from the status pill) report what the running backends do, decided at start (3184e95,
6c23782), each with its limitation and test evidence · Verified: unit (every backend answers every
capability; Linux claims follow what was found), manual (Playwright, demo and real monitor-only
daemon), CI-Win (gap reported for a download limit) · Limits: the evidence strings are maintained
by hand alongside this file; see B-27.2.

**B-3.4 Performance baseline** · P0 · Components: docs/BENCHMARKS.md · Depends on: — ·
Acceptance: idle CPU, memory, startup, policy-update latency measured and recorded with method ·
Status: partial (idle CPU/RSS and limit accuracy recorded) · Verified: manual (this container) ·
Limits: not on desktop hardware; see B-28.1.

**B-3.5 Prioritized backlog** · P0 · Status: done (this file).

## 4. Daemon security (phase 1)

**B-4.1 Authenticated local IPC** · P0
Evidence: A-02 · Components: `nwld/auth.rs`, `nwld/api.rs`, `nwl-core/local_auth.rs`, `nwl`,
`nwl-gui` · Depends on: — ·
Acceptance: every API route but health needs a session; sessions only from an OS-identified
channel (Unix socket peer credentials, named pipe client token); CLI and app work without running
as root/Administrator for admin-group members ·
Status: done (dff17a3) · Verified: unit (every route, viewer can't mutate, cross-site), CI (Linux
`.deb`: 401 without session, admin via group; Windows service: 401, `nwl whoami`), manual (Linux
multi-user run) · Limits: Windows viewer role not yet exercised on a real multi-user machine.

**B-4.2 Roles: monitoring vs policy vs administration** · P0
Evidence: overhaul §4.1 · Components: auth, API · Depends on: B-4.1 ·
Acceptance: read-only role; admin role; access settings changeable by admins only; changing them
signs others out ·
Status: partial: viewer, member and admin. Members (`local_members`, `nwl access --members on`,
Unix) add, change and remove blocks, limits and quotas on their own uid's traffic: the daemon sets
the uid condition and owner, refuses allow rules and other accounts' rules, and caps them at 20 each;
app rules for one uid leave other accounts' processes alone. A separate service-management role is
not implemented. The dashboard follows the signed-in role (36849a1): admins get "watch" and "manage
their own traffic" switches (the second only on Unix), members edit only rules they own and can't pick
Allow, viewers get no controls; checked by screenshot as each role on the demo daemon · Verified:
unit (`controls_follow_the_signed_in_role`, `roles`,
`members_manage_only_their_own_rules`, cgroup placement by uid) · Limits: an admin can change
everything; no member role on Windows.

**B-4.3 Protect connection history** · P0 · Evidence: A-02, A-37, A-06 ·
Acceptance: history readable only by authorized roles over the API and only by root on disk ·
Status: done: API roles; Linux files `0600` in a `0700` directory owned by the unprivileged
`nwld` account (CI); the Windows service refuses a state folder that is a link or someone
else's and sets a protected ACL, SYSTEM and Administrators only (A-06, a26e5c4) · Verified: unit,
CI on both (the Windows job reads the ACL back).

**B-4.4 Privilege separation** · P0
Evidence: overhaul §4.2 · Components: nwld, packaging · Depends on: B-5.x ·
Acceptance: a narrow privileged component with validated commands; unprivileged API/UI process;
service hardening; least-privilege capabilities ·
Status: done on Linux: a root helper owns the monitor, enforcer and DNS watcher and answers five
typed, size-limited commands (`snapshot`, `apply`, `close`, `clear`, `dns`) on a socket pair;
the API, dashboard, rule engine and state run as the `nwld` account (created by the packages)
with no capabilities; `apply` uses the helper's own snapshot; the state directory is handed over
without following links ·
Verified: unit (framing limits, unknown commands refused, the worker driving the helper's
backends, ownership hand-over leaving symlinks and hard links alone, as root); end to end as root
in a private network namespace (two processes, worker CapEff 0, a rule installed in nftables by
the helper at the worker's request, clean stop removes the table, a killed helper takes the
worker down); packages CI job checks the installed service · Limits: Windows still runs
everything as LocalSystem; without the `nwld` account it is one root process (reported). systemd hardening (A-38) added in
ec2750e: capability bounding set, `NoNewPrivileges`, address families, namespaces,
`MemoryDenyWriteExecute`, `Protect{Clock,Hostname,KernelLogs,KernelModules}` (`systemd-analyze
security`: 9.0 → 5.6); CI checks eBPF and nftables still work under it. The set still includes
`CAP_SYS_ADMIN` (older kernels' eBPF, cgroup moves); splitting the process removes that need.

**B-4.5 Browser protections** · P0 · Evidence: A-05, A-47 ·
Acceptance: Host check, DNS-rebinding, CSRF, session cookie, CSP, Origin/Fetch-Metadata check,
size limits, security headers ·
Status: done except rate limiting · Verified: unit, manual (Playwright: dashboard loads under CSP)
· Limits: no request rate limiting (local callers only).

**B-4.6 Untrusted input hardening** · P0
Evidence: A-01, A-04, A-07, A-17, A-39, A-42, A-44, A-46, A-49, A-53, A-54 ·
Acceptance: each listed finding fixed with a test ·
Status: partial: A-01, A-04, A-07, A-17, A-39, A-44, A-45, A-46 done (A-39: per-app state bounded
too); A-42, A-49, A-53, A-54 partly (rule sizes and counts capped, fingerprints only of regular files up to 2 GiB, a reused pid doesn't
inherit a closed socket's bytes, the Windows service parses only programs in protected folders,
saturating arithmetic, path-built rules escape glob characters) · Verified: unit, CI-Win (A-01) ·
Limits: see AUDIT.md.

**B-4.7 Remote access off by default** · P0 · Status: done (loopback only, enforced at start) ·
Verified: unit · Limits: remote management is B-26.

## 5. Safe enforcement and recovery (phase 1)

**B-5.1 Truthful status: desired vs installed** · P0
Evidence: overhaul §5 ("never report Enforcing on failure") · Components: engine, API, CLI, GUI ·
Acceptance: per-rule gaps; last successful apply time; failing-since; error state; UI never shows
"Enforcing" while applying fails ·
Status: done (3ccfc74) · Verified: unit (engine), CI-Win (download gap reported) ·
Limits: no explicit policy *version* numbers yet (B-20.3).

**B-5.2 Atomic / staged policy updates with rollback** · P0 · Evidence: A-08 ·
Acceptance: an update either fully applies or leaves the previous policy ·
Status: done (Linux: nftables transaction; Windows: staged generations, 3ccfc74) ·
Verified: kernel; CI-Win (deleting one rule removes only its objects) · Limits: Windows rollback
on a *failed* install is unit-reasoned, not yet forced in CI.

**B-5.3 Reconciliation and drift repair** · P0 · Evidence: A-13 ·
Acceptance: external removal or change of installed policy detected and repaired, and reported ·
Status: done (fe90f83; Windows filters 3225c0c, not its QoS policies) · Verified: kernel, CI-Win.

**B-5.4 Crash recovery and cleanup** · P0 · Evidence: A-33, A-34, A-43 ·
Acceptance: crash, SIGKILL, package removal, uninstall leave nothing behind (or the service
restarts and reconciles) ·
Status: done (3ccfc74) · Verified: manual (kill -9 then `nwld --clear`), CI-Win (uninstall
leaves no rules) · Limits: Windows crash without restart leaves rules until `nwld --clear`.

**B-5.5 Emergency pause and recovery CLI** · P0 ·
Acceptance: one command lifts everything; works without the daemon ·
Status: done (`nwl pause`; `nwld --clear`, refuses while a daemon runs) · Verified: manual ·
Limits: no tray "emergency" entry yet (B-21.6).

**B-5.6 Essential traffic safelist** · P0 · Evidence: A-16 ·
Acceptance: DHCP, DHCPv6, ND/RA, MLD, PMTU, management channel can't be blocked ·
Status: done for Linux (fe90f83); Windows rules are scoped to what the user named, so not needed
in the same way · Verified: kernel (table loads with it), unit (order) · Limits: DNS, VPN, OS
updates and LAN services are *not* exempt: a user's block-all blocks them, by design, with the
pause and clear paths as recovery.

**B-5.7 Policy validation, dry run, preview, conflict detection** · P0/P2
Acceptance: validate before applying (done: invalid rules rejected; invalid stored rules skipped
with a warning); dry-run of a rule set; preview of what changes; conflict and redundancy
detection · Status: partial: validation; the simulator (`nwl simulate`, GUI) answers what the
current rules decide for one connection; redundancy detection (9595bf0): an allow/block rule
whose every direction an earlier, always-applying, at-least-as-broad rule already decides is
flagged in `nwl rules` and the GUI with the rule that takes its traffic (conservative: globs,
schedules and network conditions never count as covering); preview (e3bd094): `POST
/api/preview` takes an add, edit, removal, move or a whole rule set and answers, per program, how
the open connections' verdicts would change and which rules would stop deciding anything,
without changing anything (`--dry-run` on the CLI's rule commands, a Preview button in the rule
form). Open: programs not running now aren't previewed; overlap between limits · Depends on:
B-11.2 · Verified: unit (`rules_that_never_decide_are_found`, `rule_changes_are_previewed`), API
permissions (viewers may preview, members only their own changes), CLI and the web dashboard
against the demo daemon (screenshot: steam's 2 connections, allowed → blocked by rule 2).

**B-5.8 Last-known-good snapshots** · P1 · Status: partial (`.bak` of every state file; import
can restore a backup) · Limits: no named snapshots or one-click rollback of rules.

**B-5.9 Temporary rules and timed confirmation** · P1 · Acceptance: rules that expire; a
high-impact rule reverts unless confirmed (like display-settings dialogs) · Status: done:
temporary rules (a2ac652: `expires_at`, `nwl … --for 1h`, dashboard right-click "Block for…",
removed with an event); timed confirmation: `?confirm=SECS` on add and edit (10 s to 1 h),
`nwl … --confirm 30s`, `nwl confirm ID`, a **Keep** button in the rules list; the undo (remove, or
the version before the first unconfirmed edit) is stored with the rule, so it survives a restart;
clients can't plant one · Limits: the GUI doesn't offer `--confirm` when making rules (it talks
to the daemon over loopback, which rules can't cut off) · Verified: unit
(`temporary_rules_expire`, `unconfirmed_changes_are_undone`, `changes_can_wait_for_confirmation`,
duration parsing), manual (CLI against the demo daemon: a change undone on time, one kept).

**B-5.10 Linux lifecycle** · P0 · Evidence: A-14, A-15, A-31, A-51 ·
Acceptance: only own resources touched; single instance; systemd semantics preserved; no move to
the root cgroup; old kernels reported · Status: done except A-51 (marking own cgroups) ·
Verified: kernel, unit.

## 6. Linux traffic engine

**B-6.0 Attribution edge cases** · P1 · Evidence: A-42, overhaul §6 ·
Acceptance: PID reuse, short-lived processes, fork/exec, inherited and passed sockets, namespaces,
containers, Flatpak, Snap, Wine/Proton, systemd services handled or reported · Status: partial:
eBPF records the creating process per socket (short-lived and inherited sockets attributed);
systemd/Flatpak/Snap scopes preserved by in-place cgroups; network namespaces and containers not
covered (A-32); PID reuse open · Verified: kernel (short-lived) · Limits: listed.

**B-6.1 First-packet (kernel-level) enforcement** · P1 · Evidence: overhaul §6.1, §12 ·
Components: `linux/ebpf.rs`, new cgroup `connect`/`sendmsg` and `cgroup_skb` programs ·
Acceptance: app rules decided in the kernel at socket creation/connect, TCP and UDP, v4/v6, first
datagram; nftables kept as fallback; UI reports which is active ·
Status: partial: programs named by app rules are placed when they start (process events
connector, `linux/execwatch.rs`; a re-apply at most every 50 ms), so the gap is the instant
between `exec` and placement instead of up to a second; a decision inside the kernel at
`connect` is still to do ·
Verified: kernel harness: a client started after a block rule, connecting 0.1 s later, is blocked
with no apply in between (and connects freely with the watcher off); parsing unit-tested ·
Limits: process events exist only in the initial network namespace (not in most containers:
next sample there, reported in capabilities); ask mode is still sample-based.

**B-6.2 True shaping** · P1 · Evidence: A-30 · Acceptance: queue-based upload and download
shaping (EDT/`fq` or HTB+IFB), no changes to unrelated qdiscs, TCP and UDP benchmarked ·
Status: partial: uploads are queued (tc HTB, one class per limit rule, classified by nftables
`meta priority`), only on interfaces still on the kernel's default queueing; others keep policing
and say so. Removed on clear, at start after a crash and by `ExecStopPost`. Open: download
shaping (IFB; classifying downloads by app needs the connmark or ctinfo tc action, or eBPF
conntrack lookups, before the socket is known: the kernels here lack both actions), and limits
below the HTB timer's resolution · Limits: ingress shaping only slows
senders · Verified: kernel harness in its own network namespace (TCP 1.00–1.04 MB/s and UDP
0.97 MB/s for 1 MB/s, no send errors; someone else's qdisc untouched; nothing left after
clear); packages CI checks the tree appears under the hardened unit and goes with the package.

**B-6.3 eBPF loader evaluation** · P1 · Status: decided: keep the dependency-free raw loader
(no toolchain or BTF needed); revisit if programs grow · Verified: kernel.

## 7. Windows traffic engine

**B-7.1 Safe rule installation** · P0 · Evidence: A-01, A-08, A-36 · Status: done (3ccfc74) ·
Verified: unit, CI-Win.

**B-7.2 Precedence (allow before block)** · P0 · Evidence: A-09 · Status: done (3225c0c): WFP
filters weighted in rule order · Verified: unit (compared with the rule engine), CI-Win.

**B-7.3 Unseen programs, per-program QoS rate** · P1 · Evidence: A-18, A-35 · Status: done with the
packet driver (one rate per rule); without it reported per rule. Block rules by name still need the
program to have been seen once, or a full path · Verified: unit, CI-Win.

**B-7.4 Native APIs (WFP, ETW, packet driver)** · P1 · Status: done:

* blocking, first match wins, ask before the first packet, repair: WFP from user mode (3225c0c);
* UDP and TCP counts: a real-time ETW session on Microsoft-Windows-Kernel-Network, payload bytes per
  connection, short ones reported once after they close, the program noted at the first data, a pid
  reused by another program left unattributed (029ef9c, eee02c4);
* names: the DNS client's ETW events (eee02c4);
* limits in both directions: WinDivert, optional (ece9a4a and after).

Verified: unit; CI-Win `windows_enforce`, `udp_bytes_are_counted_per_process`,
`short_tcp_connections_are_counted`, `counting_keeps_up_with_fast_transfers`, `lookups_are_seen` ·
Limits: a driver of our own needs EV signing and Microsoft attestation, which the project can't do
without the owner.

**B-7.5 Close connections over IPv6** · P2 · Status: partial: a block cuts them (CI-Win); closing one
by hand is still IPv4 TCP only (`SetTcpEntry`).

**B-7.6 RTT** · P2 · Status: not started (EStats path exists).

**B-7.7 Real desktop validation** · P0 · Acceptance: [TESTING-WINDOWS.md](TESTING-WINDOWS.md)
checklist run on Windows 10 and 11 desktops (blocking traffic, upload rate, tray, notifications,
multiple users, sleep/resume, VPN) · Status: not started · Needs: the owner or a tester with real
machines.

## 8. macOS

**B-8.1 Native backend** · P3 · Acceptance: Network Extension content filter for monitoring and
blocking; bundle identity and code signature; documented entitlement, signing, notarization ·
Status: not started; not claimed · Needs: an Apple developer account and the Network Extension
entitlement.

## 9. Accounting

**B-9.1 Accounting model and coverage** · P1 · Acceptance: app/process/connection/interface bytes
distinguished; loopback, LAN, Internet, VPN; unattributed traffic shown; coverage and quality shown
· Status: partial: per-app and interface totals; loopback excluded by default; eBPF vs `tcp_info`
noted in the UI; no LAN/WAN/VPN split; unattributed not shown · Verified: kernel.

**B-9.2 Counter edge cases** · P0 · Evidence: A-20, A-21 · Acceptance: no double counting after
transient read failures or late sockets · Status: done (51329e4): a missing reading keeps the
previous one; a failed eBPF map read is "no reading", not zero; a late socket holding more than the
interfaces moved is baselined · Verified: unit · Limits: a late socket that moved less than the
interfaces did in one tick is still counted in full (it may really be new).

**B-9.3 Suspend, resume, clock changes** · P0 · Evidence: A-41 · Status: partial (d06165a):
rates use monotonic time; quota periods don't restart on a small step back (< 2 h); history isn't
pruned until a forward jump has held for an hour, and samples from a brief jump are dropped ·
Verified: unit · Limits: suspend/resume not tested on a real machine.

**B-9.4 Accuracy benchmark** · P1 · Acceptance: counted bytes vs a known transfer, per protocol ·
Status: partial (limit accuracy measured in the kernel harness) · See BENCHMARKS.md.

## 10. Application identity

**B-10.1 Identity and grouping** · P2 · Acceptance: helper processes grouped (browsers, Steam,
Electron); user groups; history kept across updates where identity is established · Status: not
started (identity = executable path; names/icons from `.desktop`/version info).

**B-10.2 Integrity** · P2 · Acceptance: tell update from replacement (package manager, code
signature); pinned rules · Status: partial: SHA-256 fingerprints and a change alert exist;
package/signature checks and pinning not started.

## 11. Rule engine

**B-11.1 Matchers and actions** · P1/P2 · Acceptance: overhaul §11 list · Status: partial:
app, user, protocol, direction, remote CIDR, local/remote ports, schedule, metered/named network,
domain; allow, block, limit, quota; ask (global mode). Not started: app groups, publisher,
interface, local address, country/ASN rules, priority, warn/log actions, temporary rules,
idle-only.

**B-11.2 Rule simulator ("why")** · P2 · Acceptance: for a given connection: matching rules,
order, winning access rule, limits, quotas, schedule/network conditions, platform gaps, installed
policy; CLI, API and UI · Status: done (3184e95, 6c23782): `POST /api/simulate` (viewers allowed:
it changes nothing), `nwl simulate`, dashboard "Test…" on the Rules tab and in an app's details.
Gives the verdict, deciding rule, limits, quotas and every rule's outcome (off, not in effect now,
which condition differs, decided earlier) with platform gaps · Verified: unit, API test, manual
(Playwright) · Limits: evaluates the rules as the daemon has them now (current time and network);
"installed policy" is shown as gaps, not by reading the firewall back.

**B-11.3 Directional quota semantics** · P1 · Evidence: overhaul §11 · Status: partial: an
exhausted quota blocks both directions on every platform (documented); counting respects the
quota's direction.

**B-11.4 Domain + remote in one rule** · P1 · Evidence: A-28 · Status: done (9b4ac41): both must
hold · Verified: unit (`domain_rules_become_addresses`).

**B-11.5 One-click block inserted first** · P1 · Evidence: A-23 · Status: done (d06165a): GUI
one-click block and the "Block" answer go first; "blocked" in the app list is decided like
enforcement · Verified: unit.

## 12. Ask before connecting

**B-12.1 Hold new connections until answered** · P1 · Depends on: B-6.1, B-7.4 · Status: partial:
done on Windows, before the first packet (3225c0c; CI-Win). Linux is sample-based; the triggering
connection is closed (fe90f83). Documented.

**B-12.2 More answers and context** · P2 · Acceptance: once / session / always / this network /
for a period / block once / block always / advanced; publisher, destination, port, network,
previous decisions; grouping; storm limits; timeout default; GUI disconnect safe · Status:
partial: allow, allow once, block; allow or block for a while (bc0f814; 15 min / 1 h / 8 h in the dashboard,
`nwl answer APP allow|block --for 1h`, `{"allow_for": SECS}` / `{"block_for": SECS}`, 1 min to 30
days), then asked again (block: an expiring rule, the app not remembered). "Allow once" is no longer remembered or reported as a new app
(A-22, d06165a, unit test). The prompt is a card that names the hosts the app is trying to reach and
can be put off with "Later" (03d775b, b4a0014); an app one of the user's rules already blocks isn't
asked about but stays held (b4a0014, `apps_a_rule_blocks_are_not_asked_about`).

**B-12.3 System services exempt** · P0 · Evidence: A-16 · Status: done: ask mode doesn't hold
programs run by root or system accounts (uid < 1000), or on Windows programs in the Windows folder,
unless `ask_system_services` is set (dashboard checkbox, `nwl ask --system-services on`) ·
Verified: unit · Limits: a program a user runs with sudo counts as a system service.

**B-12.5 Names and icons of user-installed Windows programs** · P2 · Evidence: A-49 ·
Acceptance: programs outside the Windows and Program Files folders get their name and icon, read
by a process without SYSTEM rights (a restricted, low-integrity helper, or the desktop app) ·
Status: not started; the service shows them by file name (595d6d1).

## 13. Bandwidth management

**B-13.1 Priorities and fair sharing** · P1 · Depends on: B-6.2 · Status: not started.
**B-13.2 Global, group, per-connection limits; bursts; guarantees** · P1 · Status: partial
(global and per-app limits on Linux, and on Windows with the packet driver).
**B-13.3 Adaptive capacity and presets** · P2 · Status: partial: rule presets exist (static);
capacity estimation and automatic modes not started.

## 14. Quotas and budgets

**B-14.1 Quota scopes and cycles** · P2 · Status: partial: app/remote quotas, day/week/month,
direction; not: group, machine-wide, per-network, session, custom billing day, temporary
allowance.
**B-14.2 Threshold actions** · P2 · Status: partial: warn at 80 %; at 100 % block, or slow to a
chosen rate (`then_limit`, f946be3: engine test, kernel measurement of the stand-in limit, end to
end with the daemon in a private network namespace); not: ask, switch profile; thresholds not
configurable.
**B-14.3 Rollover robustness** · P0 · Evidence: A-41 · Acceptance: DST, time zone, restart,
interrupted save tested · Status: partial: period keys tested, including clock steps back;
crash-safe saves done; period boundaries tested against real zone rules (`chrono-tz`, tests
only): a 25-hour fall-back day, a month an hour short, a midnight skipped by DST; a period never
goes back when the local date does because the time zone changed (travel) or the clock was
nudged back: only a step back of the clock itself by 2 hours or more is believed
(`period_keys`) · Open: not tested on a real machine changing zones.
**B-14.4 Forecasts** · P2 · Status: done for quotas: each quota reports when it starts over,
its use by the end of the period at the pace so far, and when it runs out if sooner
(`/api/quotas`, `nwl quotas`, the rules list). The pace counts only the time the quota was
actually counted (a new rule, a mid-month install), and nothing is projected in the first hour
or twentieth of the period · Limits: a straight-line pace, no weekday pattern · Verified: unit
(`periods_and_forecasts`: month and year ends, leap February, ISO weeks, counting started
mid-period; `periods_across_daylight_saving_changes`), CLI against the demo daemon.

## 15. DNS and destinations

**B-15.1 Trust DNS answers only for own queries** · P0 · Evidence: A-17 · Status: done: answers
must match a query this host sent (server, port, id, question); host-name labels only; names per
address and CNAME chains capped · Verified: unit, kernel (forged and unsolicited answers ignored) ·
Limits: on-path attackers can still race answers (plain DNS); answers to containers' queries
aren't believed (they aren't sent by this host).
**B-15.2 TCP DNS, CNAME chains, TTL, IDN** · P2 · Status: partial (UDP answers with TTL and CNAMEs;
on Windows the DNS client's events; TCP DNS and IDN display not done).

**B-15.4 Encrypted DNS** · P1 · Status: partial (ece9a4a): Linux names TLS connections by the site in
their handshake (kernel test); preset "No encrypted DNS"; names a program only claims never widen an
allow rule · Not: QUIC, ECH (hidden by design), handshakes on Windows.

**B-15.3 Limits documented** · P1 · Status: partial: README and capability matrix say domain rules
match addresses; the matrix has a section on shared addresses, first connections and encrypted DNS.

## 16–17. Connections and communication map

**B-16.1 Inspector fields and actions** · P2 · Status: partial: app, process, addresses, ports,
protocol, state, rate, host name, country, ASN/owner, deciding rule, limits; close, block
remote, limit; local GeoIP only. Not: search/filters/grouping, per-connection history, RTT column,
copy details.
**B-17.1 Communication map** · P2 · Status: not started (per-app remote host list exists).

## 18. Alerts

**B-18.1 Alert coverage** · P2 · Status: partial: new app, program changed, traffic spike,
quota 80/100 %, enforcement errors, desktop notifications (buttons on Linux). Not: new
destinations, repeated blocks, metered transitions, policy-change alerts, severity, quiet hours,
webhooks/MQTT.

## 19. Persistence

**B-19.1 Crash-safe JSON** · P0 · Evidence: A-12, A-25 · Status: done for safety (fsync, `.bak`,
recovery; dff17a3) · Verified: unit.
**B-19.2 SQLite (WAL) for history/usage** · P2 · Acceptance: migrations from JSON, retention,
pagination, deletion · Status: not started (evaluated; rules and settings stay JSON).
**B-19.3 Single owner** · P0 · Status: done (lock file, dff17a3) · Verified: unit.

## 20. Concurrency

**B-20.1 No slow work under the engine lock** · P0 · Evidence: A-10 · Status: done: policy
installation runs outside the lock on an owned copy; the monitor's `/proc` and socket scans run
before the lock is taken; periodic statistics saves are serialized under the lock and written and
flushed to disk after it is released (a failed write marks everything for the next save) ·
Limits: rule changes still save the rules file (small) under the lock, so the API answers only
once a change is on disk; serializing the history (large) still happens under the lock ·
Verified: unit (`saves_are_prepared_then_written`), manual (rule-to-kernel latency,
BENCHMARKS.md; state files written by the demo daemon).
**B-20.2 Bounded wake-ups, coalesced reapply** · P1 · Evidence: A-10, A-39 · Status: partial:
re-apply requests coalesced to one queued (unit test: 20 changes → 1 wake-up); close requests
still unbounded (admins only, each waits ≤ 5 s).
**B-20.3 Policy versions; health and last-success times** · P1 · Status: partial: desired and
installed policy fingerprints, last success and failing-since in status and `nwl status`;
monitoring health separate from enforcement not done · Verified: unit.
**B-20.4 Snapshot failure handling** · P1 · Evidence: A-24 · Status: done (ec2750e): schedules and
quota periods advance and the policy is re-applied without a snapshot; after 3 failures the status
carries `monitoring_error` (CLI, dashboard pill) · Verified: unit.

## 21–23. UI, accessibility, localization

**B-21.1 Navigation and overview** · P2 · Status: partial: overview, apps, connections, rules,
usage/history, events exist; enforcement and monitoring problems, a pause and rules with gaps are
shown above the tabs with an action (03d775b); usable from 380 px wide (UI test
`everything_fits_the_window`); not: budget summary.
**B-21.2 Apps view** · P2 · Status: partial: names, icons, live speed, sparklines, limit/block
status, quick actions, stable rows, sorting, search, data cap from the row (03d775b); not: groups,
multi-select bulk actions.
**B-21.3 App detail with "why"** · P2 · Depends on: B-11.2 · Status: partial: "Test a
connection…" in the app's details opens the simulator for that program; the details sit beside the
list with the app's rules, cap, hosts and connections, each linking to the rule that decides
(03d775b); the status, the rule behind it and what to do about it are said in words (73a4184); not: a
written explanation per connection.
**B-21.4 Rule editor** · P2 · Status: partial: builder, reorder, enable/disable, import/export,
undo of deletes, per-rule "not enforced" notes (3ccfc74), preview (B-5.7), duplicating, search, the
rule in words, a warning when a rule blocks every app, typed input kept on a stray click (03d775b); rules that hide
or repeat each other are pointed out in the form and the list (73a4184).
**B-21.5 Tray** · P2 · Status: partial (Linux tray with quick actions); emergency entry, profiles,
quota not done.
**B-21.6 Onboarding** · P2 · Status: partial: a getting-started card on the first run (what to
click, asking about new apps, presets; 03d775b); not: a guided setup.
**B-22.1 Design system and themes** · P2 · Status: done for the current views: shared dialogs,
buttons, badges, tables and empty states; seven themes; text, weak text and text on the accent at
4.5:1 or better, four text sizes (03d775b) · Verified: unit (theme contrast), screenshots in the
light and dark themes.
**B-22.2 Accessibility** · P2 · Evidence: G-08 · Acceptance: keyboard, focus, labels, scaling,
non-color status; screen-reader workflow tested · Status: partial (03d775b, b4a0014): every control
has a name and a role, Tab reaches each one with a visible outline, single-key shortcuts, status
shown by symbols and words as well as color · Verified: UI tests through the accessibility tree
(`every_control_has_a_name`, `tab_moves_through_controls_with_an_outline`) · Limits: not tried with
a real screen reader; the web dashboard has no screen-reader access, because eframe doesn't pass the
tree on in the browser; Shift+Tab still stops at graph axes.
**B-23.1 Localization** · P2 · Evidence: G-09 · Acceptance: message ids, locale formatting, EN
first, ms/zh-Hans/id/ta candidates, completeness checks; no claimed native review · Status: not
started.

**B-23.2 UX audit and redesign** · P1 · Status: done: [UX-REVIEW.md](UX-REVIEW.md) lists every finding
with its severity and what was done, an independent review's included (73a4184 and the commit after
it) · Verified: UI tests, screenshots of every view in light, dark, narrow and low windows · Limits:
no test with real users, a real desktop's tray or a screen reader.

## 24. Network profiles

**B-24.1 Detection beyond NetworkManager** · P2 · Status: not started (NetworkManager and Windows
connection cost today).
**B-24.2 Profiles** · P2 · Status: partial: rules conditioned on metered or named networks;
named profiles (home/office/…) not started.

## 25. NattoWokScanner

**B-25.1 Name conflicts** · P0 · Evidence: G-04 · Status: done (e8ee4a6): `nattowok-limiter`
binary, launcher, icons, packages; state directory migrated · Verified: CI (package names);
installing both side by side not yet run · Limits: old `nattowok` desktop entry name kept nowhere.
**B-25.2 Optional integration** · P3 · Depends on: B-26 · Status: not started.

## 26. Remote management

**B-26.1 Secure remote administration** · P3 · Acceptance: off by default; enrollment, per-device
identity, mTLS, rotation, revocation, roles, audit · Status: not started.

## 27. CLI and API

**B-27.1 CLI quality** · P2 · Status: partial: `--json` everywhere, consistent errors, new
`whoami`, `access`, `dashboard`; `nwl add` crashed on every use (A-56, fixed, with a test that
checks the whole command line definition); completions and documented exit codes not done.
**B-27.2 New commands** · P2 · Status: partial: emergency recovery (`nwld --clear`), backup and
restore, history exist; capabilities, validate, simulate, verify, priorities, profiles, groups not.
**B-27.3 Versioned API and schemas** · P2 · Status: not started.

## 28. Performance

**B-28.1 Benchmarks** · P1 · Status: partial (see BENCHMARKS.md) · Limits: no desktop hardware,
no multi-gigabit links available here.

## 29. Testing

**B-29.1 Security regression tests** · P0 · Status: partial: unauthorized changes, history
access, rebinding, CSRF, malicious rule names (Windows), unsafe paths, corrupted state, second
instance, external flush, PID reuse (unit); malformed outside data: every parser that reads it
(DNS answers, captured packets, sock_diag messages, process events, ETW records, the root
helper's frames) gets 20,000–40,000 damaged and random inputs from a fixed seed
(`nwl_core::garble`) and must not panic, loop or accept a malformed result; CNAME loops and
chains past the limit have their own test. Not: failed rollback; coverage-guided fuzzing
(cargo-fuzz needs nightly, so it isn't in CI).
**B-29.2 Linux namespace-isolated tests** · P1 · Status: partial: the kernel harness runs in a
network namespace of its own (7ddb6e2), on loopback, in CI; UDP upload limits covered; not
covered: IPv6, download limits for UDP, a veth pair standing in for a real link.
**B-29.3 Windows real-machine tests** · P0 · Same as B-7.7.
**B-29.4 UI tests** · P2 · Status: partial (Playwright check of sign-in; egui unit tests).

## 30. CI and release security

**B-30.1 CI coverage** · P1 · Status: partial: fmt, clippy, tests, kernel tests, wasm, Windows
service/installer/firewall checks, macOS build, packages; not: `cargo audit`/`deny`, licenses,
secret scanning, SBOM, checksums, provenance, signing, MSRV job.

## 31. Installation

**B-31.1 Packages** · P2 · Status: partial: deb, rpm, Windows installer (service, uninstall
cleanup); not: AUR, WinGet, signing, repair, keep/delete user data choice.

## 32. Diagnostics

**B-32.1 Diagnostics** · P2 · Status: partial: status shows backends, warnings, gaps, last
success, monitoring failures; Windows log rotates at 4 MiB (A-48, unit test); not: diagnostic
bundle with redaction, resource usage.

## 33. Documentation

**B-33.1 Docs set** · P1 · Status: partial: README, getting started, Windows testing, audit,
architecture, security model, capabilities, benchmarks, this backlog, progress; not: CLI/API
reference pages, troubleshooting, privacy statement, updated screenshots.

## 34. Further opportunities

**B-34.1 Evaluate** temporary boosts, background sync pause, LAN/WAN split, per-user bandwidth,
categories, widgets, forecasts, competitor import, gateway mode, Home Assistant · P3 · Status:
not started · Limits: host-level enforcement can't control other devices; any gateway mode
would be a separate mode.

## 37. Final acceptance

**B-37.1 Final audit and report** · Status: not started (at the end of the overhaul).
