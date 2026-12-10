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

## Verification status

| Check | Result |
|-------|--------|
| Linux unit + kernel tests (CI) | green at fe90f83, 0592ff7 |
| Packages (deb/rpm install, auth, state dir) | green at fe90f83 |
| macOS build | green at fe90f83 |
| Windows service, firewall and QoS checks | pending at 0592ff7 |
| Windows real desktop (TESTING-WINDOWS.md) | not run: needs a real machine |

## Next

1. Windows CI result for the firewall/QoS checks; fix whatever it finds.
4. A-20/A-21/A-41: counting edge cases and clock jumps (B-9.2, B-9.3).
5. A-22/A-23: allow-once and one-click block placement (B-12.2, B-11.5).
6. Rule simulator (B-11.2) and `/api/capabilities` (B-3.3).
7. A-06: Windows state directory ACL.
