# Security model

`nwld` starts as root (Linux, systemd) or LocalSystem (Windows service). It changes the firewall,
QoS policies and process cgroups, and it records which program talked to which host. On Linux
only a small helper keeps root; the API, dashboard and rule engine run as the unprivileged `nwld`
account ([privilege separation](#privilege-separation-linux)). This document says who may do
what, what is defended against, and what is not.

For vulnerabilities, see [Reporting a vulnerability](#reporting-a-vulnerability).

## Assets

| Asset | Why it matters |
|-------|----------------|
| Enforcement (firewall, QoS, cgroups) | Anyone who controls it can cut the machine off the network or let a blocked app through |
| Rules and settings | Decide the above |
| Connection and usage history | Shows which programs talked to which hosts and when: private |
| The daemon's privileges | A bug that turns input into a command runs it as root / SYSTEM (Linux: the input-facing process has no privileges) |
| Sessions (tokens, browser cookies) | Carry a user's role |

## Who and what is in scope

| Actor | Trusted? | Notes |
|-------|----------|-------|
| root / Administrators | yes | They own the machine; they can always stop the service or run `nwld --clear` |
| Members of the admin groups | yes, for NattoWok Limiter | Default groups: `nattowok-limiter`, `sudo`, `wheel`, `admin` (Linux); the Administrators group (Windows) |
| Other local users | no | Refused by default; read-only ("viewer"), or "member" (rules on their own traffic only), if the owner turns that on |
| Web pages in the user's browser | no | Can send requests to `127.0.0.1` |
| Devices on the local network | no | Can send packets, including DNS answers |
| Programs being monitored and limited | no, but see [Limits](#limits-of-the-model) | Their names, paths, icons and `.desktop` files are untrusted input |
| Imported backups | no | Validated like rules from the API |

## Authentication and roles

The API listens on loopback only (`nwld` refuses a non-loopback `--listen`). Every `/api/` route
except `/api/health` needs a session. A session is a 256-bit random token, sent as
`Authorization: Bearer` (CLI, desktop app) or as an `HttpOnly; SameSite=Strict` cookie (browser).

Sessions are only issued over channels where the operating system tells the daemon who the client
is:

* **Linux / Unix**: Unix sockets in `/run/nattowok-limiter/` (`session.sock`, `login.sock`). The
  socket files are world-writable so any local user can ask; the daemon reads the caller's uid
  with `SO_PEERCRED` and looks up their groups. The directory is made mode `0755`; if it belongs
  to another account (someone prepared it to intercept clients), the daemon refuses to start.
* **Windows**: named pipes `\\.\pipe\nattowok-limiter-session` and `-login`, created by the
  service as the first instance (a squatting process makes startup fail instead of impersonating
  the service) and outbound-only. The daemon identifies the client from its process token
  (`GetNamedPipeClientProcessId` → `OpenProcessToken`). Membership of Administrators counts even
  when the token is filtered by UAC, since the user can always elevate.

| Role | Who | Can |
|------|-----|-----|
| admin | root / SYSTEM, the daemon's own account, members of the admin groups, Windows Administrators | everything: rules, pause, settings, access control, close connections, import |
| member | any other local user (Unix), **only if** `local_members` is on (`nwl access --members on`) | what a viewer can, plus add, change, move, confirm and remove blocks, limits and quotas that cover their own account's traffic (below) |
| viewer | any other local user, **only if** `local_viewers` is on (`nwl access --viewers on`) | read status, apps, connections, history, rules; nothing that changes state |
| (refused) | everyone else | gets a message naming the group to join |

**Members** (B-4.2) manage limits on themselves, say a shared family or lab computer where each
account may cap or block its own apps. The daemon decides what a member's rule is, whatever the
client sent: its `uid` condition is the member's own (another uid is refused), it is marked as theirs
(`owner`), and it can't be an allow rule. A member can change or remove only rules they own (an
administrator can change any; the rule stays the member's), and own at most 20. Since such a rule
allows nothing and only matches the member's own traffic, its place in the list can't weaken another
rule: limits and quotas always apply, and a block decides only that account's traffic. On Linux the
firewall rule carries `meta skuid`, and app rules for one account never move other accounts'
processes (`members_manage_only_their_own_rules`, `apps_only_in_a_container_are_reported`). Members
can't pause, change settings or access, import, answer prompts or close connections. Windows has no
member role: its firewall rules can't be limited to one account.

The dashboard reads its own role (`GET /api/session`: role, user, uid) and offers only what that
role may do, so a viewer or member doesn't meet controls that would be refused. This is for
clarity, not protection: the daemon checks every call whatever the client shows (36849a1).

Changing who has access (`admin_groups`, `local_viewers`, `local_members`) signs out every other
user's sessions.
Sessions expire after 12 hours idle; at most 256 exist (the oldest is dropped).

**Browser sign-in.** `nwl dashboard` (or "Open in browser" in the app) asks the login channel for a
one-time code valid for 60 seconds and opens `http://127.0.0.1:7657/login?code=…`. Redeeming it
sets the cookie and redirects; the code can't be used twice. The dashboard itself never sees the
token.

## Browser protections

* `Host` must be a loopback name (DNS rebinding).
* Requests with `Sec-Fetch-Site: cross-site` are refused (except the page itself).
* State-changing requests need the `X-NWL-Client` header (a cross-site form can't send it).
* `SameSite=Strict` cookie; `Content-Security-Policy` without inline script; `X-Frame-Options: DENY`;
  `X-Content-Type-Options: nosniff`; `Referrer-Policy: no-referrer`;
  `Cross-Origin-Resource-Policy: same-origin`; `Cache-Control: no-store` on the API.
* Icons (which may be SVG from user-writable places) are served with `CSP: sandbox`.
* Request bodies are limited to 1 MiB.

## Privileged operations and untrusted data

No input ever becomes code or a shell command:

* **Linux**: the nftables script is rendered from typed values; rule names in comments are
  stripped of quotes, backslashes and control characters; cgroup paths are checked against an
  allow-list (with systemd's `\xNN` escapes) and a process in a cgroup that fails it is left alone
  and reported. `nft` gets the script on stdin, never through a shell.
* **Windows**: filters are installed through the Windows Filtering Platform's own functions, as
  typed values. QoS policies are installed by one fixed ASCII PowerShell script
  (`-EncodedCommand`). Rule data travels separately, as base64 UTF-8 JSON on stdin, and is only ever
  passed as parameter values. Program paths with any quote mark or `$(…)` are data (tested in CI).
* `.desktop` files and icons from users' homes are read with limits (regular files only, no
  FIFOs, size caps, `O_NOFOLLOW`), only for that user's own apps, and icons must live in a real icon
  directory.
* Only NattoWok Limiter's own objects are touched: the nftables table `inet nattowok`, `nwl-*`
  cgroups it created, filters of our own WFP provider, QoS policies named `NattoWokLimiter …` (and
  firewall rules in the group `NattoWokLimiter`, from versions before the filters).
* **The packet driver** (Windows, optional): `WinDivert.dll` is loaded into the LocalSystem service,
  so only from nwld's own folder, by full path, and only if that folder is one that only
  administrators can write to (the Windows or Program Files folders, links resolved). No setting or
  environment variable points it elsewhere. Windows checks the driver's signature itself. Only
  `nwld --install-driver`, which needs an administrator, puts it there, and only files whose SHA-256 is
  built into nwld, so neither the download nor a file somebody passes it can bring anything else. The
  desktop app runs without administrator rights and starts that one command through Windows' own
  prompt; the API can't install or remove the driver ([PACKET-DRIVER.md](PACKET-DRIVER.md)). While limits
  exist, nwld sees whole packets; it reads the addresses and ports in their headers and nothing else.

## Privilege separation (Linux)

Everything that parses outside input (HTTP requests, JSON, browser sessions, the sign-in sockets,
imported backups, saved state) runs in a worker process under the `nwld` system account, with no
capabilities (checked in CI on the installed package). The root process opens the traffic
monitor, the enforcer and the DNS watcher, hands the state and sign-in directories to `nwld`,
starts the worker, and from then on only answers five commands on a private socket pair:
`snapshot`, `apply` (a rule set), `close` (one connection), `clear`, `dns` (names seen).

* Requests are length-prefixed JSON of at most 16 MiB, parsed into typed values; an unknown
  command or field, or a malformed message, ends the session and the worker is stopped.
* `apply` is checked against the helper's own latest snapshot, never one sent by the worker; rule
  fields reach nftables, cgroups and tc only as typed values or sanitized names (above).
* Handing over the state directory changes owners through handles opened with `O_NOFOLLOW`, and
  leaves symbolic links, devices and files with several hard links alone, so links planted by
  the worker can't make root change files elsewhere (tested as root).
* The worker can't outlive the helper (`PR_SET_PDEATHSIG`), and the helper exits with the worker.

So a flaw in the API code gives an attacker what an administrator of NattoWok Limiter can do
(change rules, close connections, read history), not root. Without the `nwld` account (the
packages create it) or with `--user root`, everything runs as root in one process; a missing
account is reported as a startup warning in the dashboard and `nwl status`. **Windows** still runs everything as LocalSystem in one service process.

## Data at rest

* Linux: `/var/lib/nattowok-limiter` is mode `0700`, owned by `nwld` (systemd `StateDirectoryMode`, `UMask=0077`);
  every file is written `0600`, to a temporary file that is synced and renamed, keeping the
  previous version as `.bak`. A damaged file falls back to its backup, or is set aside as
  `*.corrupt-<time>`; it never stops the daemon from starting.
* Windows: `%ProgramData%\NattoWokLimiter`. The service refuses a folder there that is a link or
  belongs to another account, and sets a protected ACL (SYSTEM and Administrators only, nothing
  inherited) before writing anything, its log included (A-06; Windows CI reads the ACL back).
* Only one daemon can own a state directory (an exclusive lock), so two can't fight over the
  firewall.

## Availability and recovery

A firewall tool must never leave someone stranded:

* **Essential traffic is always allowed**: DHCP, DHCPv6, IPv6 neighbour/router discovery
  and MLD, path-MTU messages; and the API port over loopback.
* **Pause**: `nwl pause` (or the button) lifts every rule at once; traffic is still counted. A
  pause doesn't survive a restart, so it can't be forgotten.
* **`nwld --clear`** removes everything enforcement installed, without starting the daemon (it
  refuses while a daemon runs). systemd runs it after every stop, including crashes
  (`ExecStopPost`); package removal runs it; the Windows uninstaller removes the service and
  everything it installed.
* **Failed updates keep the previous policy**: nftables applies a script as one transaction;
  so do the Windows filters; QoS policies are installed beside the old ones, which go only once the
  new ones were checked.
* **The status never claims more than is true**: `nwl status`, the API and the app show the last
  successful application, since when it has been failing, and every rule (or part) the platform
  doesn't enforce.
* Windows: the service restarts after a crash (5 s, 30 s, 30 s) and keeps its rules over a system
  shutdown so the machine isn't unprotected while starting again.

## Limits of the model

Stated plainly, so nobody relies on what isn't there:

* **Not a sandbox against hostile programs running as the same user.** App rules identify programs
  by path. A program can copy itself elsewhere, or (Linux) move itself back to a cgroup the user
  controls for up to one sampling interval; sockets it creates there aren't matched by app limits
  until it is placed again. Blocks close such connections at the next sample.
* **Not strictly a first-packet firewall for app rules.** On Linux a program an app rule names is
  placed in its cgroup when it starts (kernel process events, then a re-apply within
  milliseconds), so connections it makes after starting up are covered; one made in the instant
  between `exec` and placement is not. Where process events are unavailable (another network
  namespace, such as most containers) placement waits for the next sample (1 s). Ask mode notices
  new apps at the next sample. On Windows both hold from the first packet. Address, port and protocol rules apply from the first packet.
* **Domain rules match addresses**, learned from DNS answers seen on the machine. An answer is
  believed only if it matches a query this machine sent (server, client port, transaction id,
  question), and the kernel says the query was sent, not received. Someone who can *see* the
  query on the network can still race a forged answer, as with any unencrypted DNS. Names are
  checked to be host names; at most 32 names are kept per address. DNS over HTTPS/TLS is
  invisible.
* **Some names are only claimed.** A program on this computer can make up the site it names in a TLS
  handshake (Linux: nwld also reads the first message of TLS connections to port 443, nothing after
  it), and the lookups Windows' DNS client reports come from inside the program itself. Such names are
  shown and count for blocks and limits, not for `allow` rules, and can't push out confirmed ones.
  nwld looks up names that `allow` rules mention itself, and only what the name servers say counts. A
  program could still get an address blocked that a block rule by domain doesn't mean.
* **What the unprivileged worker can't read** (Linux, privilege separation): app names and icons
  from users' own `~/.local/share` are found only where home directories are readable by other
  accounts, and programs only their owner can read get no fingerprint. Traffic, sockets and
  enforcement are unaffected (they come from the root helper).
* No rate limiting on the API beyond the session and code caps (local callers only).
* A user with an admin role can do anything the daemon can do to the network; that is the point of
  the role.

## Reporting a vulnerability

Please report security issues privately through GitHub's "Report a vulnerability" (Security tab of
the repository) rather than in a public issue. Include the version (`nwld --version`), platform,
and steps to reproduce. You'll get an acknowledgement, and a fix or a documented mitigation, as
soon as practical.
