# Platform capabilities

What each backend actually does, and how we know. A feature counts as **verified** only when a test
exercised it on that platform's real kernel or OS (CI runners or a named manual test). Code that
only compiles, or only works in the simulated backend, is not counted.

Legend:

* **✔ verified**: tested on the real platform (where: CI unless noted).
* **✔ implemented**: in place and unit-tested, not yet exercised end-to-end on the platform.
* **◐ partial**: works with a stated limitation.
* **✘ not supported**: reported per rule as "not enforced" (see below), never silently changed.
* **— n/a**.

The running daemon reports the same matrix for its own backends, decided at start (for example,
without eBPF it says UDP isn't counted per app): `nwl capabilities`, `GET /api/capabilities`, or
click the status pill in the app. `nwl simulate` (or "Test…" on the Rules tab) shows which rule
decides for a given connection and whether this system enforces it.

The daemon reports, per enabled rule, any part the backend doesn't enforce (`nwl status`,
`nwl rules` marks them `on*`, the app shows "Not enforced: …" under the rule and in the status
pill). A rule is never translated into a broader or narrower one without saying so.

## Monitoring

| | Linux (root) | Linux (no root / `--no-ebpf`) | Windows | macOS |
|---|---|---|---|---|
| Sockets and owning process | ✔ verified (sock_diag + `/proc`) | ✔ verified | ✔ implemented (IP Helper, TCP + UDP tables, IPv4 + IPv6) | ✘ |
| Per-app TCP bytes | ✔ verified (eBPF per-socket counters) | ✔ verified (`tcp_info`, payload bytes) | ✔ verified (the larger of TCP EStats and the ETW kernel network trace per connection, Administrator; Windows CI: exact counts, also of 3.8 GB sent in 2 s with no events lost). Connections open before the start count from then on. If Windows drops trace events, that is shown as a warning | ✘ |
| Per-app UDP / QUIC bytes | ✔ verified (eBPF) | ✘ | ✔ verified (ETW kernel network trace, Administrator; Windows CI: exact loopback counts per port): UDP payload bytes per process and port, no headers | ✘ |
| Short-lived sockets (open and close between samples) | ✔ verified (`short_lived_sockets_are_attributed`) | ✘ | ✔ verified (ETW; Windows CI: TCP connections, IPv4 and IPv6, and UDP sockets closed before any sample are counted exactly; the program is noted at the first data) | ✘ |
| Machine totals per interface | ✔ verified (`/proc/net/dev`) | ✔ | ✔ implemented (`GetIfTable2`) | ✘ |
| RTT per connection | ✔ (TCP, `tcp_info`) | ✔ | ✘ | ✘ |
| DNS names for connections | ✔ verified (answers matched to this machine's own queries; kernel test with forged and unsolicited answers). ◐ encrypted DNS: the site named in the TLS handshake on port 443 (kernel test); not with ECH or QUIC | lookups only | ✔ verified (lookups through Windows' DNS client, from its ETW events; Windows CI: a subdomain is seen). ✘ lookups programs make themselves (encrypted DNS in a browser, `nslookup`) | ✘ |
| App names and icons | ✔ implemented (`.desktop` entries) | ✔ | ✔ implemented (version info, embedded icon) | ✘ |
| Network / metered detection | ✔ implemented (NetworkManager over D-Bus) | ✔ | ✔ implemented (connection cost) | ✘ |

Counted bytes differ by source: eBPF counts IP packet sizes (headers and retransmissions included,
what an ISP meters); `tcp_info` and Windows count payload.

## Enforcement

| Rule | Linux | Windows | macOS |
|---|---|---|---|
| Block an app | ✔ verified (nftables `socket cgroupv2`, kernel harness) | ✔ verified (Windows Filtering Platform; Windows CI: TCP and UDP, IPv4 and IPv6, and a connection to the internet); by program file, so for programs seen running or given as a full path | ✘ |
| Block by remote address / port / protocol | ✔ implemented (rendering tested; table loads in the kernel harness) | ✔ verified (network and port range out, local port in; Windows CI) | ✘ |
| Block by user (`uid`) | ✔ implemented (`meta skuid`) | ✘ | ✘ |
| `allow` before a later `block` (first match wins) | ✔ implemented (rule order kept in the table) | ✔ verified (filter weights follow the rule order; Windows CI). The filters are also compared with the rule engine for generated rules and connections. An allow doesn't open what Windows Firewall itself blocks | ✘ |
| Download limit per app | ✔ verified (policing, 1 MB/s within ±15 % in the kernel harness) | ✔ verified with the packet driver (Windows CI: a real HTTPS download with a 500 KB/s limit ran at 481–484 KB/s; on loopback, two downloads of one app together at 5.04–5.06 MB/s of 5 MB/s; other apps not held to it). ✘ without it (reported) | ✘ |
| Upload limit per app | ✔ verified (queued with tc HTB; TCP and UDP 1 MB/s within ±15 %, no send errors, in the kernel harness; policing on interfaces with their own queueing) | ✔ verified with the packet driver (Windows CI: a real HTTPS upload with a 300 KB/s limit ran at 288 KB/s; on loopback 3.01–3.03 MB/s of 3 MB/s, datagrams 2.91–2.96 MB/s). Without the driver a QoS throttle: installation verified in CI, rate not measured; per program, so a rule matching N programs allows N × the rate (A-35) | ✘ |
| Global limit (no app) | ✔ implemented | ✔ verified with the packet driver (Windows CI: on loopback 20.1–20.2 MB/s of 20 MB/s). ✘ without the driver (reported) | ✘ |
| Quota (block when used up) | ✔ implemented (engine tested; enforcement = block) | ✔ implemented (enforcement = block both directions) | ✘ |
| Quota (slow down when used up) | ✔ verified: becomes a limit rule; end to end with the daemon in a private network namespace, a 500 kB/s `then` measured 567 kB/s, full speed again once removed. Only sockets opened after the app was placed slow down (see the limit row below) | ✔ implemented with the packet driver (becomes a limit). ◐ Without it a QoS throttle: uploads only, per program (A-35); a download `then` is reported as not enforced | ✘ |
| Domain rule | ◐ addresses from DNS answers, TLS handshakes and lookups (see limits) | ◐ addresses from the DNS client's events and lookups (see limits) | ✘ |
| Schedules, metered / named networks | ✔ implemented (engine; platform-independent) | ✔ implemented | — |
| Ask before a new app connects | ◐ held from the next sample (≤ 1 s); the connection that triggered it is closed | ✔ verified: a program nobody decided about can't send its first packet, and the attempt is reported (Windows CI). Programs that come with Windows and services aren't held unless asked to | ✘ |
| Already-open connections when a block applies | ✔ implemented (closed via sock_diag destroy) | ✔ verified (Windows checks open connections again; Windows CI: TCP and UDP, IPv4 and IPv6 cut) | ✘ |
| Already-open connections when a limit applies | ✘ sockets created before the process was placed aren't limited | ✔ implemented with the packet driver | ✘ |
| New process of a limited/blocked app | ◐ placed when it starts (process events): blocked with no sample in between in the kernel test; a connection in the same instant can slip; next sample (≤ 1 s) without process events (containers) | ✔ filters match the program file, so every process of it from its first packet; limits from the first packets (the socket's owner is looked up as it appears) | ✘ |
| Essential traffic never blocked | ✔ verified (DHCP, DHCPv6, ND/RA, MLD, PMTU; API port on loopback) | ✔ implemented (the same, as filters above all others) | — |
| Loopback | excluded unless `--include-loopback` | excluded unless `--include-loopback` (verified) | — |
| Containers / other network namespaces | ✘ not covered (A-32) | — | — |
| Forwarded (router) traffic | ✘ host traffic only | ✘ | ✘ |

### Queued uploads, policed downloads

Linux upload limits are *queued*: nwld puts a tc HTB tree (handle `4e57:`) on every interface
that is up and still on the kernel's default queueing, with one class per upload limit, and the
nftables table tags each limit's packets with its class (`meta priority`). Senders block as on a
slower link instead of getting errors; in the kernel harness a UDP sender held to 1 MB/s saw no
send errors, where policing gave it millions of `EPERM`s and a 30 % overshoot. Traffic no limit
covers goes through an unlimited class. An interface someone else configured (SQM, a VPN's own
setup) is left alone; uploads there are policed, and status says so. Traffic that two upload
limits match is queued by the first and policed by the others. Needs `tc` (iproute2); without it
uploads are policed. The tree is removed on clear, at start after a crash, and by the systemd
unit's `ExecStopPost`.

Download limits are *policing*: packets above the rate are dropped, which TCP answers by slowing
down; the first second can overshoot (the kernel's bucket holds one second of rate), and UDP
downloads lose packets. They act on packets that have already crossed the link: they slow the
sender down, they can't prevent the bytes from arriving. Download queueing (IFB) is in the
backlog (B-6.2).

### Limits on Windows: the packet driver

Windows itself can only throttle uploads (QoS policies). Everything else needs a driver, and one
this project could write would need signing by Microsoft. [WinDivert](https://reqrypt.org/windivert.html)
is such a driver, already signed, under the LGPL. If `WinDivert.dll` and `WinDivert64.sys` (2.2) are in
nwld's own folder, and only administrators can write there, limits work in both directions:

* While there is at least one limit, every TCP and UDP packet that isn't loopback goes through nwld,
  which holds back those of limited apps until their limits have room. Without limits nothing is
  diverted, and if nwld ends, Windows ends the diversion.
* One rule is one rate, whatever it matches; several limits on the same traffic all hold.
* A queue holds up to 0.2 s of traffic (at least 24 KB), then drops, which makes TCP senders slow
  down. Downloads are held back after they crossed the link, as on Linux.
* Traffic inside the computer (`--include-loopback`) moves in packets of up to 64 KB, too few a
  second under a slow limit: at 300 KB/s, TCP reached only about 210 KB/s (Windows CI). At 3 MB/s it
  used all of it. Traffic on the network isn't affected.
* Not limited: IP fragments after the first, and protocols other than TCP and UDP.
* Some antivirus programs flag WinDivert, because malware has used it too, and some games' anti-cheat
  refuses to run beside it. That is why the installer offers it unticked.

Installing, removing, sharing it with other programs, its license and signatures:
[PACKET-DRIVER.md](PACKET-DRIVER.md).

### What domain rules can't do

Domain rules match addresses. Different sites can share one (large hosting companies), so blocking
one can block another. A name is learned when it is looked up, so the first connection can be over
before a rule covers its address, except for names a rule spells out, which are looked up ahead. An
`allow` rule waits until nwld has looked a name up itself, so the first connection to it may still
be blocked. Encrypted DNS hides names. On Linux the TLS handshake usually still gives the site away;
with ECH, QUIC, and on Windows, it doesn't. The preset "No encrypted DNS" blocks the well-known
services so that browsers use the system's DNS; it can't know them all.

## Safety and recovery

| | Linux | Windows |
|---|---|---|
| Atomic policy update | ✔ verified (nftables transaction) | ✔ filters: one transaction; QoS policies: staged generations, verified in CI |
| Previous policy kept when an update fails | ✔ (transaction) | ✔ implemented (new generation removed, old kept) |
| Detects and repairs external changes | ✔ verified (table checked every 10 s, reinstalled, reported) | ✔ verified (filters checked every 10 s, put back, reported) |
| Cleanup after a crash | ✔ (`ExecStopPost=nwld --clear`) | ◐ block rules stay in force and the service restarts; what "ask" held and the packet diversion end with the process; `nwld --clear` by hand |
| Cleanup on uninstall | ✔ (prerm / rpm script) | ✔ verified in CI |
| Emergency off switch | `nwl pause`, `nwld --clear` | `nwl pause`, `nwld --clear` |
| Single daemon per state directory | ✔ verified | ✔ implemented |

## macOS

Only the simulated backend (`nwld --demo`) runs. Monitoring and enforcement need a Network
Extension (content filter) signed with Apple's entitlements, and notarization; that requires an
Apple developer account and Apple's approval, which this project doesn't have. Nothing on macOS is
claimed as supported.

## Requirements

* **Linux**: cgroup v2; nftables with `socket cgroupv2` (Linux 5.13+) for app rules (probed at
  start; without it app rules are reported as not enforced); root for enforcement and eBPF
  counters.
* **Windows**: Windows 10 or 11, run as the service (LocalSystem) for enforcement and per-app counts; limits on downloads need the packet driver (above).
