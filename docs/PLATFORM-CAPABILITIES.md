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
| Per-app TCP bytes | ✔ verified (eBPF per-socket counters) | ✔ verified (`tcp_info`, payload bytes) | ◐ TCP EStats (needs Administrator; connections seen after start) | ✘ |
| Per-app UDP / QUIC bytes | ✔ verified (eBPF) | ✘ | ✔ verified (ETW kernel network trace, Administrator; Windows CI: exact loopback counts per port): UDP payload bytes per process and port, no headers | ✘ |
| Short-lived sockets (open and close between samples) | ✔ verified (`short_lived_sockets_are_attributed`) | ✘ | ◐ UDP verified (ETW; Windows CI: a socket closed before any sample is counted; the program is noted at its first datagram); TCP only if open at a sample | ✘ |
| Machine totals per interface | ✔ verified (`/proc/net/dev`) | ✔ | ✔ implemented (`GetIfTable2`) | ✘ |
| RTT per connection | ✔ (TCP, `tcp_info`) | ✔ | ✘ | ✘ |
| DNS names for connections | ✔ verified (answers matched to this machine's own queries; kernel test with forged and unsolicited answers) | lookups only | lookups only | ✘ |
| App names and icons | ✔ implemented (`.desktop` entries) | ✔ | ✔ implemented (version info, embedded icon) | ✘ |
| Network / metered detection | ✔ implemented (NetworkManager over D-Bus) | ✔ | ✔ implemented (connection cost) | ✘ |

Counted bytes differ by source: eBPF counts IP packet sizes (headers and retransmissions included,
what an ISP meters); `tcp_info` and EStats count TCP payload.

## Enforcement

| Rule | Linux | Windows | macOS |
|---|---|---|---|
| Block an app | ✔ verified (nftables `socket cgroupv2`, kernel harness) | ◐ Windows Firewall program rule; installation verified in CI, blocking traffic not yet measured; only for programs seen running or given as a full path | ✘ |
| Block by remote address / port / protocol | ✔ implemented (rendering tested; table loads in the kernel harness) | ✔ implemented (firewall rule) | ✘ |
| Block by user (`uid`) | ✔ implemented (`meta skuid`) | ✘ | ✘ |
| `allow` before a later `block` (first match wins) | ✔ implemented (rule order kept in the table) | ✘ Windows Firewall applies blocks first; the block is **not installed** and reported | ✘ |
| Download limit per app | ✔ verified (policing, 1 MB/s within ±15 % in the kernel harness) | ✘ (needs a packet driver) | ✘ |
| Upload limit per app | ✔ verified (queued with tc HTB; TCP and UDP 1 MB/s within ±15 %, no send errors, in the kernel harness; policing on interfaces with their own queueing) | ◐ QoS throttle; installation verified in CI, rate not yet measured; applies per program, so a rule matching N programs allows N × the rate (A-35) | ✘ |
| Global limit (no app) | ✔ implemented | ✘ upload reported; download ✘ | ✘ |
| Quota (block when used up) | ✔ implemented (engine tested; enforcement = block) | ✔ implemented (enforcement = block both directions) | ✘ |
| Quota (slow down when used up) | ✔ verified: becomes a limit rule; end to end with the daemon in a private network namespace, a 500 kB/s `then` measured 567 kB/s, full speed again once removed. Only sockets opened after the app was placed slow down (see the limit row below) | ◐ becomes a QoS throttle: uploads only, per program (A-35); a download `then` is reported as not enforced | ✘ |
| Domain rule | ◐ addresses from DNS answers and lookups (see limits) | ◐ addresses from lookups only | ✘ |
| Schedules, metered / named networks | ✔ implemented (engine; platform-independent) | ✔ implemented | — |
| Ask before a new app connects | ◐ held from the next sample (≤ 1 s); the connection that triggered it is closed | ◐ same; only IPv4 TCP connections can be closed | ✘ |
| Already-open connections when a block applies | ✔ implemented (closed via sock_diag destroy) | ◐ IPv4 TCP closed; IPv6 and UDP flows continue until they end | ✘ |
| Already-open connections when a limit applies | ✘ sockets created before the process was placed aren't limited | ✘ | ✘ |
| New process of a limited/blocked app | ◐ placed when it starts (process events): blocked with no sample in between in the kernel test; a connection in the same instant can slip; next sample (≤ 1 s) without process events (containers) | ◐ firewall applies by program path at connect time once the rule is installed | ✘ |
| Essential traffic never blocked | ✔ verified (DHCP, DHCPv6, ND/RA, MLD, PMTU; API port on loopback) | ✘ (Windows Firewall rules are scoped to programs/addresses the user named) | — |
| Loopback | excluded unless `--include-loopback` | excluded by Windows Firewall rules' scope | — |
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

## Safety and recovery

| | Linux | Windows |
|---|---|---|
| Atomic policy update | ✔ verified (nftables transaction) | ✔ verified in CI (staged generations: new installed and checked before old removed) |
| Previous policy kept when an update fails | ✔ (transaction) | ✔ implemented (new generation removed, old kept) |
| Detects and repairs external changes | ✔ verified (table checked every 10 s, reinstalled, reported) | ✘ |
| Cleanup after a crash | ✔ (`ExecStopPost=nwld --clear`) | ◐ service restarts and reinstalls; `nwld --clear` by hand |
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
* **Windows**: Windows 10 or 11, run as the service (LocalSystem) for enforcement and EStats.
