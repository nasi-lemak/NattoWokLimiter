# Benchmarks

Measurements, how they were taken, and where. Numbers only count when the method is written down
and can be repeated; no comparison with other products is claimed.

## Environment

| | |
|---|---|
| Machine | cloud VM / container, 4 vCPU Intel Xeon @ 2.30 GHz |
| OS | Linux 6.18 |
| Build | `cargo build --release` (`panic = "abort"`, stripped) |
| Backends | `linux (sock_diag + eBPF)` monitor, `linux (cgroup v2 + nftables)` enforcer |
| Notes | no NetworkManager (network detection off), `--no-resolve`; sampling interval 1 s |

Not yet measured on a desktop, a laptop (battery), Windows, or links faster than loopback;
see "Not measured yet".

## Results (2026-12-10, fe90f83 and the commit adding this file)

| What | Result | Method |
|------|--------|--------|
| Idle CPU | **0.3 %** of one core | 15 sockets on the host; CPU time (`utime+stime` from `/proc/<pid>/stat`) over 60 s, after 10 s warm-up |
| Idle memory | **8.5 MiB** RSS (8.3–8.5 over 60 s) | `VmRSS` sampled every second |
| 2,000 open TCP connections | **1.9 %** of one core, **12.4 MiB** RSS | 2,000 loopback connections held open by a Python script (4,000 sockets to enumerate and attribute each second); same CPU method |
| Start-up | **36 ms** from launch to `/api/health` answering | includes eBPF load, cgroup scan, state load |
| Rule change → kernel | **18–34 ms** (10 runs, median ≈ 30 ms) | from starting `nwl add '<rule>'` (process start, sign-in, HTTP) until `nft list table inet nattowok` shows the rule |
| Download limit accuracy | **960–982 kB/s** for a 1 MB/s limit (3 runs) | kernel harness (`tests/linux_enforce.rs`): TCP over loopback with `--include-loopback`, 2 s warm-up, 3 s measured |
| Block | new connection times out | same harness |

Scripts: the CPU/memory and latency scripts are short shell loops around the commands above; the
limit numbers come from the real-kernel test that CI runs on every push.

## What the numbers mean

* Each second the daemon dumps all sockets (`sock_diag`), reads eBPF counters, scans `/proc` for
  socket owners, updates history, and re-renders the nftables script (installed only when it
  changed). Cost grows with the number of sockets: about 0.4 % of a core per 1,000 sockets here.
* Rule changes don't wait for the next sample: the API wakes the engine, and re-apply requests are
  coalesced, so a burst of changes costs one installation.
* The enforcer now runs outside the engine lock, so API calls aren't held up by `nft` or
  PowerShell.

## Not measured yet

* Throughput and latency overhead of monitoring on a real NIC at 100 Mbit/s, 1 Gbit/s, 2.5 Gbit/s+.
* UDP limits (policing drops UDP; shaping is planned), and TCP vs UDP comparisons.
* Thousands of short-lived connections per second.
* Disk writes per hour (statistics are saved every 30 s; size depends on history).
* UI responsiveness and battery impact.
* Windows (CPU, memory, policy installation time through PowerShell).

These need real hardware or a dedicated benchmark rig; until measured, nothing about them is
claimed.
