# Roadmap

What it takes to be the best tool in this space, roughly in priority order. Each item says *why*, so
trade-offs stay visible.

## Accuracy and control

- **eBPF enforcement (Linux).** Counting is done in eBPF already (every protocol, per socket,
  including short-lived sockets). Next, enforce there too: the same `cgroup_skb` programs can drop
  and police by socket owner, with the verdict decided at socket creation. That removes the
  one-tick window for new processes and the cgroup moves, and makes per-connection rules possible.
  Keep nftables as the fallback for older kernels.
- **Shaping downloads too.** Uploads are queued with tc HTB; downloads are still policed. An IFB
  device (or EDT pacing from eBPF) would queue them as well.
- **Priorities (NetBalancer-style).** Low, normal, high, or "only use idle bandwidth" per app. Needs
  shaping, and an estimate of link capacity measured from interface counters.
- **Windows packet path.** Done: blocking with the Windows Filtering Platform, all protocols counted
  with ETW, limits in both directions with the optional WinDivert driver. Next: a driver of our own,
  if antivirus trouble with WinDivert justifies the signing it needs.
- **macOS backend.** A Network Extension (content filter) for monitoring and blocking, and `pf` with
  `dummynet` for limits.

## Firewall experience

- **Ask mode.** Done: new apps are held until answered. On Windows they are held from their
  very first packet. Next: the same on Linux (today they are noticed at the next one-second sample),
  with an eBPF `connect` hook.
- **Domain names.** Done: DNS answers name connections and drive domain rules on Linux and Windows,
  TLS handshakes too on Linux, and a preset blocks encrypted DNS. Next: TLS handshakes on Windows, QUIC,
  and DNS over TCP.
- **GeoIP and ASN.** Done for connection details (country and network owner). Next: rules by country
  or network ("block this app outside my country"), turning a country into its address ranges.
- **Profiles.** Schedules and network conditions are done (rules for metered networks or named
  networks, with detection via NetworkManager and Windows connection cost). Next: detection without
  NetworkManager (systemd-networkd, gateway MAC), and a mobile-data budget across all apps.
- **Per-connection actions** from the connection list: kill, block remote, limit.

## Insight

- **More alerts.** Desktop notifications are done (new apps, traffic spikes, quota at 80% and 100%,
  enforcement problems). Next: changed binary hashes, per-app spike sensitivity, and webhooks.
- **Long-term graphs.** Traffic history is done (whole machine or per app, minute points for a day
  and hourly points for 90 days, CSV export). Next: history per remote host, and longer retention.
- **ASN and country for remote hosts.** "Who is this app talking to?" is done (hosts per app with
  bytes, ports and protocols). Next: ASN and country, and keeping it across restarts.
- **Binary identity.** Program fingerprints are done (SHA-256 per app, an alert when a program
  changes). Next: rules pinned to a fingerprint, and package-manager / code-signature checks to tell an
  update from a replacement.

## Product

- **Notification buttons on Windows and macOS.** Tray quick actions and notification buttons are done
  on Linux; Windows toasts and macOS notifications show without buttons for now.
- **Web dashboard extras.** The dashboard is the desktop app compiled to WebAssembly. Next: browser
  notifications, and a smaller download.
- **App identity.** Names and icons are done on Linux (`.desktop` entries) and Windows (version info
  and icon). Next: `Info.plist` on macOS, and grouping helper processes (browser and launcher helpers)
  under their app.
- **Remote management** with authentication (token or mTLS), and several machines in one dashboard.
- **Packages.** deb, rpm and a Windows installer (with the service) are done, built and tested by CI.
  Next: AUR, winget, Homebrew, and code signing for the Windows binaries.
- **Config import** from NetLimiter and GlassWire rule exports, where feasible.
