# Changelog

## 0.1.0 (unreleased)

The first release. NattoWok Limiter shows which apps use the network and blocks, limits and sets quotas for them,
on Linux and Windows, from a desktop app, a web dashboard, a CLI or a REST API.

### Seeing traffic

- Live download and upload per app and per connection, with a two-minute graph and sparklines.
  Linux counts every protocol exactly per socket with eBPF (TCP-only without root); Windows counts
  TCP and UDP per connection, short ones included.
- Apps shown with their own name and icon (Linux `.desktop` entries; Windows version info and icon),
  grouped per program, with a SHA-256 fingerprint of the program and an alert when it changes.
- Connections show the domain the app looked up (or, on Linux, asks for in its TLS handshake), reverse DNS, and, with a
  free GeoLite2 or DB-IP Lite database, the country and network owner.
- "Who does this app talk to": remote hosts per app with bytes, ports and protocols.
- Usage from the last hour to the last year, per app or overall, with CSV export. A curve up to seven
  days; bars per day beyond that (the API and CLI also have six-hour points for 30 and 90 days).
- Events and desktop notifications for new apps, traffic spikes, quotas at 80% and used up, changed
  programs, network changes and enforcement problems (with Block / Limit buttons on Linux).

### Controlling it

- Block, allow, limit (download and upload; on Windows downloads need the optional packet driver) and data quotas per day, week
  or month, for apps, remote networks, domains, ports and protocols; first matching access rule wins,
  limits and quotas always apply.
- Rules that apply on a schedule, only on metered networks (phone hotspots, mobile data) or on named
  networks; mark any network metered.
- Ask before new apps use the network: held until you choose Allow, Allow this time or Block (or
  either for a while), on Windows before the first packet. "Later" keeps them on hold without the question in the way.
- Close a connection, or block its host or domain, from the connection list.
- Presets: Hotspot saver, Calm background downloads, Focus hours, No encrypted DNS.
- Every app has a status in words: what restricts it, until when and by which rule. It never claims
  more than is in force: paused, not enforced on this computer, still being applied or refused by the
  firewall is said in the status, in the message after a change and in the header.
- Block, limit and quota from the app's row, for good or for a while, with number and unit fields,
  presets and MB/s next to Mbit/s. A quick action changes the app's own rule and never one that other
  apps share.
- A rule form that says in words what the rule will do, warns about overlapping rules, asks before
  blocking every app, and can be reopened if closed by mistake.
- Pause all rules; undo any change to rules and settings; backup and restore of rules.

### The app

- Desktop app (Linux and Windows) with tray icon and speed meter, tray quick actions, start with
  login, seven color themes (all contrast-checked) or the system's light/dark setting.
- An app's rules, quota, hosts and connections open beside the list; every list can be searched.
- Works with the keyboard alone, in windows from 380 pixels wide, and in four text sizes. Controls
  carry names for screen readers in the desktop app (not yet tried with a real one).
- The same app as a web dashboard in the browser, served by the daemon.
- `nwl` command line tool for everything, with JSON output.

### Installing

- Linux: .deb and .rpm packages with a systemd service.
- Windows: an installer that sets up the background service, Start menu entries and uninstall.
- Licensed GPL-3.0-or-later.

### Names

- The desktop app is `nattowok-limiter` (package `nattowok-limiter`, state in
  `/var/lib/nattowok-limiter`), so it installs side by side with NattoWokScanner, whose program is
  `nattowok`. An existing `/var/lib/nattowok` is moved over on first start.

### Known limitations

- macOS: not supported yet (the demo runs).
- Windows: download limits need the optional packet driver (WinDivert), which the installer offers
  unticked and Settings can add or remove later; tested on Windows Server in CI, not yet on a desktop.
- Linux: new apps are noticed within a second, so their first packets can pass before "ask" holds
  them.
- Encrypted DNS (DNS over HTTPS) hides domain names, except from Linux for most TLS connections.
