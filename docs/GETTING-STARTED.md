# Getting started with NattoWok Limiter

NattoWok Limiter shows which apps use your network and lets you block them, slow them down or cap
how much data they use. This guide is for using it; the [README](../README.md) has the technical
details.

It has two parts: a **background service** (`nwld`) that watches the network and applies your
rules, and the **app** (`nattowok-limiter`) where you see everything and make changes. The same app also
runs in your browser at <http://127.0.0.1:7657>, and there's a command line tool (`nwl`).

## Install

**Windows:** run `nattowok-limiter-setup-x86_64.exe` and follow the steps. It installs the service, which
starts right away and with Windows, and adds NattoWok Limiter to the Start menu. Uninstalling
removes everything.

**Linux (Debian, Ubuntu, Mint…):** `sudo apt install ./nattowok-limiter_*.deb`
**Linux (Fedora, openSUSE…):** `sudo dnf install ./nattowok-limiter-*.rpm`

The service starts on its own. Open **NattoWok Limiter** from your applications menu.

**Just looking?** Run `nwld --demo` and then the app: it shows made-up apps and traffic, and nothing
on your computer is changed.

## A quick tour

![The app](screenshot.png)

* **The header** says whether your rules are in force (**Rules active**, **Rules paused**, **Watching
  only**…; click it to see what works on this computer) and which network you're on (click it to mark
  it metered). **Pause rules** turns off all blocking and limiting until you press **Resume rules**.
* **Applications** is where you do most things. It lists every app using the network, busiest first
  (click a column to sort by it), with its **status**: no limits, limited, blocked, quota used up,
  outside its hours. The buttons beside it change that. Click an app to see why it is restricted and
  by which rule, which servers it talks to and its open connections. The graph above shows the last
  two minutes: the filled line is download, the plain one upload.
* **Connections** lists every connection, with the website or server it goes to, its country and
  owner (once you add a free location database, see below).
* **Rules** holds everything you've blocked, limited or given a quota, in plain words.
* **Usage** shows how much was used over the last hour up to the last year, and by which app. Click
  an app to see only that one.
* **Events** lists what happened: new apps, quotas reached, rule changes. The number on the tab
  counts what's new since you last looked.

If something needs you, such as a rule that can't be applied, it's shown above the tabs.

## Everyday things

**Block an app:** on the Applications tab, click **Block** next to it; **Unblock** lets it back.
**▾** beside it blocks for 15 minutes to a day, or on a schedule.

**Slow an app down:** click **Limit…**, tick downloads, uploads or both, and type a number or pick one
(256 kB/s, 1 MB/s, 5 MB/s). Mind the unit: internet plans are sold in **Mbit/s**, and 8 Mbit/s is
1 MB/s; both units are in the list, and the dialog shows one in the other. **How long** ends the limit
by itself. The same button changes or removes it later.

**Give an app a data quota:** click the app, then **Quota…**, and pick an amount per day, week or
month. When it's used up, the app is blocked or slowed down (you choose) until the next one starts. The
app's row shows how much is used.

**Find out why an app can't connect:** its status says if something here stops it, and **Why?** leads
to the rule, with buttons to edit it, turn it off or remove it. If the status says nothing, click the
app, then **Check whether a rule is why**: it also covers single websites and ports.

**Block or limit at certain hours:** **▾** → **On a schedule…**, or **On a schedule** in any rule.

**Find something:** every list has a search box; press **/** to jump to it.

**Block a website or server:** on the Connections tab, click **⋯** on a connection and choose
**Block … for this app** or **for all apps**. To block a whole domain (like `doubleclick.net`),
make a rule and open **Only for some websites, ports or networks**.

![Connection menu](images/connection-menu.png)

**Close a connection:** **⋯** → **Close this connection**. The app usually reconnects; block it to
keep it out.

**Undo:** every change to your rules or settings shows an **Undo** button for a few seconds.

**Edit a rule:** Rules → **Edit** on the rule. The bottom of the form says in words what the rule will
do, and warns when another rule gets in its way. If you close it by mistake, **Go back to it** brings
it back.

## Ready-made rule sets

Rules → **Ready-made…**

![Presets](images/presets.png)

* **Hotspot saver:** on a metered network (your phone's hotspot, mobile data), game launchers and
  cloud sync are blocked, so they don't eat your data plan. At home nothing changes.
* **Calm background downloads:** game launchers and system updates are limited to 1 MB/s each.
* **Focus hours:** games and Discord are blocked on weekdays 9:00–17:00.
* **No encrypted DNS:** the well-known encrypted DNS services are blocked, so browsers use your
  system's DNS again and rules for websites work in them. Your network can then see the names of the
  sites you visit. Skip it if your computer or browser is set to use *only* encrypted DNS: nothing
  would load.

You can change or delete their rules afterwards, or remove a whole preset again.

## On a phone hotspot or mobile data

Rules can apply **only on metered networks**: when making a rule, open **Only for some
websites, ports or networks** and choose **Metered networks**. Linux usually recognizes phone hotspots as metered by itself; on Windows, turn on "Set as
metered connection" in the network's settings. If it's detected wrong, click the network name in the
header and choose **Metered** or **Not metered**; the app remembers this per network.

## Be asked about new apps

**⚙** → tick **Ask before new apps use the network**. From then on, when a program goes online for
the first time, it's held until you choose **Allow**, **Allow this time**, **Block**, or one of
these **for a while…**. **Later** puts the question away: the app stays on hold, and a line above
the tabs reminds you. An app that one of your rules already blocks isn't asked about.

![A new app asks to go online](images/new-app.png)

It is noticed within a second, so its very first bit of traffic can get through before you're
asked.

## Settings, themes, keyboard

* **⚙**: asking about new apps, what other accounts may do, seven color themes (or your system's
  light/dark setting) and the text size. In the desktop app also which notifications you get (new apps, unusual traffic spikes, quotas, a changed program…),
  and starting the app when you log in.
* **?**: this guide, what works on this computer, the keyboard shortcuts and the version.
* **Keyboard:** **1**–**5** open the tabs, **/** searches, **N** makes a rule, **Tab** and **Enter**
  move to a control and use it, **Esc** closes what's open. The **?** key lists them.

![Themes](images/themes.png)

## Countries and network owners (optional)

To see which country a server is in and who runs it ("DE · Google LLC"), install a free location
database:

1. Download **IP to Country Lite** and **IP to ASN Lite** in MMDB format from
   <https://db-ip.com/db/lite.php> (free, no account), or GeoLite2 Country and ASN from
   <https://www.maxmind.com> (free account).
2. Unpack the `.mmdb` files into the service's data folder, in a `geoip` folder:
   * Windows: `C:\ProgramData\NattoWokLimiter\geoip\`
   * Linux: `/var/lib/nattowok-limiter/geoip/` (or `/var/lib/GeoIP/`)
3. Restart the service (Windows: restart "NattoWok Limiter" in Services; Linux:
   `sudo systemctl restart nwld`).

## Keeping your rules

Rules → **Backup** → **Export to a file** saves your rules (and which networks you marked metered) to a file in Downloads.
**Import from a file…** restores it: drop the file on the window, then choose to replace your rules or add the
ones you don't have.

## If something isn't right

* **"The NattoWok service isn't answering":** the service isn't running, and nothing is blocked or
  limited until it is. On Linux click **Start the
  service** (it asks for your password) or run `sudo systemctl start nwld`. On Windows, start
  "NattoWok Limiter" in Services, or reinstall.
* **"Watching only" in the header:** the service can see traffic but not apply rules, usually because
  it doesn't run with administrator/root rights. The installer and packages set this up; if you run
  `nwld` yourself, use `sudo` (Linux) or an Administrator prompt (Windows).
* **Download limits don't work on Windows:** they need the optional packet driver. Open
  **Settings → Packet driver** and click **Install the packet driver**; Windows asks for permission
  once, and nothing has to be restarted. Some antivirus and anti-cheat programs object to that driver
  (WinDivert); without it, blocking, data quotas and upload limits still work, and you can remove it in
  the same place.
* **A website rule doesn't work in a browser:** the browser may use encrypted DNS. Add the ready-made
  set **No encrypted DNS**, or turn off "secure DNS" in the browser's settings.
* **An app shows as a program name with a letter instead of its icon:** it has no installed
  description the service can find (common for command-line tools).
* Anything else: open an issue with what happened and the output of `nwl status`; see
  [CONTRIBUTING](../CONTRIBUTING.md).
