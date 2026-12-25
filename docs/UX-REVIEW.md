# UX review

A review of the whole interface (desktop app and web dashboard, which share one code base): what was
found before the redesign, what was done about it, and what a second, independent review of the
result found. Severity:

* **P0** misleading behaviour, unsafe actions or unusable workflows
* **P1** major usability problems, friction in common tasks
* **P2** discoverability, consistency, accessibility
* **P3** visual polish

Reviewed at d0be850 by reading the interface and daemon code and by using the demo at 1180×820 and
420×800 with a mix of rules: temporary, scheduled, shared by several apps, switched off, quotas.
**Done** says what changed, in 73a4184.

## Findings

### P0: misleading or unsafe

| Id | Finding | Evidence | Done |
|---|---|---|---|
| U-01 | Changing a limit from an app **rewrites the whole rule**: a rule for several apps (`*sync*`) becomes a rule for one, its name is lost, a temporary limit becomes permanent | `limit_window`, `QuickAction::Limit` send a new rule body | A quick change edits only the speeds and the end of the app's own rule; name, end and conditions stay |
| U-02 | "Blocked"/"Unblock" on one app **deletes a rule that covers other apps too**, without saying so | `block_rule` accepts any pattern | Block and Unblock only touch the app's own rule. Blocked by a shared one, the button is **Why?**: it leads to the rule and the apps it also covers |
| U-03 | Editing a temporary rule in the form **drops its end**: it silently becomes permanent | `RuleForm::build` doesn't carry `expires_at` | The form keeps the end and shows it under **When** |
| U-04 | Apps show a red "Blocked" and toasts say "Blocked Steam" while rules are **paused, not enforced on this computer or failing** | `AppView::blocked` is what the rules say, not what is in force | Status, message and header say paused, not enforced, not applied yet or refused (`status::force`) |
| U-05 | "Block host" adds its rule **last**, so an earlier allow rule can win, yet the toast says it is blocked; an app path with `*` or `[` becomes a pattern | `ConnAction::BlockHost` | Added first; paths are escaped |
| U-06 | With the keyboard, live re-sorting moves the focused row: Enter can act on **another app** | rows are held only under the pointer | Rows also hold still while the focus is in the table |
| U-07 | A new rule **starts as "block every app"**; one click on Save applies it | rule form defaults | A new rule needs an app or an explicit **Every app**; blocking every app has its own red button |
| U-08 | Without enforcement (missing rights, unsupported system) only the header says "Monitor only"; nothing explains it, and every control looks as if it worked | `notices` | **Watching only** in the header, and a notice that says what it means and why |

### P1: major friction

| Id | Finding | Done |
|---|---|---|
| U-10 | Nothing says **why** an app is restricted: quota, schedule, another rule and a click on Block look alike (struck-through name) | A status in words on each row; the details name the rule and offer to edit it, turn it off or remove it |
| U-11 | One button is both status and action ("Blocked" unblocks, "↓2 MB/s ↑…" edits, and is cut off) | Status column and action buttons are separate |
| U-12 | Blocking for a while is only behind "⋯" | **▾** beside Block: 15 minutes to a day, or a schedule |
| U-13 | Speeds and sizes are typed as text (`2MB/s`); `5mb/s` means bits and nothing says so; empty means unlimited | Number, unit and presets; shows MB/s and Mbit/s; zero is refused with what to do instead; ticked or not says limited or not. Typing `2MB/s` still works |
| U-14 | A rule outside its hours or network looks the same as one in effect | “Not in effect now: outside its hours” on the rule, “No limits now” on the app |
| U-15 | A switched-off rule vanishes from the app's details, so blocking again adds a duplicate | “1 rule switched off” on the app; blocking again turns that rule on |
| U-16 | Only deletions can be undone, not additions, edits, pausing, presets or a restored backup | Undo for every change to rules and settings, quota counts included |
| U-17 | History and Usage show the same thing twice (graph and per-app totals over 7, 30, 90 days) | One **Usage** tab, one hour to one year |
| U-18 | Rules are described in code-like text: `limit down 2.00 MB/s up 500.00 kB/s · app /home/…` | Sentences: “steam downloads at most 2 MB/s and uploads at most 500 kB/s” |
| U-19 | Nothing explains overlapping rules while making one; a rule that can't have effect is only flagged afterwards | The form says which rule hides or repeats it, and offers to put it above or edit the other |
| U-20 | Days and hours are toggles and free text, two levels down, with no presets | **Always / For a while / On a schedule**, first level |
| U-21 | In a low window or with large text, a dialog's Save button is below the fold | The buttons stay in place, the fields scroll |
| U-22 | One missed answer from the service replaces the whole window with "Can't reach…" and says nothing about whether rules still hold | Three misses before it counts, “Reconnecting…” until then; the page says that blocks and limits are normally lifted |
| U-23 | "Test a connection" is where "why can't it connect?" is answered, and nothing suggests it | “Check whether a rule is why” in the app's details, and in its menu |

### P2: discoverability, consistency, accessibility

| Id | Finding | Done |
|---|---|---|
| U-30 | Three words for one thing: cap, quota, "cap data" | **Quota** everywhere |
| U-31 | Every row shows a file path; it matters only when two apps share a name | Shown only where names repeat, from the end; always in the details |
| U-32 | The live graph takes a fifth of the window on tabs it has nothing to do with | Only on Applications and Connections; elsewhere the two speeds sit beside the tabs, which stay in place |
| U-33 | ↑ ↓ on limits and quotas, whose order changes nothing | Two groups; only blocks and allows have an order |
| U-34 | No way to list only active or only restricted apps | All, Active, Restricted |
| U-35 | Jargon: "Enforcing", "CONNS", "PROTO", the footer's backend names and address | Plain words; the technical names moved to About and What works on this computer |
| U-36 | The theme is chosen in two places, one of them taking header space | In Settings only |
| U-37 | Esc throws away a filled-in rule form without asking | Closes, and offers **Go back to it** |
| U-38 | Picking an app among hundreds has no search | Search with the busiest apps offered |
| U-39 | Lines for download and upload differ only by color | Download is filled, upload a plain line |
| U-40 | The tray marks "Limit to 1 MB/s" when only downloads are limited, and has no timed block | Only ticked when both directions match; Block for 1 hour added |
| U-41 | A computer that can't limit downloads says so only after the rule is saved | Said at the field, before saving |

### P3: polish

| Id | Finding | Done |
|---|---|---|
| U-50 | Numbers are left-aligned, so sizes can't be compared at a glance | Right-aligned, three digits for live speeds |
| U-51 | Graph grid lines are heavier than the data; time axes start at odd minutes (05:26, 08:13) | Fainter grid, round clock times |
| U-52 | Struck-through names are hard to read | Gone: the status says it |
| U-53 | Rows are taller than their content needs | Kept at 42 px: a row has two lines and buttons large enough to hit |

## Found while building it

| Id | Severity | Finding | Done |
|---|---|---|---|
| I-01 | P0 | With the service gone, the last speeds and counts stayed on screen | Hidden until it is back |
| I-02 | P1 | The tab strip moved when the graph came and went, and a notice pushed rows from under the pointer | Tabs above the graph; no notice for quotas, the status says it |
| I-03 | P1 | Apps with the same name (three `node`s) looked identical: their paths were cut at the end | The end of the path is shown; the app picker names the folder that differs |
| I-04 | P1 | A name typed halfway (“edge” for `msedge`) saved a rule that matches nothing | The form says that no app seen so far matches |
| I-05 | P2 | **N** opened the rule form with no service to save to | Only while connected |

## The independent review

A separate reviewer (an AI agent, without this document) used the result as a
first-time user, a returning one, a frustrated one, an expert and someone with a small screen, on the
demo, and tried the twelve journeys below. Each finding was checked against the code before it was
changed.

| Id | Severity | Finding | Done |
|---|---|---|---|
| R-01 | P0 | The connection check said “allowed” for a site a rule blocks, until some app had looked the site up; never for its subdomains | Rules about names are checked against the name typed; web addresses can be pasted |
| R-02 | P0 | The check said “blocked” while rules were paused or only watched | Says what happens now, and what the rules would do otherwise. The CLI too |
| R-03 | P0 | A double click on Block made two rules, and Undo removed one while saying the block was gone | The same change within a second counts once |
| R-04 | P1 | A second click on × removed the next rule, and lost the Undo | Removing is in the ⋯ menu and the app's details, no longer one stray click away |
| R-05 | P1 | Blocking `systemd-resolved` takes every app offline without a word | Asks first; the rule form warns; the check names it as a possible cause |
| R-06 | P1 | “Why?” on “Watching only” didn't say why | The notice does: started with `--monitor-only`, or what failed, and what to do |
| R-07 | P1 | The page for a stopped service had no way to start it, and was cut off in a narrow window | The command or steps for the system; wraps |
| R-08 | P1 | The check named rules by numbers shown nowhere | By name, the deciding one first |
| R-09 | P2 | A quota's bar under “Limited” read as part of the limit | Shown with its own rule only |
| R-10 | P2 | “Not blocked” was followed by “because of the rule…”; the demo enforced in watching-only mode | “The rule isn't in force. It says: …”; the demo only watches too |
| R-11 | P2 | “Try it out” sounded like applying the rule, and a scheduled one seemed to do nothing | “Preview”, which says when it is outside the rule's hours |
| R-12 | P2 | A symbol the font lacks looked like an empty checkbox | Another symbol |
| R-13 | P2 | At 400 px the Events tab was out of view | All five fit; the open one scrolls into view |
| R-14 | P2 | In a low window the graph left room for two apps | Folded below 660 px |
| R-15 | P2 | No idea what number to choose for a limit; the unit changed between visits | “Using now: …”; the last unit is kept; a clear warning below 10 kB/s |
| R-16 | P2 | A flat zero line for the time before the installation | The line starts with the first record, and the time is given |
| R-17 | P2 | × meant “close” everywhere but on rules | See R-04 |
| R-18 | P2 | Search lost the first letters, added to the old text, and Enter did nothing | Takes the cursor at once, types over the old text, Enter opens the only match; the check starts in its first field |
| R-19 to R-27 | P3 | Stale messages in the check, different time choices for blocks and limits, menus repeating the buttons beside them, a warning sign for ordinary schedules, own changes counted as news, “until Sat 26 Dec” for midnight, presets not saying how many rules they add, a weekday alone on a line | Fixed |

Not changed, on purpose: Undo goes back one step (several would need a history of what else changed
meanwhile); messages still appear at the bottom for up to 12 seconds, because that is the time to
undo or read a problem; a quota event names its rule, not its app, since a rule can cover several.

## The twelve journeys now

Clicks from the Applications tab, checked on the demo, partly by the reviewer before the fixes above.

| Journey | Way | Clicks |
|---|---|---|
| Which app uses the bandwidth | The top row | 0 |
| Limit its download | **Limit…**, type or pick, **Set limit** | 2 or 3 |
| Change that limit | The same | 2 |
| Block it for a while | **▾**, a time | 2 |
| Block for good, unblock | **Block**, **Unblock** in the same place | 1 each |
| Monthly quota | **⋯**, **Set a data quota…**, type, **Set quota** | 3 |
| Why can't it connect | The status and its details; else “Check whether a rule is why” | 1 or 2 |
| What it used before | **⋯**, **Usage over time** | 2 |
| Restrict it at certain hours | **▾**, **On a schedule…**, days and hours, **Add rule** | 4 or more |
| The service is gone | The page says what that means and how to start it, and reconnects by itself | 0 |
| What works on this computer | The status in the header | 1 |
| Pause, resume | The button in the header, in one place | 1 each |

## Not checked

* A real screen reader; the browser version has no screen-reader access at all (eframe doesn't
  provide it).
* The tray, desktop notifications and starting at login on a real desktop; Windows on a real machine.
* People: the reviewer was an AI agent, not a user.

## Decisions

* **Tabs:** Applications, Connections, Rules, Usage, Events. History and Usage became one: the
  question is always "how much, by what, when". "Usage" rather than "History", which in a browser
  means something else.
* **Status and actions are apart.** An app's status names what is in force and until when; buttons
  are verbs. A status never claims more than is in force: paused, not enforced here, or being
  applied is said in the status itself.
* **Act at once, undo afterwards.** Changes to rules happen at once and the message about them offers
  Undo. One thing asks “are you sure?”: blocking a program that other apps need
  to look up names or connect (R-05). Blocking every app has a red button that says so.
* **Quick actions change what is there** (the app's own rule) instead of adding another, and never
  change a rule that other apps share: that leads to the rule.
* **Grouping:** apps stay one row per program file, because that is what the firewall can tell apart.
  Where two share a name, the path tells them apart.
