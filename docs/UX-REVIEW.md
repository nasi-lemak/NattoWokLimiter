# UX review

A review of the whole interface (desktop app and web dashboard, which share one code base), made
before the changes it led to. Severity:

* **P0** misleading behaviour, unsafe actions or unusable workflows
* **P1** major usability problems, friction in common tasks
* **P2** discoverability, consistency, accessibility
* **P3** visual polish

Reviewed at d0be850 by reading the interface and daemon code and by using the demo at 1180×820 and
420×800 with a mix of rules: temporary, scheduled, shared by several apps, switched off, quotas.

## Findings

### P0: misleading or unsafe

| Id | Finding | Evidence |
|---|---|---|
| U-01 | Changing a limit from an app **rewrites the whole rule**: a rule for several apps (`*sync*`) becomes a rule for one, its name is lost, a temporary limit becomes permanent | `limit_window`, `QuickAction::Limit` send a new rule body |
| U-02 | "Blocked"/"Unblock" on one app **deletes a rule that covers other apps too**, without saying so | `block_rule` accepts any pattern |
| U-03 | Editing a temporary rule in the form **drops its end**: it silently becomes permanent | `RuleForm::build` doesn't carry `expires_at` |
| U-04 | Apps show a red "Blocked" and toasts say "Blocked Steam" while rules are **paused, not enforced on this computer or failing** | `AppView::blocked` is what the rules say, not what is in force |
| U-05 | "Block host" adds its rule **last**, so an earlier allow rule can win, yet the toast says it is blocked; an app path with `*` or `[` becomes a pattern | `ConnAction::BlockHost` |
| U-06 | With the keyboard, live re-sorting moves the focused row: Enter can act on **another app** | rows are held only under the pointer |
| U-07 | A new rule **starts as "block every app"**; one click on Save applies it | rule form defaults |
| U-08 | Without enforcement (missing rights, unsupported system) only the header says "Monitor only"; nothing explains it, and every control looks as if it worked | `notices` |

### P1: major friction

| Id | Finding |
|---|---|
| U-10 | Nothing says **why** an app is restricted: quota, schedule, another rule and a click on Block look alike (struck-through name) |
| U-11 | One button is both status and action ("Blocked" unblocks, "↓2 MB/s ↑…" edits, and is cut off) |
| U-12 | Blocking for a while is only behind "⋯" |
| U-13 | Speeds and sizes are typed as text (`2MB/s`); `5mb/s` means bits and nothing says so; empty means unlimited |
| U-14 | A rule outside its hours or network looks the same as one in effect |
| U-15 | A switched-off rule vanishes from the app's details, so blocking again adds a duplicate |
| U-16 | Only deletions can be undone, not additions, edits, pausing, presets or a restored backup |
| U-17 | History and Usage show the same thing twice (graph and per-app totals over 7, 30, 90 days) |
| U-18 | Rules are described in code-like text: `limit down 2.00 MB/s up 500.00 kB/s · app /home/…` |
| U-19 | Nothing explains overlapping rules while making one; a rule that can't have effect is only flagged afterwards |
| U-20 | Days and hours are toggles and free text, two levels down, with no presets |
| U-21 | In a low window or with large text, a dialog's Save button is below the fold |
| U-22 | One missed answer from the service replaces the whole window with "Can't reach…" and says nothing about whether rules still hold |
| U-23 | "Test a connection" is where "why can't it connect?" is answered, and nothing suggests it |

### P2: discoverability, consistency, accessibility

| Id | Finding |
|---|---|
| U-30 | Three words for one thing: cap, quota, "cap data" |
| U-31 | Every row shows a file path; it matters only when two apps share a name |
| U-32 | The live graph takes a fifth of the window on tabs it has nothing to do with |
| U-33 | ↑ ↓ on limits and quotas, whose order changes nothing |
| U-34 | No way to list only active or only restricted apps |
| U-35 | Jargon: "Enforcing", "CONNS", "PROTO", the footer's backend names and address |
| U-36 | The theme is chosen in two places, one of them taking header space |
| U-37 | Esc throws away a filled-in rule form without asking |
| U-38 | Picking an app among hundreds has no search |
| U-39 | Lines for download and upload differ only by color |
| U-40 | The tray marks "Limit to 1 MB/s" when only downloads are limited, and has no timed block |
| U-41 | A computer that can't limit downloads says so only after the rule is saved |

### P3: polish

| Id | Finding |
|---|---|
| U-50 | Numbers are left-aligned, so sizes can't be compared at a glance |
| U-51 | Graph grid lines are heavier than the data; time axes start at odd minutes (05:26, 08:13) |
| U-52 | Struck-through names are hard to read |
| U-53 | Rows are taller than their content needs |

## Decisions

* **Tabs:** Applications, Connections, Rules, Usage, Events. History and Usage became one: the
  question is always "how much, by what, when". "Usage" rather than "History", which in a browser
  means something else.
* **Status and actions are apart.** An app's status names what is in force and until when; buttons
  are verbs. A status never claims more than is in force: paused, not enforced here, or being
  applied is said in the status itself.
* **Act at once, undo afterwards.** Changes to rules happen at once and the message about them offers
  Undo. Only blocking every app asks first.
* **Quick actions change what is there** (the app's own rule) instead of adding another, and never
  change a rule that other apps share: that leads to the rule.
* **Grouping:** apps stay one row per program file, because that is what the firewall can tell apart.
  Where two share a name, the path tells them apart.
