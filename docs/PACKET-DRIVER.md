# The optional packet driver on Windows

NattoWok Limiter works without it. It is needed for:

* download limits;
* one limit for everything together, or shared by several apps;
* slowing downloads down once a quota is used up.

Watching, blocking, asking about new apps, quotas that block, and upload limits for single apps don't
need it. How limits work with it is in
[PLATFORM-CAPABILITIES.md](PLATFORM-CAPABILITIES.md#limits-on-windows-the-packet-driver).

The driver is [WinDivert](https://reqrypt.org/windivert.html) 2.2.2, exactly as its author released it.
Some antivirus programs warn about it, because malware has used it too, and some games' anti-cheat
refuses to run beside it. So it is never installed without being asked for.

## Installing and removing

| Where | How |
|-------|-----|
| Installer | tick **Install the packet driver** (unticked by default) |
| The app | **Settings → Packet driver → Install** or **Remove**; Windows asks for permission once |
| Command line | `nwld --install-driver` or `nwld --remove-driver`, as administrator |

* The installer contains the driver. The other two download it (0.4 MB) from the author's website, or
  from the author's GitHub releases if that can't be reached. `nwld --install-driver WinDivert-2.2.2-A.zip`
  takes a file instead.
* The service notices within seconds. Nothing has to be restarted.
* Permission is only asked for at that moment. The app itself runs without administrator rights.
* Updating keeps the driver if it is there, and doesn't bring it back if it was removed.
* The web dashboard shows the state, but can't install anything on the computer.
* NattoWok Limiter has to be in a folder only administrators can write to, such as Program Files.

## Other programs with the same driver

Windows runs one WinDivert for all programs that use it, whichever loaded it first.

* **Another program has already loaded it:** NattoWok Limiter shares it if it is version 2.2 or later 2.x.
  Settings says that there is another one. Its version only shows when it is opened (the file's own
  information is wrong: 2.2.2 says 2.0), so one that is too old is reported when installing ours, or as
  soon as a limit needs it.
* **NattoWok Limiter's files are still needed then:** the driver is only half of it. The other half,
  `WinDivert.dll`, is loaded from our own folder and nowhere else, because it runs inside a service with
  full rights.
* **Removing the driver, or uninstalling the app,** only removes files in our own folder. The driver is
  never stopped, so other programs go on. If it was loaded from our file, Windows keeps that file until
  the next restart; after that, other programs load their own.
* **Windows' entry for the driver** (the kernel service `WinDivert`) is removed if it points to our file,
  since otherwise other programs couldn't start theirs. An entry for another program's file is left
  alone.

CI tests all of this with the author's own `netdump.exe` as the other program (`ci.yml`, installer step).

## License

WinDivert is licensed under the LGPL-3.0 or the GPL-2.0, as one chooses. NattoWok Limiter (GPL-3.0 or
later) uses it under the LGPL-3.0, which allows passing it on, if:

* the license texts come along: `WinDivert-LICENSE.txt` next to the driver holds the author's license
  file in full, with a note on where it is from;
* its source code is available: `WinDivert-2.2.2-Source.zip`, as the author released it, is attached to
  every release of NattoWok Limiter next to the installer. The release job fails without it.

## Signatures and hashes

`WinDivert64.sys` is signed twice: by a sponsor of the author (成都密思听科技有限公司, with an EV
certificate from Sectigo), and by Microsoft (*Microsoft Windows Hardware Compatibility Publisher*), which
is the signature Windows 10 and 11 require of a kernel driver. `WinDivert.dll` isn't signed by anyone,
so it is only trusted by its hash.

The SHA-256 of every file is in `packaging/windows/windivert.sha256`. `nwld` has that list built in and
installs nothing else. Every CI run fetches the author's release, compares it with the list, and lets
Windows' `signtool` check both signatures, and that the second one leads to Microsoft's own root. Then
Windows loads the driver for the tests.

On 2026-12-25 neither the files nor their signers were on
[Microsoft's list of blocked drivers](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules).
Check that again before a release: it changes a few times a year.

## Updating to a new version

1. Compare the new release's files with its source tag and read the changes.
2. Replace the hashes in `windivert.sha256`, and the version in `crates/nwld/src/driver.rs`,
   `crates/nwl-gui/src/app/driver.rs`, `.github/actions/packet-driver/action.yml` and `ci.yml`.
3. Check the license file and Microsoft's list again.
