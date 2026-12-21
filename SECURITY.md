# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: **Security › Report a
vulnerability** on this repository. Do not open a public issue for something that
could be exploited. Include the version (`win-sentinel.exe --version`), what you did
and what happened. You should get an answer within a week. Fixes ship as a normal
release, and the advisory is published after the release.

Only the latest release is supported.

## Threat model

win-sentinel runs **elevated** (administrator, from a logon task) on a Windows
machine that may share a LAN with untrusted devices and may run third-party code as
the signed-in user. Its job is to *report*: the security scan only reads state and
never changes the system.

What it defends against:

| Attacker | Can | The app's answer |
|---|---|---|
| Code running as the signed-in user, **not elevated** (a malicious package in a script, a browser exploit) | Write anything in the user's profile, `%APPDATA%`, `%TEMP%`, `HKCU`, the user's environment variables (`HKCU\Environment`), create junctions | Nothing the user controls is run, passed to a shell, or used as a write or delete target outside the app's own data folders (see below). |
| A device on the LAN or the internet | Serve a fake update, intercept traffic | Updates come over HTTPS from GitHub, must match the published SHA-256, and (by default) must be signed by a pinned signer. |
| A tampered release on GitHub | Replace the installer and its checksum | The pinned-signer check (once a signing certificate exists) rejects an installer not signed by the project. |

Out of scope: an attacker who is already administrator or SYSTEM, physical access,
and a compromise of the signing account itself.

## What the app trusts

- **Windows itself**: the Windows folder from `GetSystemWindowsDirectoryW`, Program
  Files and ProgramData from `SHGetKnownFolderPath`, the profile folder from
  `HKLM\...\ProfileList`, the account from the process token. Never `%SystemRoot%`,
  `%ProgramFiles%`, `%APPDATA%`, `%TEMP%`, `%USERNAME%` or `%COMPUTERNAME%`, which a
  standard user can set for their own session.
- **Programs it starts**, always by absolute path from the folders above:
  `explorer.exe`, `mmc.exe`, `dism.exe`, `MpCmdRun.exe`, and `tailscale.exe` from
  Program Files (from `PATH` only when it carries Tailscale's signature).
- **Its install folder** (Program Files, administrators only). Variables that would
  make Qt or Python load code from elsewhere (`QT_PLUGIN_PATH`, `PYTHONPATH`, ...) are
  removed at start unless they point inside the install folder.
- **Update installers**: only from `%ProgramData%\win-sentinel\updates`, which the app
  makes owned by Administrators with SYSTEM and Administrators as the only entries in
  its permissions (even if someone created the folder first, and never through a
  link). The file must match the release's SHA-256 and, with *Require a signed
  installer* on, carry a valid Authenticode signature (revocation checked) whose
  signer matches `updater.PINNED_SIGNERS` (leaf subject plus a certificate thumbprint
  in the chain). The signature is checked again right before the installer starts.
  A file that fails is deleted.

What it reads but treats as **data only**, because the user can change it:

- `%APPDATA%\win-sentinel\settings.json` and `state.json`: every value is validated
  by type; none is run or used as a path to write or delete. The data folder and its
  subfolders are refused if they are symlinks or junctions; old reports, captures and
  temperature logs are pruned by their exact file name pattern, never by following a
  link; files are created fresh, so a planted link or hard link is replaced, not
  written through.
- Cleanup targets: the folders come from a fixed list rooted in the trusted folders
  above (`%TEMP%` means `<profile>\AppData\Local\Temp`, whatever the environment
  says). A match that leaves its root or passes through a link is skipped, and the
  cleaner never descends into links.
- `WIN_SENTINEL_HOME` is honored only when the app is not elevated (and for the
  build's `--smoke-test`).

## Known limitations

- **The Trust list is user-writable.** `ignored_findings` in `settings.json` hides
  findings, and code running as the user can add keys to it. Hidden findings that are
  still present are listed in every report under *Trusted findings, hidden*, so they
  show up in the saved and emailed reports.
- **The secret scan reads what you point it at with administrator rights.**
  `secret_scan_folders` is user-writable, so a standard user could aim it at a folder
  they can't read. A finding names the file, the line numbers and the kind of secret,
  never the value; that is still more than a standard user could see otherwise.
- **The data folder can be raced.** The link checks run right before each write or
  prune; a user-level attacker who swaps a folder for a junction in between could
  still redirect one write of the app's own file names. Moving the data folder out of
  the profile would close this, at the cost of per-user settings.
- **Turning off *Require a signed installer*** falls back to the SHA-256 check over
  HTTPS against GitHub. The setting is in `settings.json`, so code running as the user
  can turn it off; the hash check still applies.
- **Revocation** of the update installer's certificate is checked online; the
  security scan's signature checks are not (a scan must not wait on the network).
