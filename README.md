# win-sentinel

[![CI](https://github.com/gabrielfrasantos/win-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/gabrielfrasantos/win-sentinel/actions/workflows/ci.yml)
[![CodeQL](https://github.com/gabrielfrasantos/win-sentinel/actions/workflows/codeql.yml/badge.svg)](https://github.com/gabrielfrasantos/win-sentinel/actions/workflows/codeql.yml)

A Windows tray app that keeps a PC tidy and keeps an eye on it:

- **Cleanup**: temp folders, Windows Update and Delivery Optimization caches, logs,
  crash reports, browser caches, Recycle Bin, DNS cache, and the Windows component
  store (DISM). Analyze first to see the sizes, then clean what you tick.
- **Drivers**: asks Windows Update for driver updates for this PC and installs the
  ones you pick (one at a time, never restarts by itself), and lists devices
  Device Manager reports a problem for.
- **Security**: looks for crypto-miners (known miner programs, mining options, mining
  pools, unsigned programs burning CPU/GPU), spyware and remote access (remote-access
  tools, inbound sessions, programs online from temp folders, fake system programs,
  encoded scripts at startup, proxy and hosts-file hijacks, Defender exclusions and
  detections, firewall off), **new devices on your network**, and Remote Desktop
  exposure for PCs reached over **Tailscale** (see below). An optional packet
  capture records which hosts the PC talks to and which names it looks up.
- **CPU temperature**: watches the sensors, logs them to a daily CSV (so the readings
  before a crash survive it) and alerts when the CPU gets too hot.

It runs those jobs **on a schedule**, **emails reports** (Gmail by default), and
**updates itself**: when a new release is out it asks, then downloads the installer,
checks its SHA-256 and installs it.

Everything is Python (PySide6, psutil, pywin32, ctypes): no PowerShell scripts and
no extra tools to install.

## Install

Download `win-sentinel-<version>-windows-setup.exe` from the
[latest release](https://github.com/gabrielfrasantos/win-sentinel/releases/latest)
and run it. It installs for all users and needs administrator rights: cleaning
system folders, installing drivers and capturing packets all need them, so the app
always runs elevated.

- **Start with Windows** (on by default) registers a Task Scheduler task that starts
  win-sentinel minimized in the tray at logon, elevated, without a UAC prompt. You
  can switch it off later in *Schedule & email*.
- Closing the window keeps it in the tray (scheduled runs and the temperature watch
  continue). Quit from the tray icon's menu.
- Your data lives in `%APPDATA%\win-sentinel`. Uninstalling keeps it.

### First steps

1. **Schedule & email > Email settings…**: enter your Gmail address and a
   [Gmail App Password](https://myaccount.google.com/apppasswords) (needs 2-Step
   Verification), then **Send test email**. The password goes to Windows Credential
   Manager, never to a file.
2. **Cleanup**: untick anything you want to keep, then **Analyze**.
3. **Security > Scan now**. Look through the findings; **Trust** the ones you know
   (a remote-access tool you installed yourself, a hosts-file ad blocker) and they
   stop being reported.
4. **Temperature**: install LibreHardwareMonitor for real per-core readings and
   leave it running (Options: *Run On Windows Startup*, *Start Minimized*):
   ```
   winget install LibreHardwareMonitor.LibreHardwareMonitor
   ```
   Without it the app falls back to the ACPI thermal zone, which on many boards is a
   slow board sensor rather than the CPU.

### Default schedule

| Job | When | Email |
|---|---|---|
| Cleanup | monthly, day 15, 03:00 | |
| Driver check | weekly, Sunday 03:00 (updates are listed, not installed, unless you tick *Install automatically*) | per policy |
| Security scan | daily, 01:00 | per policy |
| Temperature | every 15 s; alert at 90 °C, at most every 30 min | on alert |

The email policy (*Send*) is *every run*, *only problems* (default: findings,
failures, available drivers, overheating) or *never*. Every run also writes a text
report to `%APPDATA%\win-sentinel\reports`.

Runs happen while the app is running. A run missed while the PC was off happens at
the next start (once, about 90 s after the app starts).

### Updates

The app checks GitHub Releases at start and once a day (*Check for updates* any time,
from the status bar or the tray). When there is a newer version it **asks first**;
*Install now* downloads the installer to `%ProgramData%\win-sentinel\updates` (a
folder only SYSTEM and Administrators can write), verifies its SHA-256 against the
checksum published with the release, then checks that it carries a valid Authenticode
signature from a **pinned signer**, checks the signature again just before starting
it, installs it silently and restarts the app. A file that fails any check is deleted,
never run. A running job finishes first.

**Updates require a signed installer** (Settings › App, on by default). Releases are
not signed yet, so until a signing certificate is pinned the update dialog says so and
offers the release page instead of *Install now*. Turning the setting off installs
with the SHA-256 check alone, as before.

#### Signed updates: what the maintainer sets up

1. Create an [Azure Trusted Signing](https://learn.microsoft.com/azure/trusted-signing/)
   account and a *Public Trust* certificate profile (identity validation takes a few
   days), and an Entra app registration with the *Trusted Signing Certificate Profile
   Signer* role on that profile.
2. Add repository secrets `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`,
   `TRUSTED_SIGNING_ENDPOINT` (e.g. `https://weu.codesigning.azure.net/`),
   `TRUSTED_SIGNING_ACCOUNT` and `TRUSTED_SIGNING_PROFILE`.
3. Uncomment *Sign the installer* in `.github/workflows/build-installers.yml` and pin
   the action to a commit SHA. It runs before the checksum is written.
4. Sign one build, then read its signature (file *Properties › Digital Signatures*, or
   `authenticode.signature()` on Windows). Trusted Signing renews the leaf certificate
   every few days, so pin the leaf's **subject** (its CN) together with the SHA-256
   thumbprint of the **issuing CA** in its chain, in `updater.PINNED_SIGNERS`:
   `PinnedSigner("Your Name", "<sha-256 of the intermediate CA>")`.
5. Release. Versions with the pin install later versions signed by that signer only;
   a version without a pin can't verify a signer, so the first signed release has to
   be installed by hand (or with the setting off).

## Coming from the PowerShell scripts

The app replaces `Clean-System.ps1`, `Update-Drivers.ps1`, `Network-Spy.ps1` and
`Monitor-Temp.ps1`. Remove their scheduled tasks, or every job runs (and emails)
twice. In a terminal opened as administrator:

```
schtasks /Delete /TN "Maintenance\Update-Drivers" /F
schtasks /Delete /TN "Maintenance\Clean-System" /F
schtasks /Delete /TN "Maintenance\Network-Spy" /F
schtasks /Delete /TN "Maintenance\Monitor-Temp" /F
```

Then enter the Gmail account again in *Email settings* (the old `gmail.cred.xml` and
`config.json` are not read) and delete the old scripts folder. Wireshark is no longer
needed: the packet capture is built in.

## What each check means

Findings are leads, not verdicts. Levels:

- **critical**: very likely malicious. A known miner running or mining options on a
  command line, a connection to a mining pool, a program named like a Windows system
  program running from elsewhere, an encoded/downloading script that starts with
  Windows, a changed Windows logon shell, a Defender detection that wasn't removed,
  Remote Desktop reached outside Tailscale or forwarded by the router, an elevated
  task running a file non-admins can change, User Account Control off.
- **warning**: needs a look. A remote-access or tunnel tool running, someone connected
  by Remote Desktop/VNC, an unsigned program online from a temp or Downloads folder or
  using lots of CPU/GPU, a suspicious port, a system proxy, hosts-file redirects,
  Defender exclusions, real-time or tamper protection off, a firewall profile off, a
  new device on the network or the tailnet, Remote Desktop settings and sign-in
  failures, plaintext secrets, missing BitLocker, SMBv1, stale updates, new
  administrators, an enabled Guest account.
- **info**: worth knowing. Unsigned programs that are online or start with Windows,
  Remote Desktop enabled and its sign-ins, hosts-file blocks, Tailnet Lock or LSA
  protection off, a Private network profile on a shared network.

The **first** scan records every device on the network as known; later scans report
devices they haven't seen before. Phones and laptops often use a randomized MAC per
network, which the finding points out.

**Trust** hides a finding from later scans. Trusted findings that are still present
are listed right after the findings under *Trusted findings, hidden*, with their key:
the Trust list lives in `settings.json`, which any program running as you can edit, so
a hidden finding is never silently gone. See [SECURITY.md](SECURITY.md) for what the
app trusts.

### Remote Desktop and Tailscale

These checks assume Remote Desktop should only be reachable over
[Tailscale](https://tailscale.com) (addresses in `100.64.0.0/10` and
`fd7a:115c:a1e0::/48`). On a PC without Remote Desktop or Tailscale they report nothing.

| Finding | Level | What to do |
|---|---|---|
| Remote Desktop accepts sessions without Network Level Authentication | warning | Settings > System > Remote Desktop > Advanced: *Require devices to use Network Level Authentication*. Without it anyone who reaches the port gets a sign-in screen first. |
| Remote Desktop firewall rule allows more than Tailscale | warning | An enabled inbound rule of the *Remote Desktop* group allows remote addresses outside `100.64.0.0/10` (for example *Any* or *Local subnet*). Set the rule's *Scope > Remote IP address* to `100.64.0.0/10`. |
| Someone is connected by Remote Desktop from a Tailscale address | warning | A live session from your tailnet. Trust it if it's you. |
| RDP is reachable outside Tailscale | critical | A live session from a public address, or from any non-Tailscale address on a PC that has Tailscale installed. Someone reached Remote Desktop without going through Tailscale: end the session and fix the firewall scope. (On a PC without Tailscale, a session from the local network stays a warning.) |
| The router forwards internet traffic to Remote Desktop / a port on this PC | critical | A UPnP port mapping on the router points at Remote Desktop or at a port this PC listens on, so it is open to the internet. Remove the mapping and turn UPnP off in the router. |
| The router forwards other ports to this PC | info | The remaining UPnP mappings to this PC (games, torrent clients). |
| N failed sign-ins from an address in the last 24 h | warning | 10 or more failed logons (Security log event 4625) from one address: someone may be guessing passwords. |
| Remote Desktop sign-ins in the last 24 h | info | Successful Remote Desktop logons (event 4624, type 10) by account and address. Comes back whenever a new account/address pair appears. |
| Accounts never lock after wrong passwords | warning | Remote Desktop is on and the account lockout threshold is 0. Set one (for example 10) in *Local Security Policy > Account Lockout Policy*. |
| Remote Desktop is on but Tailscale is not installed / not connected | warning | Tailscale is missing, its service is stopped, or it is signed out (`BackendState` isn't `Running`). |
| New device in your tailnet | warning | A Tailscale device not seen before; it can reach this PC. Remove it in the Tailscale admin console if you don't know it. The **first** scan with Tailscale running records every device as known. |
| Tailnet Lock is off | info | With [Tailnet Lock](https://tailscale.com/kb/1226/tailnet-lock) a new device also needs a signature from one of your trusted devices. |

#### This PC's role

*Settings › App › This PC is the:* tells the scan what the PC is for. The checks above
run whatever the role; a role adds these. Report emails end with the computer name and
the role (`… - HOSTPC (host)`), and report files are named
`YYYYMMDD-HHMMSS-COMPUTER-job.txt`, so reports from both machines can be told apart.

| Role | Finding | Level | What to do |
|---|---|---|---|
| Standalone (default) | — | | No extra checks. |
| Host (accepts Remote Desktop over Tailscale) | Remote Desktop is off, on a PC set up as the host | info | The client can't connect. Turn on *Settings > System > Remote Desktop*, or change the role. |
| Client (connects to the host) | Remote Desktop is on, on a PC set up as the client | warning | The client only connects out; turn Remote Desktop off so nobody can connect to it. |
| Client | Tailscale is not installed / not running | warning | The client reaches the host over Tailscale only: install it, start it and sign in. |

### Baseline hardening

| Finding | Level | What to do |
|---|---|---|
| Defender Tamper Protection is off | warning | Malware running as administrator can switch Defender off. Turn on *Tamper Protection* in Windows Security > Virus & threat protection settings. Not reported when another antivirus is active. |
| This PC trusts the network '…' (Private profile) | info | The network carrying the default route is *Private* while other people's devices (anything besides the router) are on it. Set it to *Public* in Settings > Network & internet so they can't discover this PC or its shares. |
| BitLocker is off on the system drive | warning | Anyone with the disk can read it, saved keys included. Turn on BitLocker (or *Device encryption* on Home). |
| User Account Control is off | critical | `EnableLUA` is 0: every program runs as administrator without asking. Malware does this; turn UAC back on and restart. |
| SMBv1 file sharing is on | warning | Turn off *SMB 1.0/CIFS File Sharing Support* in Windows Features. |
| LSA protection is off | info | `RunAsPPL` isn't set. Turn on *Local Security Authority protection* (Windows Security > Device security > Core isolation). |
| No Windows update installed for N days | warning | 30 days or more since the newest successful install in the Windows Update history (or, without history, the newest hotfix). Run Windows Update. |
| New member of Administrators / Remote Desktop Users | warning | An account added to either group since the last scan. The **first** scan records the current members. Remove it if you didn't add it. |
| The Guest account is enabled | warning | Disable it. |

On an edition without a source (BitLocker on Windows Home, for example) the check
reports nothing and the scan lists it under *Checks that could not run*.

### Scheduled tasks and plaintext secrets

| Finding | Level | What to do |
|---|---|---|
| Elevated task runs a file non-admins can change / add files to | critical | A task that runs as SYSTEM, as an administrator or with highest privileges starts a program or script (including the script given to `python`, `pythonw`, `py`, `powershell`, `pwsh`, `cmd /c`, `wscript` or `cscript`) that Users, Authenticated Users, Everyone or a standard account can change, or whose folder they can add files to (a planted module gets imported). Whoever can write it runs code with the task's rights: remove their write access in the file's or folder's *Properties > Security*, or move the script under Program Files. |
| Task runs your script with highest privileges | warning | A task outside `\Microsoft\` with *Run with highest privileges* ticked that runs something outside Windows and Program Files. If the script doesn't need administrator, untick it so a bug or a compromised dependency can't take over the PC. Trust it if it does. |
| Possible plaintext secret (kind): file | warning | In the folders listed under *Security > Secret scan folders…* (none by default): `.env` files, `api_key=`, `token=`, `secret=`, `password=` assignments and keys starting `sk-`, `ghp_`, `github_pat_`, `AKIA` or `xox`. The finding names the file, line numbers and kind of secret, **never the secret**. Keep keys in Windows Credential Manager or a file only your account can read. `.git`, virtual environments and `node_modules` are skipped; files over 1 MB and anything past 5,000 files are not read. |

Your own account counts as an administrator when it is in the Administrators group,
so a script only you can change is not reported, even though anything running as you
(unelevated) could change it.

The app runs the Tailscale CLI from `%ProgramFiles%\Tailscale`; a `tailscale.exe`
found elsewhere on `PATH` is used only if it is signed by Tailscale. Reading the
Security event log needs administrator, which the app has.

The **packet capture** (Security tab, on by default for 120 s) needs administrator. It
uses a raw socket, so it sees IPv4 traffic only, and DNS lookups only when they go
over plain DNS (not a browser's DNS-over-HTTPS). Captures are saved as `.pcap` in
`%APPDATA%\win-sentinel\captures` for 14 days; Wireshark opens them.

## Files

`%APPDATA%\win-sentinel` (located from the profile path Windows records, not from the
`%APPDATA%` variable; `WIN_SENTINEL_HOME` overrides it only when the app runs without
administrator rights). The app refuses to use these folders if one is a symlink or
junction, and prunes only files with its own names:

| File | What |
|---|---|
| `settings.json` | everything the GUI saves (schedules, email account without the password, thresholds, trusted findings, secret scan folders) |
| `state.json` | last runs, known network devices, known tailnet devices, known Administrators and Remote Desktop Users members |
| `win-sentinel.log` | the log (rotated, 3 × 2 MB) |
| `reports/` | one text report per run, `YYYYMMDD-HHMMSS-COMPUTER-job.txt` (180 days) |
| `temperature/` | `temp_YYYYMMDD.csv` (30 days) |
| `captures/` | packet captures (14 days) |

Downloaded installers and the installer's log go to `%ProgramData%\win-sentinel\updates`
(SYSTEM and Administrators only).

## Development

Needs Python 3.12+ on Windows (PySide6 mishandles reference counts in ways only
3.12's immortal objects absorb; on 3.10/3.11 the GUI aborts after a while).

```
python -m venv .venv
.venv\Scripts\activate
pip install -e ".[dev]"
python -m winsentinel.gui            # the app (run the terminal as admin for everything)
python -m winsentinel security       # one job from the command line; --help for all
python -m pytest                     # tests, including the real Windows API tests
ruff check . && ruff format --check . && mypy
```

Build the installer like CI does (needs [Inno Setup](https://jrsoftware.org/isinfo.php)):

```
python scripts/generate_icon.py
pyinstaller --noconfirm win-sentinel.spec
dist\win-sentinel\win-sentinel.exe --smoke-test
iscc installer\windows\setup.iss /DAppVersion=0.1.0
```

Releases: commit with [Conventional Commits](https://www.conventionalcommits.org/)
(`feat:`, `fix:`, ...). `release-please` opens a release PR; merging it tags the
release, and `build-installers.yml` attaches the installer and its `.sha256`, which
is what the app's updater downloads. See [AGENTS.md](AGENTS.md) for the code layout
and rules.
