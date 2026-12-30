<p align="center">
  <img src="docs/assets/logo.png" width="96" alt="Rempart logo">
</p>

<h1 align="center">Rempart</h1>

<p align="center"><b>Your security first. Your privacy, always.</b></p>

<p align="center">
  A free, open-source antivirus for Windows 10 and 11 that runs 100% on your PC.<br>
  No cloud. No account. No telemetry. No ads.
</p>

<p align="center">
  <a href="https://github.com/Mitras310/Rempart/releases"><img src="https://img.shields.io/github/v/release/Mitras310/Rempart?include_prereleases&label=release&color=7fa9e6" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-ecbe88" alt="License: GPL-3.0"></a>
  <img src="https://img.shields.io/badge/Windows-10%20%7C%2011-171c28" alt="Windows 10 and 11">
  <img src="https://img.shields.io/badge/telemetry-none-ecbe88" alt="Telemetry: none">
</p>

<p align="center">
  <a href="https://github.com/Mitras310/Rempart/releases"><b>Download</b></a> ·
  <a href="https://mitras310.github.io/Rempart/">Website</a> ·
  <a href="README.fr.md">Français</a>
</p>

![Rempart dashboard](docs/assets/shots/dashboard@2x.webp)

> [!IMPORTANT]
> **Rempart is a preview, still being tested.** Releases are not code-signed yet, so Windows SmartScreen shows a warning
> when you run the installer (see [Code signing](#code-signing)). Rempart runs **alongside** Microsoft Defender, not
> instead of it, and it has not been tested by an independent lab. Every page of the interface is available in English
> and French.

## Why Rempart

* **Private by design.** No telemetry, no account, no cloud lookups. Rempart goes online only when you click
  *Update signatures*, to download public rule lists. Nothing leaves your PC unless you ask.
* **No ads, no upsell, no subscription.** No premium tier, no bundled browser or VPN, no scare pop-ups. Rempart is free
  software (GPL-3.0) and stays that way.
* **Quiet when nothing is wrong.** A single weak clue never triggers an action, and signed software is never quarantined
  on suspicion alone. Sounds and non-urgent alerts wait while you play or present in full screen.
* **Explains itself.** Every block comes with what Rempart saw, what it did and how sure it is, in plain language.
  A mistake? Restore and allow in one click.
* **Works with Microsoft Defender.** Nothing to remove. Rempart adds a transparent second layer: behavior analysis,
  ransomware decoys, protection for browser passwords and cookies, and a firewall that can ask before an app connects.
* **Uninstalls cleanly.** *Settings > Apps > Rempart* removes the service, the firewall filters, the `hosts` section and
  the decoy files.

## Download and install

1. Download `Rempart-<version>-Setup.exe` from the [Releases](https://github.com/Mitras310/Rempart/releases) page.
2. Optional but recommended: compare its SHA-256 with the `.sha256` file published next to it
   (`Get-FileHash .\Rempart-<version>-Setup.exe -Algorithm SHA256` in PowerShell).
3. Run it. Because releases are not signed yet, SmartScreen says "Windows protected your PC": click **More info**, then
   **Run anyway**. Only do this for a file downloaded from this repository or from
   [our SourceForge page](https://sourceforge.net/projects/rempart/).
4. The installer detects what is already installed and offers to install, update, repair or uninstall.

Just want to look? The zip on the same page contains `Apercu-sans-installer.cmd`: it opens the interface with demo data
and installs nothing.

## Screenshots

| Under attack | Blocked threats |
|---|---|
| ![Dashboard while threats are being stopped: the bastions concerned turn red](docs/assets/shots/under-attack@2x.webp) | ![Blocked threats page](docs/assets/shots/threats@2x.webp) |

| Quarantine | Firewall |
|---|---|
| ![Quarantine page](docs/assets/shots/quarantine@2x.webp) | ![Firewall page](docs/assets/shots/firewall@2x.webp) |

| Live activity | The same dashboard, by day |
|---|---|
| ![Live activity page](docs/assets/shots/activity@2x.webp) | ![Dashboard with the Day appearance](docs/assets/shots/dashboard-day@2x.webp) |

| A threat was blocked | A program asks to connect |
|---|---|
| ![Threat blocked notification](docs/assets/notification-blocked.png) | ![Firewall question](docs/assets/notification-firewall.png) |

## Features

| Shield | What it does |
|---|---|
| **File protection** | Scans every file that is downloaded, copied, created or renamed (all drives and USB sticks) as soon as it is fully written, before it can be opened. |
| **Process control** | Pauses every unknown program at launch while it is analyzed (image and decoded command line), catches Word→PowerShell chains, fake `svchost.exe` and attempts to stop Rempart, and judges behavior at run time with **Discernment** (below). |
| **Anti-ransomware** | Invisible decoy files (Documents, Desktop, Pictures), kernel-level detection of mass renames and deletions, extension-change storms, blocking of `vssadmin delete shadows` and similar commands. |
| **Anti-spyware** | Only the browser that owns them may read its passwords and cookies; protects crypto wallets, Discord/Telegram tokens, SSH keys and DPAPI vaults; blocks LSASS memory theft (Mimikatz-style); cuts the network immediately (anti-exfiltration). |
| **Script protection** | In-memory scanning of everything that goes through AMSI (PowerShell, VBScript, JScript, VBA macros, .NET assemblies loaded in memory) and of deobfuscated PowerShell blocks. |
| **Smart firewall** | Decides who may leave and enter the PC: modes, per-app rights, ordered rules, ready-made protections, address lists, sites, schedules and data volumes (**Firewall** page). |
| **Automatic startup** | Watches everything that starts with Windows (Run keys, Winlogon, Startup folder, scheduled tasks, services…) and undoes malicious entries. |

**Engine:** 84 built-in rules (Aho-Corasick, ASCII and UTF-16) **plus ~10,800 YARA rules** after an update (built-in YARA
interpreter, no external library), a list of ~2,200 vulnerable or malicious kernel drivers (LOLDrivers), PE analysis (packers, entropy, injection, keylogger and ransomware imports…), script obfuscation
analysis and **script unfolding** (disguised JScript, VBScript, PowerShell and Batch scripts are taken apart as soon as they
arrive — text split into pieces, Base64, character codes, variable fragments — then judged on what they would do, with the
hidden commands shown in the alert), ZIP and CAB archives, disk images (ISO, IMG), MSI installers, shortcuts and Office documents (macros, remote templates, Follina), name heuristics (double extension,
RTLO), Mark of the Web, and offline Authenticode verification (embedded signatures and Windows catalogs).

### The brains: eight ways to reach a decision

Each one runs on your PC, without Internet, and has its own switch in *Settings*. They feed a single decision center, which
opens one case file per launch, groups clues that say the same thing, checks alibis, and then allows, pauses or stops.

| Brain | What it does |
|---|---|
| **Machine-learning detection** | Judges each program by its structure and explains its reasons. On its own, it only quarantines when it is almost certain. |
| **Script reading** | Takes disguised scripts apart (JScript, VBScript, PowerShell, Batch) and runs JavaScript files in a closed sandbox, with no Internet and no access to the PC, to see what they really try to do. |
| **Attack chain** | Links the steps of a program and of everything it launches: discovery, download, startup entry, password access… |
| **Discernment** | Judges what programs do to each other while they run (below). |
| **PC memory** | Remembers which programs you use every day and what launches them, on this PC only. Something never seen here weighs a little more, never enough to act alone. |
| **Vigilance** | Pays extra attention at risky moments (opening a downloaded archive, running a downloaded installer or script) and keeps the origin of every file they drop for 7 days. |
| **Network guardian** | Watches which unknown programs go online, how they call back and which servers they reach. In this version it only observes: it notes what it would have done and blocks nothing on its own. |
| **Adaptation** | Matches Rempart's effort to the PC: sentinels and full scans step back during a full-screen game or movie, on battery or when memory runs low. Real-time protection and detection do not change. |

### Discernment: an analyst's judgment

For every program that is not approved (unsigned, a Windows tool that is often abused…), Rempart keeps a **case file**:
who it is (signature, origin folder, file age), what it does while running (code executed outside any file on disk,
threads created in other programs, other programs opened with write access, known malicious code in memory) and the
consequences (what the targeted program starts right after). Clues are combined as independent probabilities and weighted
by reputation: a single weak clue **never** triggers an action, only agreeing clues build certainty. Rempart then pauses
or stops the program, cleans up the targeted program and explains its decision in plain language
("… Conclusion: code injection into another program (95% confidence)").
`Rempart.Service.exe --behavior-audit` shows what this judgment would think of the programs running on the PC, and
`--memsig-check` checks that the in-memory attack signatures match no legitimate program.

### Blocked threats

The **Blocked threats** page lists everything Rempart blocked, stopped, isolated or paused in the last 30 days, with a card
per threat: plain-language explanation, what Rempart observed, current state (quarantine, file present, allowed),
signature, size and hash. Select one or more to **allow** them (restore from quarantine, trust, network restored), with a
stronger warning for Windows tools. The VirusTotal button opens the file's hash page in your browser when you click it:
Rempart itself sends nothing.

### Live activity: Rempart's task manager

Nine tabs: **Processes** (groups, tree or list, about forty optional columns), **Performance**, **Network**, **Files**
(who creates, modifies, renames or deletes what), **Flashes** (programs that lived only an instant, invisible in Task
Manager), **Services**, **Startup** (with Rempart's opinion), **Drivers** and **Rempart log**. The process list comes
straight from the kernel, and Rempart compares it with other sources to expose a **hidden process**.

The search box really filters: `cpu>20`, `-signature:microsoft`, `editeur:google` (publisher)… A search can be saved as a
**view** and recalled in one click; columns, order, widths and sorting are remembered. Right-click or the **Details**
panel: stop, pause, priority, block network, scan, open folder… Holding **Ctrl** freezes the table. Actions require an
administrator account; Windows' vital processes and Rempart itself are refused.

### Firewall

**Firewall** page: five modes (Normal, Ask, Strict, Local network only, Offline), each permanent or for a set time;
ready-made presets; rights, schedules and a daily data cap for each program; switchable protections (file sharing, Remote
Desktop, abused Windows tools…); rules read top to bottom (program, publisher, address, network, ports, protocol,
direction, schedule, duration); address and site lists; live connections; refused connections and why; usage per
program; test a connection without making it; export and import. An allowed program that is **replaced** by another file
loses its access. Filtering uses the Windows Filtering Platform in a dynamic session: if Rempart stops, all its filters
disappear. Blocked sites live in a marked section of the `hosts` file, removed on uninstall.

### Fortress: Rempart protects itself

**Shields → Fortress** page. The service refuses stop requests and locks its permissions; its process refuses injection;
a guardian checks every 10 seconds its startup, settings, files, driver and monitoring, and repairs anything that was
touched; the kernel driver (test machines only) locks processes, files and registry. An optional **protection code** is
asked before any action that weakens Rempart. There is a single door: **maintenance** (`Rempart.exe --maintenance`, opened
by `install.ps1`, `uninstall.ps1` and `install-driver.ps1`). Fallback: Windows Safe Mode, where the fortress steps aside.

### Abused tools

Rempart understands what legitimate tools (Windows or third-party) are doing from their arguments: a use with no honest
reason is refused (the tool only, not the terminal); an ordinary transfer is marked "under watch", with no window and no
pause.

### Sentinels: the PC's white blood cells

The **Sentinels** page deploys guards that patrol in the background and examine files: number and pace (Hibernation,
Homeostasis, Pack, Fever, Night or Custom modes, each with its expected impact), places and file types. They are inspired
by the immune system and animal societies: a threat draws them to its folder, a known file is not read again, an isolated
threat is searched for everywhere else, and the effort adapts to the PC. A mere suspicion never raises an alert: it waits
in "To review". Guide (in French): [docs/SENTINELLES.md](docs/SENTINELLES.md).

### The citadel, appearance, notifications and sounds

* **The dashboard is a citadel** drawn after Vauban's star forts. Each bastion is a shield: it goes dark when its shield is
  off and turns orange when a decision is waiting. Click one to fly to it and see what it guards.
* **Day, Night or Automatic** (*Settings > Appearance*): two complete palettes, or one that follows sunrise and sunset, plus an
  accent color of your choice. Alert colors stay fixed.
* **Citadel quality** (*Settings > Appearance*): Automatic picks High, Balanced or Light according to your PC. The pictures are
  rendered in advance, so no 3D engine runs on your PC, and the animation stops when the window is not in front.
* **Desktop notifications**: Rempart-styled cards in the bottom-right corner that never steal focus: what happened, which
  program, threat family, confidence, action taken and a **View details** button.
* **Alert sounds** (*Settings > Interface*): four short original sounds (threat blocked, attack in progress, decision
  needed, scan finished) with three volume levels. They stay silent in full screen and presentations, and can be turned
  off.
* **Language** (*Settings > Interface > Language*): English or French.

### Detection rules

| Source | Content | Access |
|---|---|---|
| [signature-base](https://github.com/Neo23x0/signature-base) (Florian Roth / Nextron Systems) | ~5,800 active YARA rules: malware families, offensive tools, webshells, ransomware, APT | public, **DRL 1.1** license (attribution kept in `Signatures\signature-base-LICENCE.txt`) |
| [YARA Forge](https://github.com/YARAHQ/yara-forge) (YARA HQ), "core" package | ~5,000 active YARA rules gathered from dozens of public research repositories, quality-filtered for low false positives | public; each rule keeps its own author and license in its metadata (`Signatures\yara-forge-LICENCE.txt`) |
| [LOLDrivers](https://www.loldrivers.io) (Magic Sword and contributors) | hashes of ~1,900 vulnerable and ~300 malicious kernel drivers, whole file and signed part ("bring your own vulnerable driver" attacks that switch antivirus software off) | public, Apache-2.0 (`Signatures\loldrivers-LICENCE.txt`) |
| [Feodo Tracker](https://feodotracker.abuse.ch/) (abuse.ch) | IP addresses of active command-and-control servers (blocked by the WFP firewall; private addresses always ignored), downloaded from abuse.ch when you update the signatures, never shipped with Rempart | public |
| [EMBER2024](https://github.com/FutureComputing4AI/EMBER2024) (Robert J. Joyce et al.) | features and labels of ~2.9 million Windows programs (no programs themselves), used to train Rempart's machine-learning detection model, which ships inside Rempart and runs locally | public, Apache-2.0 |
| [Scoop](https://scoop.sh) catalogs (Main and Extras) | ~5,200 published SHA-256 hashes of official programs, used only to spare them the machine-learning model; signatures, rules and behavior checks still apply | public, Unlicense |
| [SigmaHQ](https://github.com/SigmaHQ/sigma) (Sigma HQ and 415 rule authors) | 1,428 detection rules that a command line is enough to judge; the alert names the rule and its author | public, **DRL 1.1** license |
| [LOLBAS](https://lolbas-project.github.io) (LOLBAS project) | published ways of abusing Windows' own tools, used to check Rempart's catalog of abused tools | public, GPL-3.0 |
| [HijackLibs](https://hijacklibs.net) (Wietze Beukema and contributors) | pairs of honest programs and the libraries attackers slip next to them | public, GPL-3.0 |
| Certificate authorities ([CCADB](https://www.ccadb.org) and 61 official revocation lists) | public root authorities and ~50,900 revoked code-signing certificates | public |
| [NDSS 2026 study](https://doi.org/10.5281/zenodo.17666996) of abused code-signing certificates | ~1,900 certificates known to have signed malware | public, MIT |
| [CESNET-CC25](https://zenodo.org/records/16753890) (CESNET), [TQH-C2](https://zenodo.org/records/21523144), [UMUDGA](https://doi.org/10.17632/y8ph45msv8.1) (University of Murcia), [Selvi](https://zenodo.org/records/4643821), [Patsakis and Casino](https://zenodo.org/records/4010620) | recorded traffic of attack servers and site names made up by malware, used to tune and check the network guardian | public, CC BY 4.0 (UMUDGA: MIT) |
| [MalwareBazaar](https://bazaar.abuse.ch/) (abuse.ch) | SHA-256 hashes of recent malware (last 48 hours, added up at each update) | free key (auth.abuse.ch), optional |
| [ThreatFox](https://threatfox.abuse.ch/) and [URLhaus](https://urlhaus.abuse.ch/) (abuse.ch) | servers that control or distribute malware, used by the network guardian to recognise them (never to train a model) | free key (auth.abuse.ch), optional |

* **No automatic connection:** the bundled rules work offline. The network is used only when you click
  **Settings → Update signatures** (or run `Rempart.Service.exe --update-signatures`). These are plain downloads: no data
  from your PC is sent.
* **Downloaded rules are checked on your PC before they are adopted.** Every Rempart release must pass the clean-file
  check (~55,000 clean files, `scripts\marge-sains.ps1`); public rules downloaded by *Update signatures* have not. So
  Rempart first runs the new package and the current one over the files of this PC where a YARA rule can change a verdict
  (unsigned files outside the install folders: user profiles and ProgramData). If a file raises an alert only with the
  new package, the new rules that fired on it are put **under observation**: they stay active and can alert, but never
  quarantine on their own, until you decide in **Settings → Signature database**: trust that exact file (by its hash, for
  those rules only; they stay active for every other file) or treat it as a threat. Nothing resolves itself and nothing
  times out. Limits: the check covers the user folders of the system drive and ProgramData, stops after 60 minutes or
  60,000 files (the screen says so), and uses the sensitivity set at that time.
* YARA rules are stored **encrypted** (`signature-base.rybin`, `yara-forge.rybin`): no malware text in clear on disk, so other antivirus
  products don't mistake Rempart's rules for a threat.
* YARA interpreter: text strings (`ascii`, `wide`, `nocase`, `fullword`, `xor`, `base64`, `base64wide`), hex strings
  (wildcards, jumps, alternatives) and regular expressions; full conditions (`and/or/not`, `N of`, `#`, `@`, `at`, `in`,
  `for … of`, `for … in`, `uintXX()`, `filesize`, rule references, `filename`/`filepath`/`extension`,
  `contains`/`matches`…); the `pe` module (headers, sections, imports and imphash, exports, resources, version info,
  Authenticode signers, Rich header, overlay), `hash` and `dotnet.is_dotnet`. About 2 % of the rules are still skipped
  (203 of ~11,000: regular expressions with no fixed text, the `math` module…).
* Against false positives: signed software can't be quarantined by YARA alone, and overlapping rules don't add up (the
  strongest one, plus 10 points per extra rule, 20 at most).

**Built to avoid false alarms:** software signed by a trusted publisher is never quarantined on suspicion alone;
quarantine is encrypted and restorable in one click (the file is then trusted automatically); exclusions by folder, file,
process or hash; a "monitor only" mode to validate before blocking. Version 0.8.0, with every rule and the default
sensitivity, on our development PC: **0 false alarms** across 24,484 files in `C:\Program Files`, 12,179 in
`C:\Program Files (x86)`, 11,846 in `AppData\Local\Programs` (VS Code, Cursor…) and 8,544 in `C:\Windows\System32`, after
fixing the cases we found on this same PC. The only alert was a real finding: a known-vulnerable kernel driver from the
LOLDrivers list, shipped with a graphics card tool. At maximum sensitivity, 30 of these files are rated suspicious.

Programs that are not on our PC are a harder test: out of 998 recent programs from the winget catalog, examined without
running them, each with a model that had never seen it, Rempart still flags **66**, 18 of them strongly enough for quarantine. Many do
things malware also does, such as changing Defender's settings. On 1,633 more, all from publishers the model had never met
(December 30, 2026), version 0.8.1 flags **126**, 44 of them strongly enough for quarantine: about 1 in 13, not checked one by
one. Expect some unnecessary alerts with little-known tools.

Detailed architecture (in French): [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Build from source

Requirements: Windows 10/11 x64 and the .NET 10 SDK.

> The script builds from a copy of the sources in `%LOCALAPPDATA%\Rempart`. That way, even if the sources sit in a folder
> protected by Windows Defender's **Controlled folder access** (such as `Documents`), no protection has to be weakened.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build.ps1 -Publish -SelfTest
```

Output: `%LOCALAPPDATA%\Rempart\dist` (service and interface).

## Install (full protection)

### With the installer

`Rempart-<version>-Setup.exe` (English or French) contains the full version and its SHA-256 hash, checked before anything
is copied. It detects the installed version:

* **nothing installed:** license, choice of shortcuts, of the tray icon at Windows startup and, if Controlled folder access
  is on, of the permission for the decoy files (off by default);
* **older version:** update, keeping settings, quarantine and immune memory;
* **same version:** repair or uninstall; **newer version:** downgrade only if you confirm.

Because Rempart protects itself, stopping the old version goes through its maintenance window: you are the one who
accepts. If a step fails, the old version is put back and restarted. The installer also adds Rempart to
**Settings > Apps** (uninstall with `Rempart.Setup.exe`). Log: `C:\ProgramData\Rempart\Logs\setup-*.log`.

Scripted deployment: `Rempart-<version>-Setup.exe /quiet` (options: `/?`). Exit codes: 0 success, 1602 cancelled or
refused, 1603 failure, 1638 a newer version is already installed. Without `/allowcfa`, Controlled folder access is never
changed.

### With the script

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install.ps1
```

The script asks for administrator elevation, copies Rempart to `C:\Program Files\Rempart`, creates the `Rempart` service
(LocalSystem, automatic start, restart on failure), offers to allow Rempart in Controlled folder access (needed by the
decoys), adds the Start menu shortcut and opens the interface.

Uninstall: **Settings > Apps > Rempart**, or `C:\Program Files\Rempart\uninstall.ps1` (add `-Purge` to delete the
quarantine too).

## Try without installing

| Command | Effect |
|---|---|
| `Rempart.exe --demo` | Interface with demo data. |
| `Rempart.Service.exe --selftest` | (1) Engine self-test on harmless samples generated in memory. |
| `Rempart.Service.exe --scan <file\|folder> [--all]` | Command-line scan. |
| `Rempart.Service.exe --command-audit` | (1) Judges every real command on this PC (programs, startup entries, services) to check for false alarms; read-only. |
| `Rempart.Service.exe --safe-dev` | Service in console mode (not elevated: kernel shields degraded, no decoys). |
| `Rempart.Service.exe --update-signatures [--out <folder>] [--abusech-key <key>]` | Downloads signature-base and Feodo (and MalwareBazaar with a key). Default: `C:\ProgramData\Rempart\Signatures` (admin) or `%LOCALAPPDATA%\Rempart\signatures`. |
| `Rempart.Service.exe --firewall-check` | (1) (administrator) Sets real firewall filters for the duration of the test and checks their effect. |
| `Rempart.Service.exe --monitor-check` | (1) Task-manager measurements on this PC (read-only). |
| `Rempart.Service.exe --yara-stats [--sigdir <folder>]` | (1) YARA loading statistics (active, skipped and why, by category). |

(1) Developer tools: they live in `Rempart.SelfTests.dll`, which is not part of the released version. Build
`src/Rempart.SelfTests` to use them (same for `--behavior-audit` and `--memsig-check`).

To test real-time protection: **Settings → Test the protection**. A harmless test file is dropped in Downloads, then
neutralized in under a second.

## Test lab (virtual machine)

`scripts\prepare-lab.ps1` builds a package for the VM in `E:\RempartLab\to-vm`: a **self-contained** Rempart (.NET
included), the **Rempart.LabSim** test bench and the `setup-lab.ps1` / `lancer-tests.cmd` / `verifier-parefeu.cmd`
scripts.

LabSim plays **harmless** scenarios that imitate malicious behavior and measures how Rempart reacts: test file, booby-
trapped script (never run), booby-trapped archive, double extension, fake `svchost.exe`, hidden encoded PowerShell, code
assembled in memory (AMSI), remote thread (`Sleep(0)` only), ransomware on 200 dummy documents (counting the files touched
before it is stopped), decoy file, reading fake password vaults, LSASS access and a fake dump. It refuses to run outside
a virtual machine. `Rempart.LabSim.exe bench <folder>` measures static detection on samples you provide yourself (inside
the VM only, without network).

## Kernel driver (test machines only)

`src/Rempart.Driver` contains **rempartdrv.sys**, a file-system minifilter written in C (WDK):

| Protection | Mechanism |
|---|---|
| Blocking **before** execution | `PsSetCreateProcessNotifyRoutineEx`: Windows asks for Rempart's verdict while the process is being created, before its first instruction (4 s maximum; after that, the program starts). |
| Self-defense | `ObRegisterCallbacks`: nobody (except the service manager) can stop, suspend or inject code into the Rempart service. |
| Rempart's files | Any write or delete in `C:\Program Files\Rempart` and `C:\ProgramData\Rempart` by a process other than the service is refused. |
| Fortress (protocol 2) | Service and driver registry keys locked (`CmRegisterCallbackEx`), unload and detach refused outside maintenance, port reserved for `Program Files\Rempart\Rempart.Service.exe`, interface protected too. |

All protections stop as soon as the service disconnects (normal stop, update). Without the driver, Rempart works as before
(ETW). Build: `scripts\build-driver.ps1` (Visual Studio 2026 with the "Windows Driver Kit" component; the kit is downloaded
from nuget.org with `-DownloadWdk`), signed with a **test certificate**: the driver only loads in `testsigning` mode, so
**only in the VM** (`scripts\prepare-lab.ps1` adds it to the lab package, with `install-driver.ps1`, which refuses to run
outside a virtual machine).

## Data (everything stays on the PC)

`C:\ProgramData\Rempart`: `settings.json`, `exclusions.json`, `Quarantine\` (encrypted), `Logs\` (technical log and JSONL
activity log, kept 14 and 30 days), `Signatures\` and `Rules\`.

### Extend offline detection

* **Hashes:** drop `.txt` / `.csv` files in `Signatures\` (one SHA-256 per line, optionally `hash;name`, or a MalwareBazaar
  CSV export). Reloaded when the service starts.
* **IP blocklist:** `Signatures\ip-blocklist.txt` (one address per line, `#` for comments).
* **YARA rules:** `.yar` / `.yara` files in `Signatures\` or `Rules\` (same YARA subset as above). The bundled rules live in
  `C:\Program Files\Rempart\Signatures`; an update takes precedence (same file name).
* **Custom rules:** `.json` files in `Rules\`:

```json
[
  {
    "id": "CUSTOM.MYTOOL",
    "name": "Rempart:Custom/MyIndicator",
    "category": "Trojan",
    "score": 80,
    "targets": "PE, Script",
    "description": "Characteristic string seen in a campaign.",
    "groups": [ [ "text-pattern-1", "text-pattern-2" ], [ "hex:4D5A9000" ] ],
    "minMatches": 1
  }
]
```

## Project structure

```
src/Rempart.Core      scan engine, rules, quarantine, exclusions, IPC protocol (no external dependency)
src/Rempart.Service   Windows service: shields, ETW, WFP, threat response, control channel
src/Rempart.SelfTests self-tests and measurements for developers (never shipped)
src/Rempart.UI        WPF interface (Rempart.exe)
src/Rempart.Setup     installer and uninstaller (.NET Framework 4.8, shipped with Windows)
scripts/              build.ps1, install.ps1, uninstall.ps1, dev-build.ps1, package-release.ps1 + zip-release.ps1
                      (downloadable zip) + build-setup.ps1 (Rempart-<version>-Setup.exe)
.github/workflows/    release.yml (build by GitHub, signing by SignPath Foundation)
tools/make-icon.ps1   icon generation (no binary in the repository)
```

## Test results

No independent lab has tested Rempart. These are our own tests, on recent Windows samples from MalwareBazaar picked by a rule
set before each test, in our own offline virtual machine. They are small: not a general detection rate.

### Test build of version 0.8.1 (December 29, 2026)

Rempart faced 60 samples with Defender turned off and a simulated Internet. It stopped **58**: 39 as soon as the file arrived,
19 once launched. It missed two: a ransomware that did nothing during the minute it ran, and a PowerShell script. The last 5 of
the 21 launches ran without the simulated Internet. The release adds fixes made after this test.

### Rempart and Microsoft Defender on the same 60 files (December 17, 2026)

An earlier batch of 60 samples was run twice: once with Rempart alone (a test build of version 0.6.0), once with Microsoft
Defender alone.

| | Stopped |
|---|---|
| Rempart, test build of 0.6.0 | **40 of 60** |
| Microsoft Defender, offline | **30 of 60** |
| At least one of them, both runs combined | **50 of 60** |

Both stopped 20 of the files, only Rempart stopped 20 others, only Defender stopped 10 others, and neither stopped the last 10.
Each one caught files the other missed, which is why Rempart is made to run alongside Defender.

Before you quote these numbers:

* Defender had no Internet, so none of its cloud protection, and its signatures were 18 days old. Online and up to date,
  expect it to do better than this;
* "stopped" includes three programs that Rempart paused until the user decides;
* the last row adds up two separate runs: the two antiviruses were not running together;
* the 58 of version 0.8.1 come from a different batch, so they cannot be compared with Defender's 30.

## Known limitations

See "Limites connues" in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) (in French). In short:

* without the kernel driver (reserved for the VM until Microsoft signs it), blocking at launch happens a few milliseconds
  after the process is created;
* the hash database stays small without an abuse.ch key (detection relies mostly on YARA, heuristics and behavior);
* the YARA rules come from threat hunting (THOR): they are weighted, and on their own they only quarantine unsigned files;
* Rempart runs alongside Windows Defender (officially replacing it requires Microsoft certification);
* Microsoft Defender may mistake Rempart, which is unsigned and little known, for malware: it removed a file from two of our test
  builds. Rempart now warns you when that happens: restart your PC first, so that Defender finishes, then run the installer
  again and choose *Repair*;
* no independent lab has tested Rempart: we test it ourselves, see [Test results](#test-results).

## Code signing

> **Status:** releases are not code-signed yet. Rempart intends to use the free code signing that SignPath Foundation
> offers to open-source projects. Until it is in place, releases stay unsigned; once they are signed, the properties of
> Rempart's programs will show "SignPath Foundation" as the publisher. The policy below describes how signing works.

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org).

### Code signing policy

* **What is signed:** only Rempart's own programs (`Rempart.exe`, `Rempart.Service.exe`, the `Rempart*.exe` agents and the
  `Rempart.dll`, `Rempart.Service.dll`, `Rempart.Core.dll` libraries), all built from this repository by GitHub Actions
  ([release.yml](.github/workflows/release.yml)) on GitHub-hosted runners. The exact list is in
  [docs/signpath/artifact-configuration.xml](docs/signpath/artifact-configuration.xml). Microsoft libraries (.NET, WPF)
  keep their own signature. The kernel driver is not signed this way: it stays reserved for test machines.
* **Approval:** every signing request is approved manually in SignPath, release by release.
* **Team:**
  * committers: [Mitras310](https://github.com/Mitras310);
  * reviewers: [Mitras310](https://github.com/Mitras310);
  * approvers: [Mitras310](https://github.com/Mitras310).

  Outside contributions go through a pull request, reviewed before merging. All members use multi-factor authentication
  on GitHub and SignPath.
* **System changes:** the installer, `Installer.cmd` and `install.ps1` announce what they do (see
  [Install](#install-full-protection)): copy to `C:\Program Files\Rempart`, `Rempart` service, Start menu shortcut,
  Settings > Apps entry (installer) and, if you accept, permission in Controlled folder access. While running, Rempart sets
  firewall filters (dynamic session, removed when it stops), a marked section in the `hosts` file if you block sites, and
  invisible decoy files. Uninstalling (Settings > Apps), `Desinstaller.cmd` and `uninstall.ps1` remove all of this.

### Privacy

This program will not transfer any information to other networked systems unless specifically requested by the user or
the person installing or operating it. In practice:

* no telemetry, no file upload, no account;
* updating the signatures (**Settings → Update signatures** or `--update-signatures`) only downloads public lists
  (GitHub, abuse.ch). With an optional abuse.ch key, that key is sent to abuse.ch;
* the VirusTotal button opens the file's hash page in your browser, only when you click it.

## License

Rempart is free software, released under the **GNU GPL version 3** ([LICENSE](LICENSE)). You may use, study, modify and
redistribute it; any modified version you distribute must stay free, under the same license.

The **signature-base** YARA rules are not part of this repository: `scripts\build.ps1` downloads them. They belong to
Florian Roth / Nextron Systems and are used under the **Detection Rule License (DRL) 1.1**; the attribution ships with
Rempart (`Signatures\signature-base-LICENCE.txt`).

The machine-learning detection model was trained by Rempart on the **EMBER2024** dataset (Apache License 2.0); its
feature extraction reproduces the open-source `thrember` library (Apache License 2.0) in C#.

The **SigmaHQ** rules built into Rempart are used under the **Detection Rule License (DRL) 1.1**: each rule keeps its author, shown
with the alert. The other public sources (LOLBAS, HijackLibs, CCADB, NDSS 2026, CESNET-CC25…) are listed with their licenses in
[Detection rules](#detection-rules) and in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).

The script sandbox runs JavaScript with **Jint** (Sebastien Ros, BSD 2-Clause License) and its parser **Acornima** (Adam
Simon, BSD 3-Clause License); their notices ship with Rempart ([THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt)).
