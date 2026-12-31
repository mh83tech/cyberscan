# CyberScan for Windows 11

**See what your apps are hiding. Stop the tracking in one press.**

Windows 11 port of CyberScan, which upstream is Mac-only. It lives in this
`windows/` folder so the Mac app is untouched. Same idea, Windows equivalents: Authenticode signatures
instead of Apple code-signing, Defender instead of XProtect, registry/Startup-folder
items instead of LaunchAgents, Windows Firewall + hosts blocking for Shield,
Task Scheduler instead of launchd.

Everything runs on your PC. CyberScan never uploads your files or results.
The one exception is `packages`, which sends package names and versions to
OSV.dev when you ask for it, and `home`, which looks up tracker addresses.

## Run it

**Release zip (nothing to install):**

1. Unzip anywhere, e.g. `%USERPROFILE%\CyberScan`.
2. Double-click **`CyberScan.cmd`**. It scans and opens the report in your browser.
   The zip bundles its own Python, so there is nothing to install and no admin
   rights are needed for a scan.

**From source:** needs Python 3.9+ (`py -3 run_cyberscan.py scan`), or build
the release zip yourself: `python packaging/build_windows_zip.py`
(downloads the official CPython embeddable build from python.org, verifies
its SHA-256, and assembles `dist/CyberScan-Windows11.zip`).
3. Read the report. Most important first, in plain words.
4. Optional: double-click **`CyberScan-Shield.cmd`** to see what can still track
   you, then decide. Shield asks you once, and Windows asks for admin approval
   (UAC) for the hosts-file and firewall parts. Every change can be undone.

To remove it: run `CyberScan.cmd undo`, then delete the folder and
`%LOCALAPPDATA%\CyberScan`.

Optional installer (copies to `%USERPROFILE%\CyberScan`, adds a Desktop shortcut):

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1
```

## Commands

```
CyberScan.cmd                     scan everything, open the HTML report
CyberScan.cmd scan                full check; changes nothing (--json, --open)
CyberScan.cmd scan "C:\path\app"  check one app folder
CyberScan.cmd agents              Claude Code, Codex, Cursor, Gemini, Hermes...:
                                  permissions, hooks, MCP add-ons, skills
CyberScan.cmd check DIR           look inside a skill/plugin before installing it
CyberScan.cmd packages            npm / uv / pipx / editor extensions vs OSV.dev
CyberScan.cmd home                home network: TVs, Roku, Amazon trackers
CyberScan.cmd logs                mic/camera in use, Defender detection history
CyberScan.cmd malware [PATH...]   Defender scan; deletes nothing
CyberScan.cmd shield              what can still track you (changes nothing)
CyberScan.cmd shield --apply      turn Shield on, after your yes + UAC
CyberScan.cmd undo [N]            reverse Shield changes
CyberScan.cmd guard install       Claude Code guard: asks before risky steps,
                                  blocks sending a saved login out in one step
CyberScan.cmd daily               quick check of what changed since last time
CyberScan.cmd watch daily         run the daily check at 9am (Task Scheduler)
CyberScan.cmd watch off           stop watching
CyberScan.cmd agent --json        one command for your AI agent
```

Exit codes: `0` nothing needs a decision, `3` something does, `2` the check
could not finish (never shown as clean).

Using Hermes, Claude Code, Codex or Cursor? Tell your agent:
*"Read SKILL.md in the CyberScan folder and secure my PC."*
It scans, explains findings in plain words, and asks before changing anything.
Shield's button is always yours to press.

## What it does

| | |
|---|---|
| **Scan** | Opens installed apps (registry + per-user installs, Electron `app.asar` included) and finds files that are encrypted and unlabelled, hidden inside images or fonts, or packed into code. Also lists odd startup items, script hosts talking to the internet, and protections that are off. |
| **Show** | What any app can learn about this PC without asking (MachineGuid, serials, MAC), with IDs masked. |
| **Agents** | What Claude Code, Codex, Cursor, Gemini CLI, Windsurf, VS Code and Hermes may do without asking, which hooks and MCP add-ons run beside them, whether prompts go somewhere other than the maker, and whether skills contain hidden text or code that could take your logins. |
| **Guard** | Claude Code asks you before it opens a saved login, runs code straight from the internet (including `iwr ... \| iex` and encoded PowerShell), deletes your home folder, adds a Run key / scheduled task, or turns off Defender or the firewall. |
| **Before you install** | Reads a skill, plugin or add-on folder for hidden text, compiled programs, install scripts and credential-stealing patterns. Runs nothing. |
| **Packages** | npm, uv, pipx and VS Code/Cursor/Windsurf extensions against OSV.dev. |
| **Malware** | Microsoft Defender quick/custom scan, remediation disabled. It only reports; you decide in Windows Security. |
| **Home** | Devices on your network, whether known Samsung/LG/Vizio/Roku/Amazon tracker addresses are open, and the exact steps to block them. |
| **Shield** | One press: turns off optional data sharing in the AI tools you have (Claude Code, Codex, Gemini CLI, VS Code, Zed, Cline - each maker's documented switch), blocks the tracker addresses found inside your apps via the hosts file, and turns on Windows Firewall. Backups first; `undo` reverses each part. |
| **Watch** | Daily 9am (or hourly) Task Scheduler check of what changed: app updates that add locked files or trackers, new startup items, new agent risks. |

## What it cannot do

- **It cannot tell you what a locked file does**, or whether it ran. AI models
  and virus databases are often encrypted too, so a flag means "ask the maker",
  not "this is spyware".
- **The agent check reads settings, not behaviour.** It cannot see what an agent
  does while it works, or settings kept inside one project folder.
- **It can be evaded** by code that is not encrypted, is scrambled to look like
  ordinary data, or is downloaded later.
- **Hosts blocking cannot separate hidden data from normal traffic** when both
  go to the same company, and it does not stop an app that uses its own DNS or
  hard-coded addresses. For that, close the app or block it in the firewall.
- **Shield does not change your DNS in this version.** On Windows that interacts
  with VPNs and per-adapter settings; the home report explains the router-level
  option instead.
- **It does not replace Defender, updates, or an EDR.** The malware scan is
  Defender's own, run on demand.
- Large apps are scanned up to a per-app cap (6,000 files / 900 MB read);
  anything past the cap is reported as **not checked**, never as clean.
- This port is **not code-signed** and has not been live-tested on every
  Windows configuration. It was built and unit-tested off-Windows with
  simulated Windows data; the first run on your PC is the real test, and it
  is read-only unless you press Shield.

## Privacy

Reports and state live in `%LOCALAPPDATA%\CyberScan`. IDs in the exposure
section are masked. Secret values found in agent settings are redacted from
findings. The guard logs only what it decided and why, never the command.

MIT license (see `../LICENSE` and `NOTICE.md`). Tests: `python -m unittest discover -s tests -v`
