<p align="center"><img src="assets/brand/icon-256.png" width="128" alt="CyberScan icon"></p>

<h1 align="center">CyberScan</h1>

<p align="center"><b>See what your apps are hiding. Stop the tracking in one press.</b><br>
A free, open-source security check for your Mac, your AI agents and your home network.</p>

<p align="center"><a href="../../releases/latest"><b>Download for Mac</b></a> &nbsp;·&nbsp; macOS 11 or newer &nbsp;·&nbsp; signed and notarized by Apple &nbsp;·&nbsp; MIT license</p>

<p align="center"><img src="assets/screens/overview.webp" width="760" alt="CyberScan overview after a scan"></p>

**Using Claude Code, Codex or Cursor?** Tell your agent:

```
Read SKILL.md at github.com/outsourc-e/cyberscan and secure my Mac
```

It scans, explains what it finds in plain words, and asks you before it changes anything. Shield's button is always yours to press.

## Why it exists

In December 2026, Claude Desktop shipped an encrypted component that collected details about people's computers. It was found because developers took the app apart by hand.

CyberScan looks for that kind of hidden file in every app you have, checks what your AI coding agents are allowed to do, and turns off the tracking it finds, with your yes, in one press. It checks again every day for apps that changed.

Everything runs on your Mac. CyberScan never uploads your files or results. The packages check sends package names and versions to OSV.dev when you ask for it, and the home check looks up tracker addresses.

## How it works

1. **Scan.** Press **Scan**. CyberScan opens every app, your AI agents' settings, your startup items, and your Mac's own protections.
2. **Read.** Each finding says what it is, why it matters and what to do, in plain words. Most important first.
3. **Shield.** Press **Turn on Shield**. macOS asks for your password once. CyberScan turns off optional data sharing in your AI tools, blocks the trackers it found inside your apps, and turns on the Mac firewall.
4. **Undo anything.** Every change is in History, and each part of Shield can be allowed again on its own.
5. **Stay checked.** Turn on **Daily at 9** or **All day**. It tells you when an update adds something new.

![How CyberScan works](assets/how-it-works.gif)

## Screens

| | |
|---|---|
| <img src="assets/screens/shield.webp" alt="Shield before"><br>**Shield.** Which apps can still track you, and one button to stop it. | <img src="assets/screens/shield-on.webp" alt="Shield on"><br>**Shield is on.** What changed, and which open apps need a restart. |
| <img src="assets/screens/apps.webp" alt="Apps"><br>**Apps.** Hidden and encrypted files, tracking code, and changes after updates. | <img src="assets/screens/agents.webp" alt="AI agents"><br>**AI agents.** What Claude Code, Codex and others may do, and a guard that asks you first. |
| <img src="assets/screens/startup.webp" alt="Startup items"><br>**Startup items.** What runs without you. Turn it off, and undo. | <img src="assets/screens/mac-security.webp" alt="Mac security"><br>**Mac security.** Firewall, disk encryption and tracker blocking. |
| <img src="assets/screens/home-network.webp" alt="Home network"><br>**Home network.** TVs and speakers that report on you. | <img src="assets/screens/menu-bar.webp" alt="Menu bar" width="300"><br>**Menu bar.** What needs attention, which agents are running, and your Mac's load. |

App names in these screens are examples.

## Install

1. Download **CyberScan.zip** from [Releases](../../releases/latest) and open it.
2. Drag **CyberScan** to Applications and open it. It is signed and notarized, so macOS opens it without warnings.
3. Press **Scan**.

To remove it: undo anything in History you want back, then move CyberScan to the Trash and delete the `~/.cloakwatch` folder.

## Windows 11

A Windows port lives in [`windows/`](windows/README.md): the same checks and
Shield, rebuilt on Windows equivalents (Authenticode, Defender, registry
startup items, Windows Firewall, Task Scheduler). It is read-only by default,
needs no admin rights to scan, and the release zip bundles its own Python so
there is nothing to install. See [windows/README.md](windows/README.md).

## Use it from the command line, or let your AI agent run it

Needs macOS and Python 3.9 or newer (part of Apple's free command line tools). Clone this repo, then:

```
./run agent      # for your AI agent: what is running, what is fishy, what can be removed
./run sweep      # full check with a web report (add: agents, claude, --open, --json)
./run act ID quit   # do one thing to one finding, after a yes
./run undo N     # reverse that change
./run scan       # full check; changes nothing
./run agents     # check Claude Code, Codex, Cursor and other AI agents; changes nothing
./run check DIR  # look inside a skill, plugin or add-on before you install it; runs nothing
./run packages   # known problems in developer packages and editor extensions, from OSV.dev
./run logs       # look back 24 hours: mic, camera and screen use, Apple malware results, installs
./run malware    # scan programs, scripts and downloads with Apple's own malware rules; reports only
./run home       # check your home network for TV, Roku and Amazon trackers; changes nothing
./run daily      # quick check of what changed since last time
./run protect    # daily check, Mac firewall and tracker-blocking DNS, after one yes
./run watch daily   # check every day at 9am
./run watch allday  # check every hour and whenever an app or startup item changes
./run watch         # is it on, did it miss a check, recent alerts
./run shield --open # which apps can still track you, and the button to stop it
./run undo       # reverse what protect did
```


**Using an AI agent?** Tell it: *"Read SKILL.md at github.com/outsourc-e/cyberscan and secure my Mac. Then run the daily check every day at 9am."*

## What it does

| | |
|---|---|
| **Scan** | Opens every app and finds files that are encrypted and unlabelled, hidden inside images or fonts, or packed into code. Also lists odd startup items, unsigned programs that are online, and protections that are off. |
| **Show** | What any app can learn about your Mac without asking, with IDs masked. |
| **Agents** | Checks what Claude Code, Codex, Cursor, Gemini CLI, Windsurf and VS Code may do without asking, which hooks and add-ons run beside them, whether your prompts go somewhere other than the maker, and whether skills contain hidden text or code that could take your logins. The agent programs themselves are scanned for locked files too. |
| **Guard** | Makes Claude Code ask you before it opens a saved login, runs code straight from the internet, deletes your home folder and similar steps. It blocks sending a saved login out in one step. It works on patterns, so it catches common risks and not every one. Claude Code only for now. |
| **Before you install** | Reads a skill, plugin or add-on folder for hidden text, compiled programs, install scripts and code that could take saved logins. |
| **Packages** | Checks tools installed with npm, uv and pipx, and VS Code, Cursor and Windsurf extensions, against [OSV.dev](https://osv.dev). |
| **Menu bar** | Shows what needs attention, which AI agents are running, and CPU, memory, disk and network. It measures only while it is open. |
| **Malware** | Checks programs, scripts and downloads against the malware rules Apple ships on every Mac (XProtect), with a small scanner built on [YARA](https://github.com/VirusTotal/yara). It only reports; you decide what goes to the Trash. |
| **Home** | Lists devices on your network, tests whether known Samsung, LG, Vizio, Roku and Amazon tracker addresses are open, and gives the exact steps to block them. |
| **Protect** | Turns on the Mac firewall and sets this Mac to AdGuard's free tracker-blocking DNS (only if you have no custom DNS). The firewall stops incoming connections, not outgoing ones. |
| **Logs** | Looks back through the Mac's own logs for what a scan can miss: which apps used the mic, camera or screen, what Apple's malware scanner reported, and what was installed. Needs an admin account; if it cannot look, it says so. |
| **Watch** | Daily at 9am, or all day (hourly, and when an app or startup item changes). Rechecks only what changed, notifies you, then exits. After a gap it looks back over the missed time, up to a week. |

## Does it work?

It has no list of names to look for. We ran it on four real Claude Desktop versions:

| Version | Hidden component | CyberScan |
|---|---|---|
| 19.9903.1 | not there yet | nothing flagged |
| 19.28495.1 | present | **flagged** |
| 20.3155.1 | present | **flagged** |
| 19.39161.8 | removed | nothing flagged |

## Shield

One button that turns on the Mac firewall, turns off optional data sharing in the AI tools you have (Claude Code, Codex, Gemini CLI, VS Code, Zed, Cline) and blocks the trackers found inside your apps. Each app then shows **Protected**, **Partly protected** or **Can't block**. Every part can be allowed again on its own.

It uses only the switches each maker documents. It cannot stop reporting that shares an address the app needs, and what you type to an AI still goes to the company that runs it. Turning off Claude Code's usage reports can also stop its Remote Control.

## What it cannot do

- **It cannot tell you what a locked file does**, or whether it ran. AI models and virus databases are often encrypted too, so a flag means "ask the maker", not "this is spyware".
- **The agent check reads settings, not behaviour.** It cannot see what an agent does while it works, or settings kept inside one project folder.
- **It can be evaded** by code that is not encrypted, is scrambled to look like ordinary data, or is downloaded later.
- **A firewall cannot separate hidden data from normal traffic** when both go to the same company. For that, close the app or block it fully.
- **It does not replace CrowdStrike, antivirus or updates.** The malware scan looks for what Apple's rules know, when you run it. It does not watch live behaviour all day.
- **The home check tests your network, not each device.** It cannot see what a TV sent, stop a device that uses its own DNS, or stop a company selling data it already has. Blocking needs a change on your router, which CyberScan explains but does not make.
- It cannot ask you before an app connects out. macOS only for now.

## Credits

[Symbolic Software](https://symbolic.software/blog/2026-12-29-umber-finch/) and [Umber-Finch-check](https://github.com/LayoutXML/Umber-Finch-check) for the public analysis. [YARA](https://github.com/VirusTotal/yara) by VirusTotal (BSD license). [AdGuard](https://adguard-dns.io/en/public-dns.html) for the free filtering DNS. [agentmute](https://github.com/maazmotala/agentmute) (MIT) for collecting the AI tool switches, which we checked against each maker's documentation. If you want a full network monitor, look at [Wiretap](https://github.com/aixisstudio/Wiretap); on Windows, [WinSight](https://github.com/ClementG91/winsight).

MIT license.
