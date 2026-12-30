# Cloakwatch

**One security check for your Mac, your AI agents and your home network.**

In December 2026, Claude Desktop shipped an encrypted component that collected details about people's computers. It was found because developers took the app apart by hand. Cloakwatch looks for that kind of hidden file in every app you have, and checks again each day for apps that changed.

Free and open source. The checks run on your Mac and Cloakwatch never uploads your files or results. The packages check sends package names and versions to OSV.dev when you ask for it. The home check looks up tracker addresses. It downloads tools only after you say yes.

![How Cloakwatch works](assets/how-it-works.gif)

## Use it

**One click:** open the app and press **Sweep**. **Check Claude** and **Check AI agents** are quicker checks. Every finding says what it is, what to do, and has buttons: quit an app, move it to the Trash, turn off a startup item, fix an agent setting, or ignore it. Each change asks first, and History can undo most of them.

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
./run malware    # scan for known malware with ClamAV; reports only
./run home       # check your home network for TV, Roku and Amazon trackers; changes nothing
./run daily      # quick check of what changed since last time
./run protect    # daily check, Mac firewall, tracker-blocking DNS and LuLu, after one yes (--full adds BlockBlock and OverSight)
./run watch daily   # check every day at 9am
./run watch allday  # check every hour and whenever an app or startup item changes
./run watch         # is it on, did it miss a check, recent alerts
./run undo       # reverse what protect did
```

Needs macOS and Python 3.9 or newer (part of Apple's free command line tools).

**Using an AI agent?** Tell it: *"Read SKILL.md in this repo, run the scan, and explain what it finds. Then run the daily check every day at 9am."*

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
| **Malware** | Runs [ClamAV](https://www.clamav.net), a free open source scanner, when you ask. It never deletes anything. |
| **Home** | Lists devices on your network, tests whether known Samsung, LG, Vizio, Roku and Amazon tracker addresses are open, and gives the exact steps to block them. |
| **Protect** | Turns on the Mac firewall, sets this Mac to AdGuard's free tracker-blocking DNS (only if you have no custom DNS), and installs [LuLu](https://objective-see.org/products/lulu.html), which asks before an unknown app connects out. Optional: [BlockBlock](https://objective-see.org/products/blockblock.html) for startup items and [OverSight](https://objective-see.org/products/oversight.html) for the mic and camera. |
| **Logs** | Looks back through the Mac's own logs for what a scan can miss: which apps used the mic, camera or screen, what Apple's malware scanner reported, and what was installed. Needs an admin account; if it cannot look, it says so. |
| **Watch** | Daily at 9am, or all day (hourly, and when an app or startup item changes). Rechecks only what changed, notifies you, then exits. After a gap it looks back over the missed time, up to a week. |

## Does it work?

It has no list of names to look for. We ran it on four real Claude Desktop versions:

| Version | Hidden component | Cloakwatch |
|---|---|---|
| 19.9903.1 | not there yet | nothing flagged |
| 19.28495.1 | present | **flagged** |
| 20.3155.1 | present | **flagged** |
| 19.39161.8 | removed | nothing flagged |

## What it cannot do

- **It cannot tell you what a locked file does**, or whether it ran. AI models and virus databases are often encrypted too, so a flag means "ask the maker", not "this is spyware".
- **The agent check reads settings, not behaviour.** It cannot see what an agent does while it works, or settings kept inside one project folder.
- **It can be evaded** by code that is not encrypted, is scrambled to look like ordinary data, or is downloaded later.
- **A firewall cannot separate hidden data from normal traffic** when both go to the same company. For that, close the app or block it fully.
- **It does not replace CrowdStrike, antivirus or updates.** ClamAV finds known malware when you run it. It does not watch live behaviour all day like CrowdStrike does. On a work computer, ask IT before installing the extra tools.
- **The home check tests your network, not each device.** It cannot see what a TV sent, stop a device that uses its own DNS, or stop a company selling data it already has. Blocking needs a change on your router, which Cloakwatch explains but does not make.
- LuLu, BlockBlock and OverSight stay running in the background. macOS only for now.

## Credits

[Symbolic Software](https://symbolic.software/blog/2026-12-29-umber-finch/) and [Umber-Finch-check](https://github.com/LayoutXML/Umber-Finch-check) for the public analysis. [ClamAV](https://www.clamav.net) by Cisco Talos. [Objective-See](https://objective-see.org) for LuLu, BlockBlock and OverSight. [AdGuard](https://adguard-dns.io/en/public-dns.html) for the free filtering DNS. If you want a full network monitor, look at [Wiretap](https://github.com/aixisstudio/Wiretap); on Windows, [WinSight](https://github.com/ClementG91/winsight).

MIT license.
