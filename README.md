# Cloakwatch

**Find what your apps are hiding, lock your Mac down, and get told if it happens again.**

In December 2026, Claude Desktop shipped an encrypted component that collected details about people's computers. It was found because developers took the app apart by hand. Cloakwatch looks for that kind of hidden file in every app you have, and checks again each day for apps that changed.

Free and open source. Everything runs on your Mac. Cloakwatch itself never uploads anything.

![How Cloakwatch works](assets/how-it-works.gif)

## Use it

**One click:** double-click `Start Cloakwatch.command`. It scans, shows the report, then asks once before setting up every layer. macOS will ask you to approve each tool.

```
./run scan       # full check; changes nothing
./run home       # check your home network for TV, Roku and Amazon trackers; changes nothing
./run daily      # quick check of what changed since last time
./run protect    # daily check, Mac firewall and LuLu, after one yes (--full adds BlockBlock and OverSight)
./run undo       # reverse what protect did
```

Needs macOS and Python 3.9 or newer. There is nothing else to install.

**Using an AI agent?** Tell it: *"Read SKILL.md in this repo, run the scan, and explain what it finds. Then run the daily check every day at 9am."*

## What it does

| | |
|---|---|
| **Scan** | Opens every app and finds files that are encrypted and unlabelled, hidden inside images or fonts, or packed into code. Also lists odd startup items, unsigned programs that are online, and protections that are off. |
| **Show** | What any app can learn about your Mac without asking, with IDs masked. |
| **Home** | Lists devices on your network, tests whether known Samsung, LG, Vizio, Roku and Amazon tracker addresses are open, and gives the exact steps to block them. |
| **Protect** | Turns on the Mac firewall and installs [LuLu](https://objective-see.org/products/lulu.html), which asks before an unknown app connects out. Optional: [BlockBlock](https://objective-see.org/products/blockblock.html) for startup items and [OverSight](https://objective-see.org/products/oversight.html) for the mic and camera. |
| **Watch** | Once a day at 9am, rechecks only the apps that changed, sends a notification if something new is hidden, then exits. Cloakwatch does not stay running. |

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
- **It can be evaded** by code that is not encrypted, is scrambled to look like ordinary data, or is downloaded later.
- **A firewall cannot separate hidden data from normal traffic** when both go to the same company. For that, close the app or block it fully.
- **It does not replace CrowdStrike, antivirus or updates.** Those look for malware and malicious behaviour. Cloakwatch looks for files a trusted app does not let you inspect. On a work computer, ask IT before installing the extra tools.
- **The home check tests your network, not each device.** It cannot see what a TV sent, stop a device that uses its own DNS, or stop a company selling data it already has. Blocking needs a change on your router, which Cloakwatch explains but does not make.
- LuLu, BlockBlock and OverSight stay running in the background. macOS only for now.

## Credits

[Symbolic Software](https://symbolic.software/blog/2026-12-29-umber-finch/) and [Umber-Finch-check](https://github.com/LayoutXML/Umber-Finch-check) for the public analysis. [Objective-See](https://objective-see.org) for LuLu, BlockBlock and OverSight. [AdGuard](https://adguard-dns.io/en/public-dns.html) for the free filtering DNS. If you want a full network monitor, look at [Wiretap](https://github.com/aixisstudio/Wiretap); on Windows, [WinSight](https://github.com/ClementG91/winsight).

MIT license.
