# Cloakwatch

**Find what your apps are hiding, lock your Mac down, and get told if it happens again.**

In December 2026, Claude Desktop shipped an encrypted component that collected details about people's computers. It was found because developers took the app apart by hand. Cloakwatch does that check for every app you have, and repeats it whenever one updates.

Free and open source. Everything runs on your Mac. Cloakwatch itself never uploads anything.

## Use it

```
./run scan       # check everything; changes nothing
./run protect    # lock down, asking before each step
./run undo       # reverse what protect did
```

Needs macOS and Python 3.9 or newer. There is nothing else to install.

**Using an AI agent?** Tell it: *"Read SKILL.md in this repo, run the scan, and explain what it finds."*

## What it does

| | |
|---|---|
| **Scan** | Opens every app and finds files that are encrypted and unlabelled, hidden inside images or fonts, or packed into code. Also lists odd startup items, unsigned programs that are online, and protections that are off. |
| **Show** | What any app can learn about your Mac without asking, with IDs masked. |
| **Protect** | Turns on the Mac firewall and installs [LuLu](https://objective-see.org/products/lulu.html), which asks before an app connects out. |
| **Watch** | Rechecks every app after it updates and sends a notification if a new locked file or startup item appears. |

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
- It does not replace updates or antivirus. macOS only for now.

## Credits

[Symbolic Software](https://symbolic.software/blog/2026-12-29-umber-finch/) and [Umber-Finch-check](https://github.com/LayoutXML/Umber-Finch-check) for the public analysis. [Objective-See](https://objective-see.org) for LuLu. If you want a full network monitor, look at [Wiretap](https://github.com/aixisstudio/Wiretap); on Windows, [WinSight](https://github.com/ClementG91/winsight).

MIT license.
