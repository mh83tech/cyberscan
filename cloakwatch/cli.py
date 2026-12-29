"""cloakwatch: find hidden payloads in your apps, lock the Mac down, and keep watching."""
import argparse
import json
import os
import plistlib
import shutil
import subprocess
import sys
import time
from concurrent.futures import ProcessPoolExecutor

from . import __version__, detect, home, system

HOME = os.environ.get("CLOAKWATCH_HOME") or os.path.expanduser("~/.cloakwatch")
STATE = os.path.join(HOME, "state.json")
REPORT = os.path.join(HOME, "report.md")
LABEL = "dev.cloakwatch.watch"
AGENT = os.path.expanduser("~/Library/LaunchAgents/%s.plist" % LABEL)
SOCKETFILTER = "/usr/libexec/ApplicationFirewall/socketfilterfw"


def load_state():
    try:
        with open(STATE) as f:
            state = json.load(f)
    except (OSError, ValueError):
        return {"apps": {}, "alerts": []}
    if state.get("engine") != __version__:  # results from another version are not comparable
        state["apps"] = {}
    return state


def save(path, text):
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write(text)
    os.replace(tmp, path)


def fingerprint(app):
    """Cheap change check, so the watcher only rescans apps that were updated."""
    parts = [detect.app_info(app)["version"]]
    for rel in ("Contents/Info.plist", "Contents/Resources/app.asar", "Contents/_CodeSignature/CodeResources"):
        try:
            st = os.stat(os.path.join(app, rel))
            parts.append("%d:%d" % (st.st_size, st.st_mtime_ns))
        except OSError:
            parts.append("-")
    return "|".join(parts)


def scan_apps(paths, progress=True, workers=None):
    results = []
    with ProcessPoolExecutor(workers or max(1, min(4, (os.cpu_count() or 2) // 2))) as pool:
        for i, r in enumerate(pool.map(detect.scan_app, paths), 1):
            results.append(r)
            if progress:
                print("  [%d/%d] %s%s" % (i, len(paths), r["name"], "  <-- look at this" if r["locked"] else ""),
                      file=sys.stderr)
    return results


def grade(r):
    """bad = the app's own code names a locked file, or the archive is booby-trapped against inspection.
    unsure = locked file nobody names, no developer signature, or not fully readable."""
    if any(o["opened_by"] for o in r["locked"]) or r.get("fake_entries"):
        return "bad"
    if r["locked"] or r["errors"] or not r["files"] or r["signer"].startswith("none"):
        return "unsure"
    return "ok"


def build_report(apps, startup, conns, prot, expo, changes):
    bad = [a for a in apps if grade(a) == "bad"]
    unsure = [a for a in apps if grade(a) == "unsure"]
    odd_start = [s for s in startup if s["reasons"]]
    odd_conn = [c for c in conns if c["reasons"]]
    off = [p for p in prot if not p["on"]]
    out = ["# Cloakwatch report", "", time.strftime("%Y-%m-%d %H:%M"), "",
           "**%d apps checked: %d contain files you cannot inspect, %d unclear.** %d startup items and %d connected programs need a "
           "look. %d protections are off." % (len(apps), len(bad), len(unsure), len(odd_start), len(odd_conn), len(off)),
           ""]
    if bad or unsure:
        out += ["## Apps to look at", ""]
    for a in bad + unsure:
        out.append("### %s %s (%s)" % (a["name"], a["version"], "cannot be inspected" if a in bad else "unclear"))
        out.append("- Signed by: %s" % a["signer"])
        if a["signer"].startswith("none"):
            out.append("- **No developer signature.** Normal for something you built yourself. For an app you downloaded, "
                       "it can mean the copy was altered: delete it and reinstall from the maker.")
        if a.get("fake_entries"):
            out.append("- **Contains %d fake file entries** that break inspection tools. The rest was still checked."
                       % a["fake_entries"])
        for o in a["locked"][:10]:
            out.append("- `%s`, %s bytes: %s." % (o["file"], format(o["size"], ","), o["why"]))
            if o["opened_by"]:
                out.append("  - The app's own code refers to it in `%s`." % o["opened_by"][0])
        if len(a["locked"]) > 10:
            out.append("- And %d more locked files." % (len(a["locked"]) - 10))
        if a["locked"] and a["capabilities"]:
            out.append("- The app also contains code that can read: %s." % ", ".join(a["capabilities"]))
        for e in a["errors"]:
            out.append("- Could not finish checking: %s" % e)
        if not a["files"]:
            out.append("- No files could be read.")
        out.append("")
    if bad:
        out += ["A locked file is not proof of spying: AI models, virus databases and paid content are often encrypted. It means "
                "the maker shipped something you cannot inspect. Ask them what it is, and close the app if you do not "
                "like the answer.", ""]
    if changes:
        out += ["## What app updates changed", ""] + ["- %s" % c for c in changes] + [""]
    if odd_start:
        out += ["## Startup items to look at", ""]
        out += ["- **%s**: %s. `%s`" % (s["name"], "; ".join(s["reasons"]), s["file"]) for s in odd_start] + [""]
    unread = [s for s in startup if s.get("unread")]
    if unread:
        out += ["## Startup items that could not be checked", ""]
        out += ["- %s: %s" % (s["name"], s["unread"]) for s in unread] + [""]
    if odd_conn:
        out += ["## Connected programs to look at", ""]
        out += ["- `%s`: %s. Talking to %s" % (c["program"], "; ".join(c["reasons"]), ", ".join(c["destinations"][:3]))
                for c in odd_conn] + [""]
    out += ["## Protections", ""]
    out += ["- %s: %s" % (p["name"], "on" if p["on"] else "**OFF**. Fix: `%s`" % p["fix"]) for p in prot] + [""]
    out += ["## What any app can learn about this Mac without asking", ""]
    out += ["- %s: `%s`%s" % (e["what"], e["value"], " (can recognise this Mac again)" if e["identifies_you"] else "")
            for e in expo]
    out += ["", "IDs are masked, so this section is safe to share. macOS has no switch to hide most of these.", "",
            "## What this check cannot see", "",
            "- What a locked file does, or whether it ever ran or sent anything.",
            "- Payloads that are not encrypted, are scrambled to look like ordinary data, or are downloaded later.",
            "- Files over 64 MB past their first 64 MB, and short-lived connections.",
            "- A clean result is not a guarantee. This does not replace updates or antivirus."]
    return "\n".join(out) + "\n"


def describe_changes(old, new):
    d, name = detect.compare(old, new), "%s %s -> %s" % (new["name"], old.get("version"), new["version"])
    lines = ["**%s**: new locked file `%s`" % (name, o["file"]) for o in d["locked_new"]]
    lines += ["**%s**: locked file changed `%s`" % (name, o["file"]) for o in d["locked_changed"]]
    if d["capabilities_new"]:
        lines.append("%s: new code that can read %s" % (name, ", ".join(d["capabilities_new"])))
    if d["signer_changed"]:
        lines.append("**%s**: now signed by someone else (%s, was %s)" % (name, new["signer"], old.get("signer")))
    return lines


def cmd_scan(args):
    state = load_state()
    paths = [os.path.abspath(p) for p in args.app] if args.app else detect.find_apps()
    missing = [p for p in paths if not os.path.isdir(p)]
    if missing:
        print("Not an app: %s" % ", ".join(missing), file=sys.stderr)
        return 2
    print("Checking %d apps. Nothing is changed or uploaded." % len(paths), file=sys.stderr)
    apps, changes = scan_apps(paths), []
    for a in apps:
        old = state["apps"].get(a["path"])
        if old:
            changes += describe_changes(old, a)
        state["apps"][a["path"]] = dict(a, fingerprint=fingerprint(a["path"]))
    startup, conns = system.startup_items(), system.connections()
    prot, expo = system.protections(), system.exposure()
    report = build_report(apps, startup, conns, prot, expo, changes)
    save(STATE, json.dumps(dict(state, engine=__version__), indent=1))
    save(REPORT, report)
    if args.json:
        print(json.dumps({"apps": [dict(a, grade=grade(a)) for a in apps], "changes": changes, "startup": startup,
                          "connections": conns, "protections": prot, "exposure": expo}, indent=1))
    else:
        print(report)
        print("Saved to %s" % REPORT, file=sys.stderr)
    return 3 if any(grade(a) == "bad" for a in apps) else 0  # 1 is left for crashes


def notify(text):
    script = "on run argv\ndisplay notification (item 1 of argv) with title \"Cloakwatch\" sound name \"Basso\"\nend run"
    subprocess.run(["/usr/bin/osascript", "-e", script, text[:200]], capture_output=True)


def cmd_daily(args):
    """The 9am check: rescan only apps that changed since last time, one at a time to stay light."""
    state = load_state()
    first = not state["apps"]
    paths = detect.find_apps(args.app)
    changed = [p for p in paths if state["apps"].get(p, {}).get("fingerprint") != fingerprint(p)]
    alerts = []
    for a in scan_apps(changed, progress=False, workers=1) if changed else []:
        old = state["apps"].get(a["path"])
        if old:
            alerts += describe_changes(old, a)
        elif grade(a) == "bad" and not first:
            alerts.append("**%s %s**: new app with a hidden locked file" % (a["name"], a["version"]))
        state["apps"][a["path"]] = dict(a, fingerprint=fingerprint(a["path"]))
    known = state.get("startup")
    current = {s["file"]: s["reasons"] for s in system.startup_items()}
    if known is not None:
        alerts += ["New startup item: `%s`%s" % (f, " (%s)" % "; ".join(r) if r else "")
                   for f, r in current.items() if f not in known]
    state["startup"] = sorted(current)
    stamp = time.strftime("%Y-%m-%d %H:%M")
    state["alerts"] = (state.get("alerts", []) + [{"at": stamp, "text": t} for t in alerts])[-500:]
    state["last_tick"] = stamp
    save(STATE, json.dumps(dict(state, engine=__version__), indent=1))
    for text in alerts:
        print(text)
        if not args.quiet:
            notify(text.replace("*", "").replace("`", ""))
    if not alerts:
        print("%s %d apps, %d rescanned." % ("First run, starting point saved." if first else "Nothing new.", len(paths),
                                             len(changed)))
    return 3 if alerts else 0


def agent_plist():
    """The watcher runs from its own copy, so it survives a deleted download or temporary install."""
    root = os.path.join(HOME, "app")
    shutil.rmtree(root, ignore_errors=True)
    shutil.copytree(os.path.dirname(os.path.abspath(__file__)), os.path.join(root, "cloakwatch"),
                    ignore=shutil.ignore_patterns("__pycache__"))
    python = "/usr/bin/python3" if system.run("/usr/bin/python3", "-V")[0] == 0 else sys.executable
    return {"Label": LABEL, "ProgramArguments": [python, "-m", "cloakwatch", "daily"],
            "EnvironmentVariables": {"PYTHONPATH": root}, "RunAtLoad": True,
            "StartCalendarInterval": {"Hour": 9, "Minute": 0},
            "ProcessType": "Background", "LowPriorityIO": True, "Nice": 10,
            "StandardErrorPath": os.path.join(HOME, "watch.log")}


def ask(question, yes=False):
    if yes:
        return True
    if not sys.stdin.isatty():
        return False
    try:
        return input(question + " [y/N] ").strip().lower() in ("y", "yes")
    except (EOFError, KeyboardInterrupt):  # closed window or Ctrl-C means no
        print()
        return False


def watch_on():
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    os.makedirs(os.path.dirname(AGENT), exist_ok=True)
    with open(AGENT, "wb") as f:
        plistlib.dump(agent_plist(), f)
    domain = "gui/%d" % os.getuid()
    system.run("/bin/launchctl", "bootout", "%s/%s" % (domain, LABEL))
    code, out = system.run("/bin/launchctl", "bootstrap", domain, AGENT)
    print("Daily check is on: 9am, and when you log in. It exits when done." if code == 0 else "Could not start: " + out)
    return code


def watch_off():
    system.run("/bin/launchctl", "bootout", "gui/%d/%s" % (os.getuid(), LABEL))
    if os.path.exists(AGENT):
        os.remove(AGENT)
    print("Watcher removed.")
    return 0


def cmd_watch(args):
    if args.action == "on":
        return watch_on()
    if args.action == "off":
        return watch_off()
    state = load_state()
    print("Watcher: %s. Last check: %s." % ("on" if os.path.exists(AGENT) else "off", state.get("last_tick", "never")))
    for a in state.get("alerts", [])[-20:]:
        print("- %s %s" % (a["at"], a["text"]))
    return 0


TOOLS = {  # name: (Homebrew cask, what it does)
    "LuLu": ("lulu", "asks before an unknown app connects out"),
    "BlockBlock": ("blockblock", "warns when something adds itself to startup"),
    "OverSight": ("oversight", "warns when the mic or camera turns on"),
}


def installed(name):
    return any(os.path.isdir(d + "/%s.app" % name) for d in ("/Applications", os.path.expanduser("~/Applications")))


def plan(full):
    """Steps still needed on this Mac, as (key, description)."""
    steps = []
    if not os.path.exists(AGENT):
        steps.append(("watch", "Run a light check every day at 9am, then exit"))
    if "enabled" not in system.run(SOCKETFILTER, "--getglobalstate")[1]:
        steps.append(("firewall", "Turn on the Mac firewall for incoming connections (asks for your password)"))
    for name, (cask, what) in TOOLS.items():
        if installed(name) or (name == "LuLu" and system.outgoing_firewall()) or (name != "LuLu" and not full):
            continue
        steps.append((cask, "Install %s, free and open source: %s" % (name, what)))
    return steps


def do_step(key):
    if key == "watch":
        return watch_on() == 0
    if key == "firewall":
        return subprocess.run(["/usr/bin/sudo", SOCKETFILTER, "--setglobalstate", "on"]).returncode == 0
    if not shutil.which("brew"):
        print("   Homebrew is not installed. Download it from https://objective-see.org/tools.html")
        return False
    name = next(n for n, (cask, _) in TOOLS.items() if cask == key)
    if subprocess.run(["brew", "install", "--cask", key]).returncode:
        return False
    subprocess.run(["/usr/bin/open", "-a", name])
    print("   %s is open. It does nothing until you approve it in System Settings." % name)
    return True


def cmd_protect(args):
    others = system.other_security()
    if others:
        print("Already here: %s. Keep it. Cloakwatch does not replace it." % ", ".join(others))
    steps = plan(args.full)
    if not steps:
        print("Everything is already set up.")
        return 0
    print("This will:")
    for i, (_, text) in enumerate(steps, 1):
        print("  %d. %s" % (i, text))
    if not ask("Do all of this? You can reverse it with ./run undo", args.yes):
        print("Nothing changed.")
        return 0
    state, failed = load_state(), []
    for key, text in steps:
        if do_step(key):
            state["protect"] = sorted(set(state.get("protect", [])) | {key})
            save(STATE, json.dumps(dict(state, engine=__version__), indent=1))  # after each step, so undo always knows
        else:
            failed.append(text)
    for text in failed:
        print("NOT DONE: %s" % text)
    print("\nA firewall cannot separate hidden data from normal traffic when both go to the same company. "
          "For that, close the app or block it completely in LuLu.")
    return 1 if failed else 0


def cmd_home(args):
    print("Checking this network. This takes about 10 seconds and changes nothing.", file=sys.stderr)
    result = home.check()
    text = home.report(result)
    save(os.path.join(HOME, "home-report.md"), text)
    print(json.dumps(result, indent=1) if args.json else text)
    if not result:
        return 2
    return 3 if any(t["now"] == "open" for t in result["trackers"]) else 0


def cmd_start(args):
    """The one step for people: scan, show the report, then offer the lockdown behind a single question."""
    code = cmd_scan(argparse.Namespace(app=[], json=False))
    if code not in (0, 3):
        return code
    args.full = True  # one click means every layer
    result = cmd_protect(args)
    if ask("\nAlso check your home network for TV and Amazon trackers? Say no on work or public Wi-Fi.", args.yes):
        cmd_home(argparse.Namespace(json=False))
    return result


def cmd_undo(args):
    state = load_state()
    done = state.get("protect", [])
    if "watch" in done or os.path.exists(AGENT):
        watch_off()
    if "firewall" in done and ask("Turn the incoming firewall back off?", args.yes):
        subprocess.run(["/usr/bin/sudo", SOCKETFILTER, "--setglobalstate", "off"])
    for name, (cask, _) in TOOLS.items():
        if cask in done and ask("Uninstall %s?" % name, args.yes):
            subprocess.run(["brew", "uninstall", "--cask", cask])
    state["protect"] = []
    save(STATE, json.dumps(dict(state, engine=__version__), indent=1))
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="cloakwatch", description=__doc__)
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd")
    s = sub.add_parser("scan", help="check everything; changes nothing")
    s.add_argument("app", nargs="*", help="only these .app folders")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_scan)
    for name, fn, text in (("start", cmd_start, "scan, then lock down after one yes"),
                           ("protect", cmd_protect, "lock down after one yes")):
        s = sub.add_parser(name, help=text)
        s.add_argument("--full", action="store_true", help="also install BlockBlock and OverSight")
        s.add_argument("--yes", action="store_true", help="skip the question")
        s.set_defaults(fn=fn)
    s = sub.add_parser("watch", help="turn the 9am check on or off, or list recent alerts")
    s.add_argument("action", nargs="?", choices=["on", "off", "status"], default="status")
    s.set_defaults(fn=cmd_watch)
    s = sub.add_parser("undo", help="reverse what protect did")
    s.add_argument("--yes", action="store_true")
    s.set_defaults(fn=cmd_undo)
    s = sub.add_parser("home", help="check the home network for TV and smart speaker trackers")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_home)
    s = sub.add_parser("daily", help="quick check of what changed")
    s.add_argument("app", nargs="*")
    s.add_argument("--quiet", action="store_true")
    s.set_defaults(fn=cmd_daily)
    args = p.parse_args(argv)
    if sys.platform != "darwin":
        print("Cloakwatch supports macOS only.", file=sys.stderr)
        return 2
    if not args.cmd:
        args = p.parse_args(["scan"])
    return args.fn(args)
