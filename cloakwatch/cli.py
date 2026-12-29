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

from . import __version__, detect, system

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


def scan_apps(paths, progress=True):
    results = []
    with ProcessPoolExecutor(max(1, min(4, (os.cpu_count() or 2) // 2))) as pool:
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


def cmd_tick(args):
    """One pass of the watcher: rescan only apps that changed since last time."""
    state = load_state()
    paths = detect.find_apps(args.app)
    changed = [p for p in paths if state["apps"].get(p, {}).get("fingerprint") != fingerprint(p)]
    alerts = []
    for a in scan_apps(changed, progress=False) if changed else []:
        old = state["apps"].get(a["path"])
        if old:
            alerts += describe_changes(old, a)
        elif grade(a) == "bad":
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
    return 0


def agent_plist():
    """The watcher runs from its own copy, so it survives a deleted download or temporary install."""
    root = os.path.join(HOME, "app")
    shutil.rmtree(root, ignore_errors=True)
    shutil.copytree(os.path.dirname(os.path.abspath(__file__)), os.path.join(root, "cloakwatch"),
                    ignore=shutil.ignore_patterns("__pycache__"))
    python = "/usr/bin/python3" if system.run("/usr/bin/python3", "-V")[0] == 0 else sys.executable
    return {"Label": LABEL, "ProgramArguments": [python, "-m", "cloakwatch", "tick"],
            "EnvironmentVariables": {"PYTHONPATH": root}, "RunAtLoad": True, "StartInterval": 900,
            "WatchPaths": ["/Applications", os.path.expanduser("~/Library/LaunchAgents"), "/Library/LaunchAgents",
                           "/Library/LaunchDaemons"],
            "ProcessType": "Background", "LowPriorityIO": True, "Nice": 10,
            "StandardErrorPath": os.path.join(HOME, "watch.log")}


def ask(question, yes=False):
    if yes:
        return True
    if not sys.stdin.isatty():
        return False
    return input(question + " [y/N] ").strip().lower() in ("y", "yes")


def watch_on():
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    os.makedirs(os.path.dirname(AGENT), exist_ok=True)
    with open(AGENT, "wb") as f:
        plistlib.dump(agent_plist(), f)
    domain = "gui/%d" % os.getuid()
    system.run("/bin/launchctl", "bootout", "%s/%s" % (domain, LABEL))
    code, out = system.run("/bin/launchctl", "bootstrap", domain, AGENT)
    print("Watching. It checks every 15 minutes and whenever an app is added." if code == 0 else "Could not start: " + out)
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


def cmd_protect(args):
    print("Each step asks first. Undo everything with: ./run undo\n")
    state = load_state()
    done = state.setdefault("protect", [])
    if ask("1. Keep watching for hidden payloads after app updates?", args.yes) and watch_on() == 0:
        done.append("watch")
    if "enabled" not in system.run(SOCKETFILTER, "--getglobalstate")[1]:
        if ask("2. Turn on the Mac firewall for incoming connections? (asks for your password)", args.yes):
            if subprocess.run(["/usr/bin/sudo", SOCKETFILTER, "--setglobalstate", "on"]).returncode == 0:
                done.append("firewall")
    else:
        print("2. Incoming firewall is already on.")
    present = system.outgoing_firewall()
    if present:
        print("3. Outgoing firewall already installed: %s." % present)
    elif not shutil.which("brew"):
        print("3. Get LuLu, a free outgoing firewall: https://objective-see.org/products/lulu.html")
    elif ask("3. Install LuLu, a free open source firewall that asks before an app connects out?", args.yes):
        if subprocess.run(["brew", "install", "--cask", "lulu"]).returncode == 0:
            done.append("lulu")
            subprocess.run(["/usr/bin/open", "-a", "LuLu"])
            print("   LuLu is open. Approve it in System Settings; it blocks nothing until you do.")
    state["protect"] = sorted(set(done))
    save(STATE, json.dumps(dict(state, engine=__version__), indent=1))
    print("\nA firewall cannot separate hidden data from normal traffic when both go to the same company. "
          "For that, close the app or block it completely in LuLu.")
    return 0


def cmd_undo(args):
    state = load_state()
    done = state.get("protect", [])
    if "watch" in done or os.path.exists(AGENT):
        watch_off()
    if "firewall" in done and ask("Turn the incoming firewall back off?", args.yes):
        subprocess.run(["/usr/bin/sudo", SOCKETFILTER, "--setglobalstate", "off"])
    if "lulu" in done and ask("Uninstall LuLu?", args.yes):
        subprocess.run(["brew", "uninstall", "--cask", "lulu"])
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
    s = sub.add_parser("protect", help="lock down, asking before each step")
    s.add_argument("--yes", action="store_true", help="agree to every step")
    s.set_defaults(fn=cmd_protect)
    s = sub.add_parser("watch", help="background watcher")
    s.add_argument("action", nargs="?", choices=["on", "off", "status"], default="status")
    s.set_defaults(fn=cmd_watch)
    s = sub.add_parser("undo", help="reverse what protect did")
    s.add_argument("--yes", action="store_true")
    s.set_defaults(fn=cmd_undo)
    s = sub.add_parser("tick", help="one watcher pass (used by the watcher)")
    s.add_argument("app", nargs="*")
    s.add_argument("--quiet", action="store_true")
    s.set_defaults(fn=cmd_tick)
    args = p.parse_args(argv)
    if sys.platform != "darwin":
        print("Cloakwatch 0.1 supports macOS only.", file=sys.stderr)
        return 2
    if not args.cmd:
        args = p.parse_args(["scan"])
    return args.fn(args)
