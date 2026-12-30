"""cloakwatch: check your apps, AI agents and home network, lock the Mac down, and keep watching."""
import argparse
import json
import os
import plistlib
import shutil
import subprocess
import sys
import time
from concurrent.futures import ProcessPoolExecutor

from . import __version__, agents, detect, home, logs, system, tools

NAME = os.environ.get("CLOAKWATCH_NAME", "CyberScan")
HOME = os.environ.get("CLOAKWATCH_HOME") or os.path.expanduser("~/.cloakwatch")
STATE = os.path.join(HOME, "state.json")
REPORT = os.path.join(HOME, "report.md")
PAGE = os.path.join(HOME, "report.html")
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
    if not app.endswith(".app"):
        st = os.stat(detect.program_root(app))
        return "%s|%d:%d" % (parts[0], st.st_size, st.st_mtime_ns)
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
    if r.get("skipped"):
        return "ok"
    if any(o["opened_by"] for o in r["locked"]) or r.get("fake_entries"):
        return "bad"
    if r["locked"] or r["errors"] or not r["files"] or r["signer"].startswith("none"):
        return "unsure"
    return "ok"


def build_report(apps, startup, conns, prot, expo, changes, agent=None, trail=None):
    bad = [a for a in apps if grade(a) == "bad"]
    unsure = [a for a in apps if grade(a) == "unsure"]
    odd_start = [s for s in startup if s["reasons"]]
    odd_conn = [c for c in conns if c["reasons"]]
    off = [p for p in prot if not p["on"]]
    out = ["# %s report" % NAME, "", time.strftime("%Y-%m-%d %H:%M"), "",
           "**%d apps checked: %d contain files you cannot inspect, %d unclear.** %d startup items and %d connected programs need a "
           "look. %d protections are off." % (len(apps), len(bad), len(unsure), len(odd_start), len(odd_conn), len(off)),
           ""]
    out += agents.report(agent) if agent else []
    out += logs.report(trail) if trail else []
    if bad or unsure:
        out += ["## Apps to look at", ""]
    for a in bad + unsure:
        out.append("### %s %s (%s)" % (a["name"], a["version"], "cannot be inspected" if a in bad else "unclear"))
        out.append("- Signed by: %s" % a["signer"])
        if a["signer"].startswith("none that"):
            out.append("- **The maker cannot be confirmed.** Apple did not issue this signature. Cracked or altered copies often look "
                       "like this. Unless you built it yourself, delete it and reinstall from the maker.")
        elif a["signer"].startswith("none"):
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
        groups = {}
        for s in odd_start:
            groups.setdefault((s["program"], "; ".join(s["reasons"])), []).append(s)
        for (program, why), items in groups.items():
            if len(items) == 1:
                out.append("- **%s**: %s. `%s`" % (items[0]["name"], why, items[0]["file"]))
            else:
                names = ", ".join(s["name"] for s in items[:4]) + (" and %d more" % (len(items) - 4) if len(items) > 4 else "")
                out.append("- **%d items run `%s`**: %s. %s" % (len(items), program, why, names))
        out.append("")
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
            "- Inside apps made by Apple. Their signature was checked, but they were not opened: %s."
            % (", ".join(a["name"] for a in apps if a.get("skipped")) or "none here"),
            "- What an AI agent does while it works, or settings kept inside a single project folder.",
            "- A clean result is not a guarantee. This does not replace updates or antivirus."]
    return "\n".join(out) + "\n"


def describe_changes(old, new):
    had = {t["company"] for t in old.get("trackers", [])}
    added = [t["company"] for t in new.get("trackers", []) if t["company"] not in had and t["kind"] != "usage"] if "trackers" in old else []
    return file_changes(old, new) + ["**%s %s**: this update added device tracking code (%s)" % (new["name"], new["version"], c) for c in added]


def file_changes(old, new):
    d, name = detect.compare(old, new), "%s %s -> %s" % (new["name"], old.get("version"), new["version"])
    lines = ["**%s**: new locked file `%s`" % (name, o["file"]) for o in d["locked_new"]]
    lines += ["**%s**: locked file changed `%s`" % (name, o["file"]) for o in d["locked_changed"]]
    if d["capabilities_new"]:
        lines.append("%s: new code that can read %s" % (name, ", ".join(d["capabilities_new"])))
    if d["signer_changed"]:
        lines.append("**%s**: now signed by someone else (%s, was %s)" % (name, new["signer"], old.get("signer")))
    return lines


def cmd_scan(args):
    if not args.app:
        return cmd_sweep(argparse.Namespace(scope="full", json=args.json, open=False))
    state = load_state()
    paths = [os.path.abspath(p) for p in args.app] if args.app else detect.find_apps() + agents.programs()
    missing = [p for p in paths if not os.path.exists(p)]
    if missing:
        print("Not an app: %s" % ", ".join(missing), file=sys.stderr)
        return 2
    print("Checking %d apps and tools. Nothing is changed or uploaded." % len(paths), file=sys.stderr)
    apps, changes = scan_apps(paths), []
    for a in apps:
        old = state["apps"].get(a["path"])
        if old:
            changes += describe_changes(old, a)
        state["apps"][a["path"]] = dict(a, fingerprint=fingerprint(a["path"]))
    startup, conns = system.startup_items(), system.connections()
    prot, expo = system.protections(), system.exposure()
    agent = None if args.app else agents.check()
    trail = None if args.app else logs.check()
    report = build_report(apps, startup, conns, prot, expo, changes, agent, trail)
    save(STATE, json.dumps(dict(state, engine=__version__), indent=1))
    save(REPORT, report)
    if args.json:
        print(json.dumps({"apps": [dict(a, grade=grade(a)) for a in apps], "changes": changes, "startup": startup,
                          "connections": conns, "protections": prot, "exposure": expo, "agents": agent, "logs": trail}, indent=1))
    else:
        print(report)
        print("Saved to %s" % REPORT, file=sys.stderr)
    return 3 if any(grade(a) == "bad" for a in apps) else 0  # 1 is left for crashes


def notify(text):
    script = "on run argv\ndisplay notification (item 1 of argv) with title (item 2 of argv) sound name \"Basso\"\nend run"
    subprocess.run(["/usr/bin/osascript", "-e", script, text[:200], NAME], capture_output=True)


def cmd_daily(args):
    """The 9am check: rescan only apps that changed since last time, one at a time to stay light."""
    state = load_state()
    first = not state["apps"]
    now = time.time()
    gap = now - state.get("last_run", now)
    paths = detect.find_apps(args.app) + agents.programs()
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
    risky = {"%s %s (%s)" % (f["tool"], f["text"], f["file"]) for f in agents.check()["findings"] if f["level"] == "high"}
    if state.get("agent_risks") is not None:
        alerts += ["New AI agent risk: %s" % r for r in sorted(risky - set(state["agent_risks"]))]
    state["agent_risks"] = sorted(risky)
    if now - state.get("last_logs", 0) > 20 * 3600:  # logs once a day; after a gap, look back over all of it, up to a week
        trail = logs.check(min(168, max(24, int(gap // 3600) + 1)))
        known_sensors = state.get("sensors")
        seen = {"%s used the %s" % (s["app"], s["used"]) for s in trail["sensors"] or []}
        if known_sensors is not None:
            alerts += ["First time seen: %s" % s for s in sorted(seen - set(known_sensors))]
        if trail["sensors"] is not None:
            state["sensors"] = sorted(seen | set(known_sensors or []))
        alerts += ["Apple's malware scanner reported %s (%s)" % (a["result"], a["scanner"]) for a in trail["apple"] or []]
        state["last_logs"] = now
        state["logs_readable"] = trail["sensors"] is not None and trail["apple"] is not None
    try:
        with open(os.path.join(HOME, "protect.json")) as f:
            mine = json.load(f)
    except (OSError, ValueError):
        mine = {}
    if mine.get("on"):
        from . import protect
        shown = protect.plan([state["apps"][p] for p in paths if p in state["apps"]], mine, firewall=protect.firewall_on())
        alerts += protect.news(shown, mine.get("open", []))
        save(os.path.join(HOME, "protect.json"), json.dumps(dict(mine, open=protect.open_ids(shown)), indent=1))
    state["last_run"] = now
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


def schedule(mode):
    """daily: 9am and at login. allday: also when an app or startup item changes, and every hour. Exits after each check."""
    if mode != "allday":
        return {"StartCalendarInterval": {"Hour": 9, "Minute": 0}}
    return {"StartInterval": 3600, "ThrottleInterval": 60,
            "WatchPaths": ["/Applications", os.path.expanduser("~/Library/LaunchAgents"), "/Library/LaunchAgents",
                           "/Library/LaunchDaemons"]}


def agent_plist(mode="daily"):
    """The watcher runs from its own copy, so it survives a deleted download or temporary install."""
    from . import actions
    root = actions.install_copy(HOME)
    python = "/usr/bin/python3" if system.run("/usr/bin/python3", "-V")[0] == 0 else sys.executable
    return {"Label": LABEL, "ProgramArguments": [python, "-m", "cloakwatch", "daily"],
            "EnvironmentVariables": {"PYTHONPATH": root}, "RunAtLoad": True,
            **schedule(mode),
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


def watch_on(mode="daily"):
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    os.makedirs(os.path.dirname(AGENT), exist_ok=True)
    with open(AGENT, "wb") as f:
        plistlib.dump(agent_plist(mode), f)
    domain = "gui/%d" % os.getuid()
    system.run("/bin/launchctl", "bootout", "%s/%s" % (domain, LABEL))
    code, out = system.run("/bin/launchctl", "bootstrap", domain, AGENT)
    when = ("every hour, and whenever an app or startup item changes" if mode == "allday" else "every day at 9am, and when you log in")
    print("Watching: %s. It exits after each check." % when if code == 0 else "Could not start: " + out)
    return code


def watch_off():
    system.run("/bin/launchctl", "bootout", "gui/%d/%s" % (os.getuid(), LABEL))
    if os.path.exists(AGENT):
        os.remove(AGENT)
    print("Watcher removed.")
    return 0


def watch_mode():
    if not os.path.exists(AGENT):
        return "off"
    with open(AGENT, "rb") as f:
        return "allday" if "StartInterval" in plistlib.load(f) else "daily"


def cmd_watch(args):
    if args.action in ("on", "daily", "allday"):
        return watch_on("allday" if args.action == "allday" else "daily")
    if args.action == "off":
        return watch_off()
    state = load_state()
    mode = {"off": "off", "allday": "all day", "daily": "daily at 9am"}[watch_mode()]
    print("Watcher: %s. Last check: %s." % (mode, state.get("last_tick", "never")))
    limit = {"all day": 3, "daily at 9am": 26}.get(mode)
    if limit and time.time() - state.get("last_run", 0) > limit * 3600:
        print("MISSED: no check has finished in over %d hours. Was the Mac off or asleep? See %s" % (limit, os.path.join(HOME, "watch.log")))
    if state.get("logs_readable") is False:
        print("The Mac's logs could not be read, so mic, camera and Apple malware history are NOT covered. This needs an admin account.")
    for a in state.get("alerts", [])[-20:]:
        print("- %s %s" % (a["at"], a["text"]))
    return 0


def plan():
    """Steps still needed on this Mac, as (key, description)."""
    steps = []
    if not os.path.exists(AGENT):
        steps.append(("watch", "Run a light check every day at 9am, then exit"))
    if "enabled" not in system.run(SOCKETFILTER, "--getglobalstate")[1]:
        steps.append(("firewall", "Turn on the Mac firewall for incoming connections (asks for your password)"))
    if tools.dns_services():
        steps.append(("dns", "Block known trackers and bad sites on this Mac with AdGuard's free DNS (AdGuard will see the site "
                             "names this Mac looks up)"))
    return steps


def do_step(key):
    if key == "watch":
        return watch_on() == 0
    if key == "firewall":
        return subprocess.run(["/usr/bin/sudo", SOCKETFILTER, "--setglobalstate", "on"]).returncode == 0
    if key == "dns":
        changed = tools.dns_on()
        state = load_state()
        state["dns_services"] = sorted(set(state.get("dns_services", [])) | set(changed))
        save(STATE, json.dumps(dict(state, engine=__version__), indent=1))
        return bool(changed)
    return False


def cmd_protect(args):
    others = system.other_security()
    if others:
        print("Already here: %s. Keep it. %s does not replace it." % (", ".join(others), NAME))
    steps = plan()
    if not steps:
        print("Everything is already set up.")
        return 0
    print("This will:")
    for i, (_, text) in enumerate(steps, 1):
        print("  %d. %s" % (i, text))
    if not ask("Do all of this? You can reverse it with ./run undo", args.yes):
        print("Nothing changed.")
        return 0
    failed = []
    for key, text in steps:
        if do_step(key):
            state = load_state()
            state["protect"] = sorted(set(state.get("protect", [])) | {key})
            save(STATE, json.dumps(dict(state, engine=__version__), indent=1))  # after each step, so undo always knows
        else:
            failed.append(text)
    for text in failed:
        print("NOT DONE: %s" % text)
    print("\nThe Mac firewall stops incoming connections only. To stop an app sending data out, quit it or move it to the Trash.")
    return 1 if failed else 0


def cmd_shield(args):
    """Read-only. The person presses the button in the window, never the agent."""
    from . import api, protect
    shown = api.protection()
    if not shown["scanned"]:
        print("Run ./run sweep first, so it knows which apps to look at.")
        return 1
    todo = protect.open_ids(shown)
    if args.json:
        print(json.dumps(shown, indent=1))
    else:
        words = {"open": "Not protected", "partly": "Partly protected", "cant": "Can't block", "allowed": "Allowed by you", "protected": "Protected"}
        for a in shown["apps"]:
            print("- %s: %s (%s)" % (a["name"], words[a["verdict"]], "; ".join(p["text"] for p in a["parts"])))
        print("\n%d left to turn off or block. Only the person can do that, with the Shield button in the app." % len(todo))
    if args.open and system.run("/usr/bin/open", "cloakwatch://shield")[0]:
        print("The app is not installed, so its window could not be opened.")
        return 1
    return 3 if todo else 0


def cmd_agents(args):
    result = agents.check()
    print(json.dumps(result, indent=1) if args.json else "\n".join(agents.report(result)))
    return 3 if any(f["level"] == "high" for f in result["findings"]) else 0


def cmd_logs(args):
    print("Reading this Mac's logs. Nothing is changed or uploaded.", file=sys.stderr)
    result = logs.check(max(1, min(168, args.hours)))
    print(json.dumps(result, indent=1) if args.json else "\n".join(logs.report(result)))
    return 3 if result["apple"] else 2 if result["apple"] is None or result["sensors"] is None else 0


def cmd_malware(args):
    from . import malware
    if not malware.scanner():
        print("Build the scanner first: sh packaging/build_scanner.sh bin/scan", file=sys.stderr)
        return 2
    print("Checking with the malware rules Apple ships on this Mac. Nothing is changed or uploaded.", file=sys.stderr)
    targets = [os.path.abspath(p) for p in args.path] or ([os.path.expanduser("~")] if args.full else []) + malware.places()
    result = malware.scan(HOME, targets)
    for path, name in result["infected"]:
        print("MATCH %s: %s" % (name, path))
    if not result["ok"]:
        print("NOT FINISHED: %s" % result["why"])
        return 2
    for path in result["blocked"]:
        print("NOT CHECKED: macOS did not allow access to %s" % path)
    print("%d files checked, %d matched, %d could not be read or were too large." % (result["files"], len(result["infected"]), result["unread"]))
    return 3 if result["infected"] else 2 if result["blocked"] else 0


def cmd_home(args):
    print("Checking this network. This takes about 10 seconds and changes nothing.", file=sys.stderr)
    result = home.check()
    text = home.report(result)
    save(os.path.join(HOME, "home-report.md"), text)
    print(json.dumps(result, indent=1) if args.json else text)
    if not result:
        return 2
    return 3 if any(t["now"] == "open" for t in result["trackers"]) else 0


def as_text(result):
    """The same findings as the window and web report, for a terminal or an agent."""
    from . import report
    live = [f for f in result["findings"] if not f["ignored"] and not f.get("done")]
    out = ["# %s: %s" % (result["scope_name"], report.headline(result)), "", "%s, %d apps and tools checked." % (
        result["at"], len(result["checked"])), ""] + ["- %s" % n for n in result["notes"]]
    for level, title in report.LABEL.items():
        rows = [f for f in live if f["level"] == level]
        if rows:
            out += ["", "## %s" % title, ""]
        for f in rows:
            can = [x for x in f["actions"] if x not in ("reveal", "ignore")] + (["startup_off"] if f["members"] else [])
            out.append("- [%s] %s. %s To do: %s%s" % (f["id"], f["title"], f["what"], f["todo"], " Can do: %s." % ", ".join(can) if can else ""))
            out += ["    - [%s] %s" % (m["id"], m["label"]) for m in f["members"][:40]]
    return "\n".join(out + [""] + ["Changed in an update: %s" % c.replace("*", "").replace("`", "") for c in result["changes"]])


def cmd_sweep(args):
    from . import api

    def tell(e):
        print("  [%d/%d] %s" % (e["done"], e["total"], e["name"]) if "total" in e else "  " + e["name"], file=sys.stderr)
    print("Checking. Nothing is changed or uploaded.", file=sys.stderr)
    result = api.sweep(args.scope, tell)
    text = as_text(result)
    save(REPORT, text)
    print(json.dumps(result, indent=1) if args.json else text)
    print("Report: %s" % PAGE, file=sys.stderr)
    if args.open:
        api.open_report()
    return 3 if any(f["level"] != "info" and not f["ignored"] and not f.get("done") for f in result["findings"]) else 0


def cmd_agent(args):
    from . import brief
    print("Checking. Nothing is changed or uploaded.", file=sys.stderr)
    data = brief.build(args.scope)
    print(json.dumps(data, indent=1) if args.json else brief.as_text(data))
    return 3 if data["fishy"] else 0


def cmd_check(args):
    """Look inside a skill, plugin or add-on folder before it is installed."""
    try:
        found, count = agents.check_folder(args.path)
    except OSError as exc:
        print("Not checked: %s" % exc, file=sys.stderr)
        return 2
    high = [f for f in found if f["level"] == "high"]
    if args.json:
        print(json.dumps({"files": count, "findings": found}, indent=1))
    else:
        print("%s: %d files read, nothing was run." % ("DO NOT INSTALL YET" if high else "Not fully checked" if any(f["level"] == "unread" for f in found)
                                                      else "No known warning signs" if count else "Nothing readable here", count))
        for f in found:
            print("- [%s] %s: %s" % ({"high": "RISK", "unread": "UNREAD", "note": "note"}[f["level"]], f["file"], f["text"]))
        print("This finds common tricks, not every one. Only install from someone you trust.")
    return 3 if high else 2 if not count or any(f["level"] == "unread" for f in found) else 0


def cmd_packages(args):
    from . import api
    print("Sending package names and versions to OSV.dev. Nothing else leaves this Mac.", file=sys.stderr)
    result = api.packages_check()
    rows = [f for f in result["findings"] if f["area"] == "packages" and not f["ignored"]]
    print(json.dumps(rows, indent=1) if args.json else "\n".join("- %s. %s To do: %s" % (f["title"], f["what"], f["todo"]) for f in rows))
    return 3 if any(f["level"] != "info" for f in rows) else 0


def cmd_act(args):
    from . import actions, api
    found = next((f for f in api.read(api.LAST, {"findings": []})["findings"] if f["id"] == args.id), None)
    if not found:
        print("No such item. Run a sweep first.")
        return 2
    if not ask("%s: %s?" % (args.action.replace("_", " "), found["title"]), args.yes):
        print("Nothing changed.")
        return 0
    try:
        done = api.act(args.id, args.action, args.member)
    except actions.Refused as exc:
        print("NOT DONE: %s" % exc)
        return 2
    print(done["text"] + (" Undo: ./run undo %d" % max(h["n"] for h in api.read("history.json", [])) if done["undo"] else ""))
    return 0


def cmd_api(args):
    from . import api
    return api.serve()


def cmd_undo(args):
    from . import actions, api
    if args.n:
        try:
            print(api.undo(args.n)["text"])
            return 0
        except actions.Refused as exc:
            print("NOT UNDONE: %s" % exc)
            return 2
    for h in api.read("history.json", []):
        if not h["undone"]:
            print("To reverse \"%s\": ./run undo %d" % (h["text"], h["n"]))
    state = load_state()
    done = state.get("protect", [])
    if "watch" in done or os.path.exists(AGENT):
        watch_off()
    if "firewall" in done and ask("Turn the incoming firewall back off?", args.yes):
        subprocess.run(["/usr/bin/sudo", SOCKETFILTER, "--setglobalstate", "off"])
    for name, (cask, _) in TOOLS.items():
        if cask in done:
            print("To remove %s: %s" % (name, REMOVE[name]))
    left = tools.dns_off(state.get("dns_services", [])) if "dns" in done else []
    for name in left:
        print("NOT UNDONE: DNS on %s. Clear it in System Settings > Network." % name)
    state["dns_services"], state["protect"] = left, ["dns"] if left else []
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
    s = sub.add_parser("sweep", help="check everything, only AI agents, or only Claude; makes a web report")
    s.add_argument("scope", nargs="?", choices=["full", "agents", "claude"], default="full")
    s.add_argument("--json", action="store_true")
    s.add_argument("--open", action="store_true", help="open the report in your browser")
    s.set_defaults(fn=cmd_sweep)
    s = sub.add_parser("agent", help="one command for an AI agent: what is running, what is fishy, what can be removed")
    s.add_argument("scope", nargs="?", choices=["full", "agents", "claude"], default="full")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_agent)
    s = sub.add_parser("check", help="look inside a skill, plugin or add-on folder before you install it; runs nothing")
    s.add_argument("path")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_check)
    s = sub.add_parser("packages", help="check installed packages and editor extensions against OSV.dev's list of known problems")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_packages)
    s = sub.add_parser("act", help="do one thing to one item from the last sweep, after a yes")
    s.add_argument("id")
    s.add_argument("action")
    s.add_argument("--member", help="which startup item")
    s.add_argument("--yes", action="store_true")
    s.set_defaults(fn=cmd_act)
    s = sub.add_parser("api", help="used by the app window")
    s.set_defaults(fn=cmd_api)
    s = sub.add_parser("protect", help="lock down after one yes")
    s.add_argument("--yes", action="store_true", help="skip the question")
    s.set_defaults(fn=cmd_protect)
    s = sub.add_parser("shield", help="show which apps can still track you; --open shows the button; changes nothing")
    s.add_argument("--json", action="store_true")
    s.add_argument("--open", action="store_true", help="open the app at Shield")
    s.set_defaults(fn=cmd_shield)
    s = sub.add_parser("watch", help="daily (9am), allday (hourly and on changes), off, or status with recent alerts")
    s.add_argument("action", nargs="?", choices=["on", "daily", "allday", "off", "status"], default="status")
    s.set_defaults(fn=cmd_watch)
    s = sub.add_parser("undo", help="reverse what protect did, or one numbered change")
    s.add_argument("n", nargs="?", type=int)
    s.add_argument("--yes", action="store_true")
    s.set_defaults(fn=cmd_undo)
    s = sub.add_parser("home", help="check the home network for TV and smart speaker trackers")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_home)
    s = sub.add_parser("agents", help="check AI coding agents: permissions, hooks, add-ons, skills")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_agents)
    s = sub.add_parser("logs", help="look back for mic, camera, malware and install history (admin account)")
    s.add_argument("--hours", type=int, default=24)
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_logs)
    s = sub.add_parser("malware", help="scan with the malware rules Apple ships on this Mac; reports only")
    s.add_argument("path", nargs="*")
    s.add_argument("--full", action="store_true", help="scan your whole home folder")
    s.set_defaults(fn=cmd_malware)
    s = sub.add_parser("daily", help="quick check of what changed")
    s.add_argument("app", nargs="*")
    s.add_argument("--quiet", action="store_true")
    s.set_defaults(fn=cmd_daily)
    args = p.parse_args(argv)
    if sys.platform != "darwin":
        print("%s supports macOS only." % NAME, file=sys.stderr)
        return 2
    if not args.cmd:
        args = p.parse_args(["scan"])
    return args.fn(args)
