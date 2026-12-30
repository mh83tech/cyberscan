"""One engine for the window, the command line and agents. The window sends one JSON request on stdin and reads JSON lines."""
import json
import os
import signal
import subprocess
import sys
import time
from concurrent.futures import ProcessPoolExecutor

from . import __version__, actions, agents, cli, detect, findings, home, logs, malware, packages, protect, report, system, tools, trackers

LAST = "last.json"
SCOPES = {"full": "Full sweep", "claude": "Claude check", "agents": "AI agent check"}


def path_of(name):
    return os.path.join(cli.HOME, name)


def read(name, default):
    try:
        with open(path_of(name)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write(name, data):
    cli.save(path_of(name), json.dumps(data, indent=1))


def scan(paths, tell, workers=None):
    """Scan apps, reusing earlier results for any that have not changed since."""
    state = cli.load_state()
    prints = {p: cli.fingerprint(p) for p in paths}
    done = {p: state["apps"][p] for p in paths if state["apps"].get(p, {}).get("fingerprint") == prints[p]}
    todo, changes = [p for p in paths if p not in done], []
    tell({"event": "progress", "done": len(done), "total": len(paths), "name": "Starting"})
    if todo:
        with ProcessPoolExecutor(workers or max(1, min(4, (os.cpu_count() or 2) // 2))) as pool:
            for result in pool.map(detect.scan_app, todo):
                old = state["apps"].get(result["path"])
                changes += cli.describe_changes(old, result) if old else []
                done[result["path"]] = dict(result, fingerprint=prints[result["path"]])
                tell({"event": "progress", "done": len(done), "total": len(paths), "name": result["name"]})
        fresh = cli.load_state()  # reload: something else may have saved while we scanned
        fresh["apps"].update({p: done[p] for p in todo})
        write("state.json", dict(fresh, engine=__version__))
    return [done[p] for p in paths], changes


def pack(scope, rows, apps, changes, areas, notes=()):
    ignored = set(cli.load_state().get("ignored", []))
    rows = findings.order(rows)
    for f in rows:
        f["ignored"] = f["id"] in ignored
    return {"scope": scope, "scope_name": SCOPES[scope], "at": time.strftime("%Y-%m-%d %H:%M"), "version": __version__,
            "areas": areas, "findings": rows, "changes": [c.replace("*", "").replace("`", "") for c in changes], "notes": list(notes),
            "checked": [{"name": a["name"], "version": a["version"], "signer": a["signer"],
                         "result": "Made by Apple" if a.get("skipped") else "Tracking code" if a.get("trackers") and cli.grade(a) == "ok" else {"ok": "Clear", "bad": "Review", "unsure": "Review"}[cli.grade(a)]}
                        for a in apps]}


def sweep(scope="full", tell=lambda e: None):
    if scope not in SCOPES:
        raise actions.Refused("Unknown sweep.")
    paths = detect.find_apps() + agents.programs()
    if scope != "full":
        wanted = findings.is_claude if scope == "claude" else findings.is_ai
        paths = [p for p in paths if wanted(detect.app_info(p))]
    apps, changes = scan(paths, tell)
    tell({"event": "stage", "name": "Checking AI agent settings"})
    agent = agents.check()
    notes = []
    if scope == "claude":
        agent["findings"] = [f for f in agent["findings"] if f["tool"].startswith("Claude")]
        for a in apps:
            clear = not a["locked"] and not a["errors"] and a["files"] and not any(t["kind"] != "usage" for t in a.get("trackers", []))
            notes.append("%s %s: %s" % (a["name"], a["version"], "no hidden files or device tracking found." if clear else "see the findings below."))
        if not any(a["path"].endswith(".app") for a in apps):
            notes.append("Claude Desktop is not installed on this Mac.")
        if not any(not a["path"].endswith(".app") for a in apps):
            notes.append("Claude Code was not found on this Mac.")
    rows = [f for a in apps for f in findings.from_app(a)] + findings.from_agents(agent) + findings.from_guard(actions.guard_state(cli.HOME)) + findings.from_trackers(apps)
    areas = ["apps", "agents"]
    if scope == "full":
        tell({"event": "stage", "name": "Checking startup items and connections"})
        rows += findings.from_startup(system.startup_items()) + findings.from_connections(system.connections())
        tell({"event": "stage", "name": "Checking protection"})
        rows += findings.from_protection(system.protections(), bool(tools.dns_services()))
        tell({"event": "stage", "name": "Reading activity logs"})
        rows += findings.from_logs(logs.check())
        areas += ["startup", "protection", "logs"]
        if malware.scanner():
            tell({"event": "stage", "name": "Checking for malware"})
            rows += malware_check(tell, stage=True)
            areas.append("malware")
        # Keep the last packages, network and malware results: they are run separately and would otherwise vanish.
        before = read(LAST, {})
        for area in ("packages", "network", "malware"):
            if area in before.get("areas", []) and area not in areas:
                areas.append(area)
                rows += [f for f in before["findings"] if f["area"] == area]
    result = pack(scope, rows, apps, changes, areas, notes)
    if scope == "full":
        result["exposure"] = system.exposure()
    return finish(result)


def finish(result):
    write(LAST, result)
    cli.save(cli.PAGE, report.render(result))
    return result


def add_area(area, rows):
    """Put a separately run check into the current result."""
    result = read(LAST, None) or pack("full", [], [], [], [])
    result["areas"] = [a for a in result["areas"] if a != area] + [area]
    ignored = set(cli.load_state().get("ignored", []))
    rows = [dict(f, ignored=f["id"] in ignored) for f in rows]
    result["findings"] = findings.order([f for f in result["findings"] if f["area"] != area] + rows)
    return finish(result)


def network(tell=lambda e: None):
    tell({"event": "stage", "name": "Checking your home network"})
    return add_area("network", findings.from_network(home.check()))


def packages_check(tell=lambda e: None):
    tell({"event": "stage", "name": "Checking your packages against OSV.dev"})
    try:
        found = packages.check()
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
        raise actions.Refused("OSV.dev could not be reached, so your packages were not checked. Try again.")
    return add_area("packages", findings.from_packages(found))


def glance():
    """What the menu bar shows. Light on purpose: one process list and saved results, no scanning."""
    result = read(LAST, None)
    live = [f for f in result["findings"] if not f["ignored"] and not f.get("done")] if result else []
    _, out = system.run("/bin/ps", "-axo", "pcpu=,comm=")
    rows = [line.strip().split(None, 1) for line in out.splitlines()]
    rows = [(float(r[0].replace(",", ".")), os.path.basename(r[1])) for r in rows if len(r) == 2]
    names = [name for _, name in rows]
    running = {agents.TOOLS[n]: names.count(n) for n in agents.TOOLS if n in names}
    busy = max(rows, default=(0, ""))
    return {"at": result and result["at"], "fix": sum(f["level"] == "fix" for f in live), "review": sum(f["level"] == "review" for f in live),
            "top": next((f["title"] for f in live if f["level"] != "info"), None), "agents": running, "busiest": {"name": busy[1], "cpu": round(busy[0])} if busy[0] >= 20 else None, "guard": guard_status(), "watch": cli.watch_mode()}


def guard_off():
    entry = next((h for h in read("history.json", [])[::-1] if h["undo"]["op"] == "guard_off" and not h["undone"]), None)
    if entry:
        return undo(entry["n"])
    actions.guard_off(cli.HOME)
    return {"text": "The guard is off."}


def check(path):
    try:
        found, count = agents.check_folder(path)
    except OSError as exc:
        raise actions.Refused("Not checked: %s" % exc)
    levels = {f["level"] for f in found}
    verdict = "risk" if "high" in levels else "unread" if "unread" in levels or not count else "clear"
    return {"name": os.path.basename(path.rstrip("/")), "files": count, "verdict": verdict,
            "found": [{"level": f["level"], "text": f["text"].replace("`", ""), "file": os.path.relpath(os.path.expanduser(f["file"]), path)} for f in found[:40]]}


def guard_status():
    try:
        with open(path_of("guard.jsonl")) as f:
            stops = [json.loads(line) for line in f.readlines()[-500:]]
    except (OSError, ValueError):
        stops = []
    return {"on": actions.guard_state(cli.HOME), "stops": stops[-20:][::-1], "today": sum(s["at"].startswith(time.strftime("%Y-%m-%d")) for s in stops)}


def malware_check(tell=lambda e: None, stage=False):
    def step(done, total):
        tell({"event": "stage", "name": "Checking for malware, %d of %d files" % (done, total)} if stage else
             {"event": "progress", "done": done, "total": total, "name": "files checked"})
    return findings.from_malware(malware.scan(cli.HOME, malware.places(), step))


def malware_only(tell=lambda e: None):
    tell({"event": "stage", "name": "Finding programs and downloads"})
    return add_area("malware", malware_check(tell))


def choices():
    return read("protect.json", {})


def protection():
    return protect.plan([a for p, a in cli.load_state()["apps"].items() if os.path.exists(p)], choices(), firewall=protect.firewall_on())


def settle(result):
    """Make saved findings agree with what is really blocked or switched off now."""
    off, safe = trackers.blocked(), {a["name"] for a in protection()["apps"] for p in a["parts"] if p["id"].startswith("setting:") and p["state"] == "protected"} | ({"Mac firewall"} if protect.firewall_on() else set())
    for f in result["findings"]:
        companies = f["target"].get("companies")
        if companies and trackers.known_hosts(companies):
            stopped = all(h in off for h in trackers.known_hosts(companies))
        elif f["title"] == "Incoming firewall is off":
            stopped = "Mac firewall" in safe
        elif " can send usage data to " in f["title"]:
            stopped = f["title"].split(" can send usage data")[0] in safe
        else:
            continue
        if stopped:
            f.setdefault("done", "Taken care of by Shield.")
        else:
            f.pop("done", None)


def protect_me(only=None):
    """Everything still open, or one item the person picked."""
    shown = protection()
    if not shown["scanned"]:
        raise actions.Refused("Scan this Mac first, so it knows which apps to protect.")
    known = {p["id"] for a in shown["apps"] for p in a["parts"] if p["fixable"] and p["state"] in ("open", "allowed")}
    ids = [only] if only in known else [] if only else protect.open_ids(shown)
    saved = choices()
    done, problems = protect.apply(ids, cli.HOME) if ids else ([], [])
    if ids and not done:
        raise actions.Refused(" ".join(problems) or "Nothing was changed.")
    history = read("history.json", [])
    for d in done:
        history.append({"n": max([h["n"] for h in history] or [0]) + 1, "at": time.strftime("%Y-%m-%d %H:%M"), "text": d["text"], "undo": d["undo"], "undone": False})
    write("history.json", history)
    write("protect.json", {"on": True, "allowed": [i for i in saved.get("allowed", []) if i not in {d["id"] for d in done}]})
    write("protect.json", dict(choices(), open=protect.open_ids(protection())))
    result = read(LAST, {"findings": []})
    settle(result)
    if result.get("areas"):
        finish(result)
    n = len(done)
    return {"text": " ".join((["%d thing%s protected." % (n, "" if n == 1 else "s")] if n else ["Everything that can be protected already is."] if not problems else []) + problems),
            "problems": len(problems), "done": summary({d["id"] for d in done}, problems)}


def summary(ids, problems):
    """What changed, in numbers, and which open apps need a restart to notice."""
    changed = [a for a in protection()["apps"] if any(p["id"] in ids for p in a["parts"])]
    _, out = system.run("/bin/ps", "-axo", "comm=")
    busy = [a["name"] for a in changed if any(p + "/" in out for p in a["paths"]) and any(actions.main_running(p) for p in a["paths"] if p + "/" in out)]
    return {"trackers": sum(i.startswith("tracker:") for i in ids), "firewall": "mac:firewall" in ids, "problems": problems, "restart": busy,
            "tools": [t["name"] for t in protect.TOOLS if "setting:" + t["id"] in ids]}


def restart(name):
    """Close one app normally and open it again. It can still ask to save."""
    paths = next((a["paths"] for a in protection()["apps"] if a["name"] == name), [])
    path = next((p for p in paths if actions.main_running(p)), None)
    if not path:
        raise actions.Refused("%s isn't open right now." % name)
    actions.quit_app({"path": path})
    if system.run("/usr/bin/open", path)[0]:
        raise actions.Refused("%s closed but did not open again. Open it yourself." % name)
    return {"text": "Restarted %s." % name}


def allow(ident):
    """Undo one part of Shield, and remember not to turn it on again."""
    hosts = set(trackers.known_hosts([ident.split(":", 1)[1]])) if ident.startswith("tracker:") else set()
    entry = next((h for h in read("history.json", [])[::-1] if not h["undone"] and (
        h["undo"].get("protect") == ident or ident == "mac:firewall" and h["undo"]["op"] == "firewall_off" or h["undo"]["op"] == "unblock" and hosts & set(h["undo"]["hosts"]))), None)
    if not entry:
        raise actions.Refused("This was already set before Shield, so there is nothing here to undo.")
    return undo(entry["n"])


def open_page(ident):
    if ident not in protect.PAGES:
        raise actions.Refused("Unknown page.")
    system.run("/usr/bin/open", protect.PAGES[ident][2])
    return {"text": "Opened in your browser."}


def act(ident, action, member=None):
    result = read(LAST, {"findings": []})
    finding = next((f for f in result["findings"] if f["id"] == ident), None)
    if not finding:
        raise actions.Refused("That item is no longer listed. Sweep again.")
    if action == "ignore":
        state = cli.load_state()
        state["ignored"] = sorted(set(state.get("ignored", [])) | {ident})
        write("state.json", dict(state, engine=__version__))
        text, undo = "Ignoring: %s" % finding["title"], {"op": "unignore", "id": ident}
        finding["ignored"] = True
    else:
        text, undo = actions.perform(finding, action, member, cli.HOME)
    if undo:
        history = read("history.json", [])
        history.append({"n": max([h["n"] for h in history] or [0]) + 1, "at": time.strftime("%Y-%m-%d %H:%M"), "text": text,
                        "undo": undo, "undone": False})
        write("history.json", history)
    if action not in ("ignore", "reveal", "quit", "router", "filevault", "gatekeeper", "access"):
        if member:
            for m in finding["members"]:
                if m["id"] == member:
                    m["done"] = text
        if not member or all(m.get("done") for m in finding["members"]):
            finding["done"] = text
    finish(result)
    return {"text": text, "undo": bool(undo), "result": result}


def undo(number):
    history = read("history.json", [])
    entry = next((h for h in history if h["n"] == number), None)
    if not entry or entry["undone"]:
        raise actions.Refused("That was already undone.")
    result = read(LAST, {"findings": []})
    if entry["undo"]["op"] == "unignore":
        state = cli.load_state()
        state["ignored"] = [i for i in state.get("ignored", []) if i != entry["undo"]["id"]]
        write("state.json", dict(state, engine=__version__))
        for f in result["findings"]:
            f["ignored"] = f["ignored"] and f["id"] != entry["undo"]["id"]
        text = "It will show up again."
    else:
        text = actions.reverse(entry["undo"])
    for f in result["findings"]:
        if f.get("done") == entry["text"] or any(m.get("done") == entry["text"] for m in f["members"]):
            f.pop("done", None)
        for m in f["members"]:
            if m.get("done") == entry["text"]:
                del m["done"]
    entry["undone"] = True
    write("history.json", history)
    freed = [entry["undo"]["protect"]] if entry["undo"].get("protect") else ["mac:firewall"] if entry["undo"]["op"] == "firewall_off" else [
        "tracker:" + c for c, hosts in trackers.ADDRESSES.items() if entry["undo"]["op"] == "unblock" and set(hosts) & set(entry["undo"]["hosts"])]
    if freed:
        write("protect.json", dict(choices(), allowed=sorted(set(choices().get("allowed", [])) | set(freed))))
        settle(result)
    if result.get("areas"):
        finish(result)
    return {"text": text, "result": result if result.get("areas") else None}


def status():
    state = cli.load_state()
    return {"version": __version__, "result": read(LAST, None), "watch": cli.watch_mode(), "last_check": state.get("last_tick"),
            "alerts": state.get("alerts", [])[-20:][::-1],
            "history": [{k: h[k] for k in ("n", "at", "text", "undone")} for h in read("history.json", [])[::-1][:50]],
            "guard": guard_status(), "others": system.other_security(), "protect": protection()}


def watch(mode):
    code = cli.watch_off() if mode == "off" else cli.watch_on(mode if mode == "allday" else "daily")
    if code:
        raise actions.Refused("macOS did not start the routine. Check System Settings > General > Login Items.")
    return {"watch": cli.watch_mode()}


def open_report():
    if not os.path.exists(cli.PAGE):
        raise actions.Refused("Run a sweep first.")
    system.run("/usr/bin/open", cli.PAGE)
    return {"text": cli.PAGE}


def serve():
    """Answer one request from the window. Anything a helper prints goes to stderr, so replies stay clean."""
    out = os.fdopen(os.dup(1), "w")
    os.dup2(2, 1)

    def tell(event):
        out.write(json.dumps(event) + "\n")
        out.flush()
    try:
        os.setsid()  # own group, so Stop also ends the scan helpers
    except OSError:
        pass
    signal.signal(signal.SIGTERM, lambda *_: os.killpg(0, signal.SIGKILL))
    try:
        request = json.load(sys.stdin)
        args = request.get("args") or {}
        reply = {
            "status": status, "glance": glance, "protect": lambda: protect_me(args.get("only")), "allow": lambda: allow(str(args["id"])),
            "page": lambda: open_page(str(args["id"])), "restart": lambda: restart(str(args["name"])), "report": open_report,
            "packages": lambda: packages_check(tell),
            "sweep": lambda: sweep(args.get("scope", "full"), tell),
            "network": lambda: network(tell), "malware": lambda: malware_only(tell),
            "act": lambda: act(str(args["id"]), str(args["action"]), args.get("member")),
            "undo": lambda: undo(int(args["n"])), "guard_off": guard_off, "check": lambda: check(str(args["path"])), "watch": lambda: watch(str(args["mode"])),
        }[request["cmd"]]()
        tell({"event": "result", "data": reply})
        return 0
    except actions.Refused as exc:
        tell({"event": "error", "text": str(exc)})
        return 2
    except Exception as exc:  # the window must never be left waiting
        tell({"event": "error", "text": "Something went wrong (%s). Nothing else was changed." % type(exc).__name__})
        raise
