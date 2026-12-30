"""Turn raw scan results into findings a person can act on: what it is, why it matters, what to do, which buttons."""
import hashlib
import os
import re

AREAS = (("apps", "Apps"), ("agents", "AI agents"), ("startup", "Startup items"), ("protection", "Protection"),
         ("packages", "Packages"), ("network", "Home network"), ("malware", "Malware"), ("logs", "Activity logs"))
LEVELS = ("fix", "review", "info")  # act now / decide / good to know
AI_APPS = ("com.anthropic.", "com.openai.", "com.todesktop.230313mzl4w4u92", "com.exafunction.windsurf", "com.google.antigravity",
           "com.microsoft.VSCode", "dev.zed.", "ai.opencode.", "com.block.goose")
AI_NAMES = ("claude", "codex", "chatgpt", "cursor", "windsurf", "antigravity", "devin", "opencode", "goose", "kiro", "zcode")


def own_teams():
    """Developer teams whose signing certificate is on this Mac: apps signed with them were built here."""
    global OWN
    if OWN is None:
        from .system import run
        OWN = set(re.findall(r'"(?:Developer ID Application|Apple Distribution|Apple Development): [^"]*\(([A-Z0-9]{10})\)"',
                             run("/usr/bin/security", "find-identity", "-v", "-p", "codesigning")[1]))
    return OWN


def signed_here(signer):
    team = re.search(r"\(([A-Z0-9]{10})\)$", signer or "")
    return bool(team) and team[1] in own_teams()


OWN = None


def make(area, level, title, what, todo, key, actions=(), evidence=(), members=(), target=None):
    ident = hashlib.sha256(("%s|%s" % (area, key)).encode()).hexdigest()[:12]
    return {"id": ident, "area": area, "level": level, "title": title, "what": what, "todo": todo, "evidence": list(evidence),
            "actions": list(actions), "members": list(members), "target": target or {}}


def is_ai(app):
    return app["id"].startswith(AI_APPS) or app["name"].lower().split(" ")[0] in AI_NAMES or not app["path"].endswith(".app")


def is_claude(app):
    return app["id"].startswith("com.anthropic.") or os.path.basename(app["path"]) == "claude"


def from_app(a):
    out, label = [], "%s %s" % (a["name"], a["version"])
    bundle = a["path"].endswith(".app")
    target = {"path": a["path"], "bundle_id": a["id"]}
    buttons = ["quit", "trash", "reveal", "ignore"] if bundle else ["reveal", "ignore"]
    if a.get("skipped"):
        return out
    if a["signer"].startswith("none that"):
        out.append(make("apps", "fix", "The maker of %s can't be confirmed" % a["name"],
                        "Apple did not issue its signature%s. Cracked or altered copies often look like this."
                        % a["signer"].replace("none that Apple recognises (it calls itself ", ", which says it is from ").rstrip(")"),
                        "If you did not build it yourself, move it to the Trash and download it again from the maker.",
                        "signer|%s|%s" % (a["path"], a["signer"]), buttons, [a["path"]], target=target))
    elif a["signer"].startswith("none"):
        out.append(make("apps", "review", "%s has no developer signature" % a["name"],
                        "Nobody has vouched for this app. That is normal for something you built yourself.",
                        "If you downloaded it, check that you trust where it came from.",
                        "unsigned|%s" % a["path"], buttons, [a["path"]], target=target))
    if a.get("fake_entries") and signed_here(a["signer"]):
        out.append(make("apps", "info", "%s is copy-protected and signed by you" % a["name"],
                        "It contains %d fake file entries that stop inspection tools, which is normal copy protection. "
                        "It is signed with your own developer certificate on this Mac. The rest of the app was still checked." % a["fake_entries"],
                        "Nothing to do.",
                        "fake|%s|%s" % (a["path"], a["version"]), ["reveal", "ignore"], ["Signed by: " + a["signer"]], target=target))
    elif a.get("fake_entries"):
        out.append(make("apps", "review", "%s is built to resist inspection" % a["name"],
                        "It contains %d fake file entries that break inspection tools. This is often copy protection. "
                        "The rest of the app was still checked." % a["fake_entries"],
                        "Keep it if you trust the maker. If not, quit it and ask them why.",
                        "fake|%s|%s" % (a["path"], a["version"]), buttons, ["Signed by: " + a["signer"]], target=target))
    if a["locked"]:
        used = [o for o in a["locked"] if o["opened_by"]]
        digest = hashlib.sha256("".join(sorted(o["sha256"] for o in a["locked"])).encode()).hexdigest()
        n = len(a["locked"])
        lines = ["%s, %s bytes: %s" % (o["file"], format(o["size"], ","), o["why"]) for o in (used + [o for o in a["locked"] if o not in used])[:8]]
        lines += ["and %d more" % (n - 8)] if n > 8 else []
        lines += ["Code in this app can read: " + ", ".join(a["capabilities"])] if a["capabilities"] else []
        out.append(make("apps", "review", "%s contains %s nobody can inspect" % (label, "a file" if n == 1 else "%d files" % n),
                        "The contents are encrypted, so no scanner can tell what they do. AI models, virus lists and paid content are "
                        "often encrypted too, so this is not proof of spying.",
                        "Ask the maker what it is. If you do not like the answer, quit the app or move it to the Trash.",
                        "locked|%s|%s" % (a["path"], digest), buttons, lines, target=target))
    if a["errors"] or not a["files"]:
        out.append(make("apps", "review", "%s could not be fully checked" % a["name"], "Some of it could not be read, so this app is not cleared.",
                        "Update or reinstall it, then sweep again.", "error|%s|%s" % (a["path"], a["version"]), ["reveal", "ignore"],
                        a["errors"][:3], target=target))
    return out


def from_trackers(apps):
    """One finding per company, across every app that carries its code."""
    from . import trackers
    out, groups, off = [], {}, trackers.blocked()
    for a in trackers.same_app(apps):
        for t in a.get("trackers") or []:
            groups.setdefault((t["kind"], t["company"]), []).append((a, t))
    usage = {}
    for (kind, company), rows in sorted(groups.items()):
        if kind == "usage":
            usage[company] = rows
            continue
        hosts = trackers.known_hosts([company])
        stopped = bool(hosts) and all(h in off for h in hosts)
        names = sorted({a["name"] for a, _ in rows})
        who = names[0] if len(names) == 1 else "%s and %d other app%s" % (names[0], len(names) - 1, "" if len(names) == 2 else "s")
        if kind == "device":
            title = "%s can fingerprint this Mac (%s)" % (who, company)
            what = ("It carries code that can recognise your Mac again from details like your screen, time zone and graphics. "
                    "Companies often use it against fraud. Finding the code does not show what was sent.")
        else:
            title = "%s can record what you do in it (%s)" % (who, company)
            what = "It carries code that can replay your clicks and typing inside that app. Finding the code does not show what was sent."
        if stopped:
            title = "%s is blocked on this Mac" % company
        out.append(make("apps", "info" if stopped else "fix" if hosts else "review", title, what,
                        "Blocked." if stopped else "Block it." if hosts else "It has no address of its own to block. Quit or remove the app to stop it.",
                        "tracker|%s|%s" % (company, ",".join(names)), ([] if stopped else ["block"] if hosts else ["quit", "trash"]) + ["ignore"],
                        ["%s: %s" % (a["name"], f) for a, t in rows for f in t["files"]][:8] + sorted({h for _, t in rows for h in t["hosts"]}),
                        target={"companies": [company], "path": rows[0][0]["path"], "bundle_id": rows[0][0]["id"]}))
    if usage:
        stopped = all(h in off for h in trackers.known_hosts(usage))
        names = sorted({a["name"] for rows in usage.values() for a, _ in rows})
        out.append(make("apps", "info", "Usage tracking is blocked in %d apps" % len(names) if stopped else "%d app%s can report how you use %s" % (
                            len(names), "" if len(names) == 1 else "s", "it" if len(names) == 1 else "them"),
                        "They carry code from %s." % ", ".join(sorted(usage)), "Blocked." if stopped else "Block it if you want.",
                        "usage|" + ",".join(names + sorted(usage)), ([] if stopped else ["block"]) + ["ignore"],
                        ["%s: %s" % (n, ", ".join(sorted(c for c, rows in usage.items() if any(a["name"] == n for a, _ in rows)))) for n in names][:14],
                        target={"companies": sorted(usage)}))
    return out


def from_agents(result):
    out = []
    groups = {}
    for f in result["findings"]:
        groups.setdefault((f["tool"], f["text"], f["level"], str(f.get("fix"))), []).append(f)
    for (tool, text, level, _), items in groups.items():
        f = items[0]
        todo = {"high": "Turn this off unless you set it up on purpose.", "unread": "Open the file and check that it is valid.",
                "note": "Nothing to do if you expected this."}[level]
        path = os.path.expanduser(f["file"])
        ran = re.findall(r"`([^`]*)`", text)
        said = re.sub(r":? ?`[^`]*`", "", text).split(". ")
        out.append(make("agents", {"high": "fix", "unread": "review", "note": "info"}[level], "%s %s" % (tool, said[0]),
                        ". ".join(said[1:]) or "Found in its settings or in files it loads.", todo,
                        "%s|%s|%s" % (tool, text, f["file"]), (["fix"] if f.get("fix") else []) + ["reveal", "ignore"],
                        ["Runs: " + r for r in ran] + [i["file"] for i in items[:6]] + (["and %d more" % (len(items) - 6)] if len(items) > 6 else []),
                        target={"path": path, "fix": f.get("fix")}))
    return out


def from_startup(items):
    groups, out = {}, []
    for s in items:
        if s["reasons"]:
            groups.setdefault((s["program"], "; ".join(s["reasons"])), []).append(s)
    for (program, why), group in groups.items():
        risky = "temporary" in why or "downloads" in why
        members = [{"id": hashlib.sha256(s["file"].encode()).hexdigest()[:12], "label": s["name"], "file": s["file"]} for s in group]
        name = group[0]["name"] if len(group) == 1 else "%d startup items" % len(group)
        verb = "starts" if len(group) == 1 else "start"
        out.append(make("startup", "fix" if risky else "review", "%s %s on its own and needs a look" % (name, verb)
                        if len(group) == 1 else "%s run the same unsigned program" % name,
                        "Reason: %s." % why, "Turn off anything you do not recognise. You can turn it back on later.",
                        "%s|%s|%s" % (program, why, ",".join(m["id"] for m in members)), ["ignore"], [program], members))
    unread = [s["name"] for s in items if s.get("unread")]
    if unread:
        out.append(make("startup", "info", "%d startup items could not be checked" % len(unread), "This account may not read them.",
                        "Nothing to do unless you do not recognise a name.", "unread|" + ",".join(unread), ["ignore"], unread[:8]))
    return out


def from_connections(rows):
    return [make("startup", "fix" if "temporary" in " ".join(c["reasons"]) else "review",
                 "%s is online and needs a look" % os.path.basename(c["program"]), "Reason: %s." % "; ".join(c["reasons"]),
                 "Find out what started it. Developer tools are often unsigned.", "online|" + c["program"], ["stop", "reveal", "ignore"],
                 [c["program"], "Talking to " + ", ".join(c["destinations"][:4])], target={"path": c["program"]})
            for c in rows if c["reasons"]]


def from_packages(result):
    out, groups = [], {}
    for h in result["hits"]:
        if h["worst"] == "MALICIOUS":
            out.append(make("packages", "fix", "%s %s is listed as malicious" % (h["name"], h["version"]),
                            "This version was reported as malware on OSV.dev.",
                            "Remove it, then change any passwords and keys this Mac had access to.",
                            "bad|%s|%s|%s" % (h["ecosystem"], h["name"], h["version"]), ["trash_folder", "reveal", "ignore"],
                            ["%s %s" % (i["id"], i["summary"]) for i in h["issues"][:8]] + [h["path"]], target={"path": h["path"]}))
        else:
            groups.setdefault(h["owner"], []).append(h)
    for name, hits in sorted(groups.items()):
        serious = any(h["worst"] in ("CRITICAL", "HIGH") for h in hits)
        own = len(hits) == 1 and hits[0]["name"].lower() == name.lower()
        fixed = next((i["fixed"] for i in hits[0]["issues"] if i["fixed"]), None) if own else None
        title = ("%s %s is out of date and has known security problems" % (name, hits[0]["version"]) if own else
                 "%s %s %d packages with known security problems" % (name, "include" if name == "npx downloads" else "brings in", len(hits)))
        todo = ("These are leftovers from npx. Run `npm cache npx rm` to clear them; npx downloads fresh copies." if name == "npx downloads" else
                "Update %s%s, or remove it if you no longer use it." % (name, " to %s or newer" % fixed if fixed else ""))
        rows = sorted(hits, key=lambda h: h["worst"] not in ("CRITICAL", "HIGH"))
        out.append(make("packages", "review" if serious else "info", title,
                        "Most of these only matter in certain setups. Updating is the simple fix.", todo,
                        "%s|%s" % (name, ",".join("%s@%s" % (h["name"], h["version"]) for h in hits)), ["update", "reveal", "ignore"],
                        ["%s %s: %d known, worst is %s" % (h["name"], h["version"], len(h["issues"]), h["worst"].lower()) for h in rows[:12]]
                        + [hits[0]["path"]], target={"path": hits[0]["path"], "owner": name}))
    out.append(make("packages", "info", "%d packages and extensions checked" % result["checked"],
                    "Checked by name and version against OSV.dev. Packages inside single projects are not included.", "Nothing to do.", "done"))
    return out


def from_guard(on):
    if on is not False:
        return []
    return [make("agents", "review", "Claude Code has no guard",
                 "Nothing on this Mac asks you before it reads a saved login, runs code straight from the internet, or deletes your home folder.",
                 "Turn on the guard. Claude Code will then stop and ask you before steps like these.", "guard", ["guard", "ignore"])]


def from_protection(rows, dns_ready):
    out = []
    for p in rows:
        if p["on"] or p["name"] == "Outgoing firewall":
            continue
        action = {"Incoming firewall": ["firewall"], "Disk encryption (FileVault)": ["filevault"], "App checks (Gatekeeper)": ["gatekeeper"]}.get(p["name"], [])
        out.append(make("protection", "fix", "%s is off" % p["name"], "Your Mac has this built in, but it is not switched on.",
                        "Turn it on." if action else "Fix: " + p["fix"], p["name"], action + ["ignore"]))
    if dns_ready:
        out.append(make("protection", "review", "Known trackers are not blocked on this Mac", "Apps here can reach known tracking addresses.",
                        "Block them with AdGuard's free lookup. AdGuard will then see the site names this Mac looks up.", "dns", ["dns", "ignore"]))
    return out


def from_logs(trail):
    out = []
    if trail["apple"] is None or trail["sensors"] is None:
        out.append(make("logs", "info", "Activity logs were not checked", "macOS only lets an admin account read them.",
                        "Sweep from an admin account to include them.", "unread", ["ignore"]))
    for a in trail["apple"] or []:
        out.append(make("logs", "fix", "Apple's malware scanner reported %s" % a["result"], "Reported by %s at %s." % (a["scanner"], a["when"]),
                        "Restart your Mac, install updates, then run the malware scan.", "%s|%s" % (a["scanner"], a["when"]), ["ignore"]))
    if trail.get("unfinished"):
        out.append(make("logs", "info", "Some of Apple's own malware checks were cut short", "macOS cancelled %d. They run again by themselves, and nothing was reported." % trail["unfinished"],
                        "Nothing to do.", "unfinished", ["ignore"]))
    if trail["sensors"]:
        lines = ["%s used the %s, last at %s" % (s["app"], s["used"], s["last"]) for s in trail["sensors"]]
        out.append(make("logs", "info", "%d recent uses of your mic, camera or screen" % len(lines), "From the last %d hours." % trail["hours"],
                        "Check that you recognise every app here.", "|".join(sorted("%s %s" % (s["app"], s["used"]) for s in trail["sensors"])),
                        ["ignore"], lines[:12]))
    return out


def from_network(result):
    if not result:
        return [make("network", "review", "No home network found", "This Mac is not on a private network right now.",
                     "Connect to your Wi-Fi and check again.", "none")]
    is_open = [t for t in result["trackers"] if t["now"] == "open"]
    unknown = [t for t in result["trackers"] if t["now"] == "unknown"]
    out = []
    if is_open:
        out.append(make("network", "review", "%d of %d known TV and Amazon trackers can be reached from this network" % (len(is_open), len(result["trackers"])),
                        "This shows what a TV or speaker here could reach, not what one sent.",
                        "Block them for the whole house. This copies the two addresses and opens your router's page. Paste them there as DNS "
                        "servers, save, then scan again to confirm.",
                        "open|" + result["network"]["router"], ["router", "ignore"], ["%s: %s" % (t["for"], t["address"]) for t in is_open],
                        target={"router": result["network"]["router"]}))
    if unknown:
        out.append(make("network", "info", "%d tracker addresses could not be checked" % len(unknown), "The lookup gave no useful answer.",
                        "Check again later.", "unknown", ["ignore"], [t["address"] for t in unknown]))
    out.append(make("network", "info", "%d devices are on this network" % len(result["devices"]), "Names come from the devices themselves.",
                    "If you do not recognise one, check it in your router's app.", "devices", [],
                    ["%s: %s" % (d["ip"], d["name"] or "did not say what it is") for d in result["devices"]]))
    return out


def from_malware(result):
    if not result["ok"]:
        return [make("malware", "review", "The malware scan did not finish", result["why"] or "Unknown error.", "Run it again.", "failed")]
    out = [make("malware", "fix", "%s matches known malware" % os.path.basename(path), "It matches Apple's malware rule %s. Rules can be wrong." % name,
                "Move it to the Trash. You can put it back if it turns out to be safe.", "%s|%s" % (path, name), ["trash_file", "reveal", "ignore"], [path],
                target={"path": path}) for path, name in result["infected"]]
    if result["blocked"]:
        names = [os.path.basename(p) or p for p in result["blocked"]]
        out.append(make("malware", "review", "%s could not be checked" % " and ".join(names), "macOS did not allow this app to look there.",
                        "Open System Settings > Privacy & Security > Files and Folders, allow it, then scan again.", "blocked|" + ",".join(names), ["access", "ignore"],
                        result["blocked"]))
    out.append(make("malware", "info", "%s programs, scripts and downloads checked" % format(result["files"], ","),
                    "%d could not be read or were too large." % result["unread"] if result["unread"] else "Checked with Apple's malware rules, version %s." % result["rules"],
                    "Nothing to do." if not result["infected"] else "See the matches above.", "done"))
    return out


def order(rows):
    return sorted(rows, key=lambda f: (LEVELS.index(f["level"]), [a for a, _ in AREAS].index(f["area"]), f["title"].lower()))
