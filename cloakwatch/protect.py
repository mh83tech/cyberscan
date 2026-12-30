"""Shield: switch off optional data sharing in AI tools, block the trackers found in apps, turn on the Mac firewall. All of it can be undone.

Each switch below is the one its maker documents. What cannot be switched off or blocked is said, not hidden."""
import copy
import hashlib
import json
import os
import re
import shlex
import socket
import time

from . import agents, trackers

SUPPORT = "Library/Application Support/"
# files: where the switch lives. here: exists only when the tool is installed. docs: where the maker documents it.
TOOLS = (
    {"id": "claude-code", "name": "Claude Code", "file": ".claude/settings.json", "here": ".claude",
     "set": ((("env", "DISABLE_TELEMETRY"), "1"), (("env", "DISABLE_ERROR_REPORTING"), "1")), "off": "Usage and error reports",
     "cost": "Claude Code's Remote Control may stop working", "docs": "https://code.claude.com/docs/en/data-usage"},
    {"id": "codex", "name": "Codex", "file": ".codex/config.toml", "here": ".codex", "set": "analytics", "off": "Usage reports",
     "docs": "https://developers.openai.com/codex/config-advanced"},
    {"id": "gemini", "name": "Gemini CLI", "file": ".gemini/settings.json", "here": ".gemini/settings.json",
     "set": ((("privacy", "usageStatisticsEnabled"), False),), "off": "Usage reports", "docs": "https://geminicli.com/docs/reference/configuration"},
    {"id": "vscode", "name": "VS Code", "file": SUPPORT + "Code/User/settings.json", "here": SUPPORT + "Code/User", "bundle": "com.microsoft.VSCode",
     "set": ((("telemetry.telemetryLevel",), "off"),), "off": "Usage, error and crash reports", "limit": "Extensions can have their own reporting.",
     "cost": "VS Code may get some new features later", "docs": "https://code.visualstudio.com/docs/configure/telemetry"},
    {"id": "zed", "name": "Zed", "file": ".config/zed/settings.json", "here": ".config/zed", "bundle": "dev.zed.Zed",
     "set": ((("telemetry", "diagnostics"), False), (("telemetry", "metrics"), False)), "off": "Usage and crash reports", "docs": "https://zed.dev/docs/telemetry"},
    {"id": "cline", "name": "Cline", "file": ".cline/data/settings/global-settings.json", "here": ".cline/data", "set": ((("telemetryOptOut",), True),),
     "off": "Usage and error reports", "docs": "https://docs.cline.bot/more-info/telemetry"},
)
# Apps whose own reporting has no switch we can use, matched by bundle id.
LIMITS = (("com.anthropic.claudefordesktop", "Claude's own reports can't be blocked here. The off switch is only offered to company-managed Macs."),
          ("com.todesktop.230313mzl4w4u92", "Cursor documents no off switch for its own reports."))
PAGES = {"claude": ("Claude", "Choose whether your chats train Claude", "https://claude.ai/settings/data-privacy-controls"),
         "chatgpt": ("ChatGPT and Codex", "Choose whether your chats train OpenAI's models", "https://chatgpt.com/#settings/DataControls")}
STRING = r'"(?:\\.|[^"\\])*"'


class Unclear(Exception):
    """The file is not laid out in a way that is safe to edit."""


def plain(text):
    """Settings files often hold comments and spare commas. Blank them out, keeping every position the same."""
    text = re.sub(STRING + r"|//[^\n]*|/\*.*?\*/", lambda m: m[0] if m[0][0] == '"' else re.sub(r"[^\n]", " ", m[0]), text, flags=re.S)
    return re.sub(STRING + r"|,(?=\s*[}\]])", lambda m: " " if m[0] == "," else m[0], text, flags=re.S)


def parse(text):
    try:
        data = json.loads(plain(text)) if text.strip() else {}
    except ValueError:
        raise Unclear()
    if not isinstance(data, dict):
        raise Unclear()
    return data


def get(data, keys):
    for key in keys:
        data = data.get(key) if isinstance(data, dict) else None
    return data


def put(data, keys, value):
    data = copy.deepcopy(data)
    node = data
    for key in keys[:-1]:
        node = node.setdefault(key, {})
        if not isinstance(node, dict):
            raise Unclear()
    if value is None:
        node.pop(keys[-1], None)
    else:
        node[keys[-1]] = value
    return data


def place(text, key):
    """Start and end of a top-level value in a file with comments."""
    clean, depth = plain(text), 0
    for m in re.finditer(STRING + r"|[{}\[\]]", clean, re.S):
        if m[0] in "{[":
            depth += 1
        elif m[0] in "}]":
            depth -= 1
        elif depth == 1 and json.loads(m[0]) == key:
            colon = re.compile(r"\s*:\s*").match(clean, m.end())
            if colon:
                return colon.end(), json.JSONDecoder().raw_decode(clean, colon.end())[1]
    raise Unclear()


def set_json(text, keys, value):
    data = parse(text)
    wanted = put(data, keys, value)
    try:
        json.loads(text or "{}")
        indent = re.search(r"\n([ \t]+)\S", text)
        new = json.dumps(wanted, indent=indent[1] if indent else 2, ensure_ascii=False) + "\n"
    except ValueError:  # has comments: change only the one spot, so they stay
        if value is None:
            raise Unclear()
        if keys[0] not in data:
            at = plain(text).index("{") + 1
            new = "%s\n  %s: %s%s%s" % (text[:at], json.dumps(keys[0]), json.dumps(wanted[keys[0]]), "," if data else "", text[at:])
        elif len(keys) == 1:
            start, end = place(text, keys[0])
            new = text[:start] + json.dumps(value) + text[end:]
        else:
            raise Unclear()
    if parse(new) != wanted:
        raise Unclear()
    return new


def set_toml(text, value):
    """[analytics] enabled in Codex's settings, leaving every other line alone."""
    lines, section, header = text.splitlines(True), "", None
    for i, line in enumerate(lines):
        head = re.match(r"\s*\[+\s*([^\]]+?)\s*\]", line)
        if head:
            section = head[1]
            header = i if section == "analytics" else header
        elif re.match(r"\s*analytics\s*=", line) and not section:
            raise Unclear()
        elif (section, line.split("=")[0].strip()) in (("analytics", "enabled"), ("", "analytics.enabled")):
            lines[i] = "%s= %s\n" % (line.split("=")[0], value)
            return "".join(lines)
    if header is not None:
        lines[header] = lines[header].rstrip("\n") + "\nenabled = %s\n" % value
        return "".join(lines)
    return (text.rstrip("\n") + "\n\n" if text.strip() else "") + "[analytics]\nenabled = %s\n" % value


def read_text(path):
    """None when the file does not exist yet."""
    try:
        with open(path, "rb") as f:
            return f.read().decode("utf-8")
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError):
        raise Unclear()


def sharing_off(tool, home):
    path = os.path.join(home, tool["file"])
    text = read_text(path)
    if text is None:
        return False
    if tool["set"] == "analytics":
        seen = {(section, key): value.split("#")[0].strip() for section, key, value in agents.toml_lines(path)}
        return "false" in (seen.get(("analytics", "enabled")), seen.get(("", "analytics.enabled")))
    data = parse(text)
    return all(get(data, keys) == value or (value == "1" and str(get(data, keys)).lower() in ("1", "true")) for keys, value in tool["set"])


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def turn_off(tool, folder, home):
    """Switch sharing off in one tool. Returns how to undo it."""
    from .actions import write_same_mode
    path = os.path.join(home, tool["file"])
    old = read_text(path)
    new = old or ""
    if tool["set"] == "analytics":
        new = set_toml(new, "false")
    else:
        for keys, value in tool["set"]:
            new = set_json(new, keys, value)
    undo = {"op": "setting", "tool": tool["id"], "path": path, "after": digest(new), "backup": None}
    if old is None:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    else:
        undo["backup"] = os.path.join(folder, "backups", "%d-%s" % (time.time_ns(), os.path.basename(path)))
        os.makedirs(os.path.dirname(undo["backup"]), mode=0o700, exist_ok=True)
        with os.fdopen(os.open(undo["backup"], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(old.encode())
    write_same_mode(path, new.encode())
    if not sharing_off(tool, home):
        raise Unclear()
    return undo


def restore(undo):
    """Put the old switch back. If the file changed since, only our own lines are touched."""
    from .actions import Refused, write_same_mode
    tool = next(t for t in TOOLS if t["id"] == undo["tool"])
    try:
        now = read_text(undo["path"])
        before = read_text(undo["backup"]) if undo["backup"] else None
        if now is None:
            raise Unclear()
        if digest(now) == undo["after"]:
            if before is None:
                os.remove(undo["path"])  # we made this file and nobody has touched it
                return "%s is back to its own settings." % tool["name"]
            new = before
        elif tool["set"] == "analytics":
            new = set_toml(now, "true")
        else:
            new, old = now, parse(before or "")
            for keys, _ in tool["set"]:
                new = set_json(new, keys, get(old, keys))
    except Unclear:
        raise Refused("%s's settings file has changed since, so it was left alone.%s" % (
            tool["name"], " The old copy is at %s" % undo["backup"] if undo["backup"] else ""))
    write_same_mode(undo["path"], new.encode())
    return "%s is back to its own settings." % tool["name"]


def firewall_on():
    from . import actions, system
    return "enabled" in system.run(actions.FIREWALL, "--getglobalstate")[1]


def plan(apps, choices, home=None, firewall=None):
    """What is protected right now, read from the real files. choices holds what the person allowed."""
    home, off, allowed = home or os.path.expanduser("~"), trackers.blocked(), set(choices.get("allowed", []))
    rows, costs, places = {}, [], {}

    def part(name, ident, text, state, fixable=True):
        if state == "open" and ident in allowed:
            state = "allowed"
        rows.setdefault(name, []).append({"id": ident, "text": text, "state": state, "fixable": fixable})

    if firewall is not None:
        part("This Mac", "mac:firewall", "Firewall for incoming connections", "protected" if firewall else "open")
    names = {t["bundle"]: t["name"] for t in TOOLS if t.get("bundle")}
    for tool in TOOLS:
        if not os.path.exists(os.path.join(home, tool["here"])):
            continue
        try:
            state = "protected" if sharing_off(tool, home) else "open"
            part(tool["name"], "setting:" + tool["id"], tool["off"], state)
            if state == "open" and tool.get("cost"):
                costs.append(tool["cost"])
        except (Unclear, OSError):
            part(tool["name"], "setting:" + tool["id"], "Its settings file could not be read, so nothing was changed.", "cant", False)
        if tool.get("limit"):
            part(tool["name"], "", tool["limit"], "cant", False)
    for a in trackers.same_app(apps):
        name = names.get(a.get("id"), a["name"])
        places[name] = {"copies": a["copies"], "paths": [p for p in a["paths"] if p.endswith(".app")]}
        for t in a.get("trackers") or []:
            hosts = trackers.known_hosts([t["company"]])
            if not hosts:
                part(name, "", "%s has no address of its own, so it can't be blocked." % t["company"], "cant", False)
            else:
                part(name, "tracker:" + t["company"], t["company"], "protected" if all(h in off for h in hosts) else "open")
        for bundle, text in LIMITS:
            if a.get("id") == bundle:
                part(name, "", text, "cant", False)
    out = []
    for name, parts in rows.items():
        states = {p["state"] for p in parts}
        verdict = ("open" if "open" in states else "allowed" if states <= {"allowed", "cant"} and "allowed" in states
                   else "cant" if states == {"cant"} else "partly" if states & {"cant", "allowed"} else "protected")
        out.append(dict(places.get(name, {"copies": 1, "paths": []}), name=name, verdict=verdict, parts=parts))
    order = ("open", "partly", "cant", "allowed", "protected")
    out.sort(key=lambda r: (order.index(r["verdict"]), r["name"].lower()))
    has = " ".join(list(rows) + [a["name"] for a in apps]).lower()
    pages = [{"id": k, "name": PAGES[k][0], "text": PAGES[k][1]} for k, words in (("claude", ("claude",)), ("chatgpt", ("codex", "chatgpt"))) if any(w in has for w in words)]
    return {"on": bool(choices.get("on")), "scanned": bool(apps), "apps": out, "costs": costs, "pages": pages}


def open_ids(shown):
    """Everything Shield would change, once each."""
    return list(dict.fromkeys(p["id"] for a in shown["apps"] for p in a["parts"] if p["state"] == "open"))


def still_reachable(hosts):
    """Ask macOS for each address, the way apps do. Blocked ones lead nowhere."""
    out = []
    for host in hosts:
        try:
            if {r[4][0] for r in socket.getaddrinfo(host, 443)} - {"0.0.0.0", "::", "127.0.0.1", "::1"}:
                out.append(host)
        except OSError:
            pass
    return out


def apply(ids, folder, home=None):
    """Returns (changes with their undo, problems). Settings first, then one password window for the rest."""
    from . import actions
    home, done, problems = home or os.path.expanduser("~"), [], []
    for tool in TOOLS:
        ident = "setting:" + tool["id"]
        if ident in ids:
            try:
                undo = turn_off(tool, folder, home)
                done.append({"id": ident, "text": "%s: %s turned off" % (tool["name"], tool["off"].lower()), "undo": dict(undo, protect=ident)})
            except (Unclear, OSError):
                problems.append("%s's settings file could not be changed safely, so it was left alone." % tool["name"])
    companies, off = [i.split(":", 1)[1] for i in ids if i.startswith("tracker:")], trackers.blocked()
    todo = {c: [h for h in trackers.known_hosts([c]) if h not in off] for c in companies}
    hosts = [h for c in companies for h in todo[c]]
    wall = "mac:firewall" in ids
    commands = ([trackers.block_command(hosts)] if hosts else []) + ([[actions.FIREWALL, "--setglobalstate", "on"]] if wall else [])
    cancelled = False
    if commands:
        try:
            actions.admin(commands[0] if len(commands) == 1 else ["/bin/sh", "-c", "; ".join(shlex.join(c) for c in commands)])
        except actions.Refused:
            cancelled = True  # the checks below say what did not happen
    why = "You cancelled the password window, so " if cancelled else ""
    if wall:
        if firewall_on():
            done.append({"id": "mac:firewall", "text": "Mac firewall turned on", "undo": {"op": "firewall_off", "protect": "mac:firewall"}})
        else:
            problems.append(why + "the Mac firewall is still off." if why else "The Mac firewall is still off.")
    if hosts and not set(hosts) <= trackers.blocked():
        problems.append((why or "macOS did not allow the blocking, so ") + "%s can still be reached." % ", ".join(companies))
    elif hosts:
        left = still_reachable(hosts)
        if left:
            problems.append("%s still answers. A VPN or DNS app may be going around the block." % left[0])
        done += [{"id": "tracker:" + c, "text": "Blocked %s" % c, "undo": {"op": "unblock", "hosts": todo[c], "protect": "tracker:" + c}} for c in companies if todo[c]]
    return done, problems


def news(shown, before):
    """Alerts for things that opened up since the last check, such as after an app update."""
    where = {p["id"]: a["name"] for a in shown["apps"] for p in a["parts"]}
    say = {"setting": "can share usage data again", "mac": "has its firewall off again"}
    return ["**%s** %s. Open Shield to stop it" % (where[i], say.get(i.split(":")[0]) or "now carries tracking code from " + i.split(":", 1)[1])
            for i in open_ids(shown) if i not in before]
