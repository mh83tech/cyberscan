"""Shield for Windows: switch off optional data sharing in AI tools, block the
trackers found in apps (hosts file), turn on Windows Firewall. All reversible.

Adapted from upstream cloakwatch/protect.py (MIT). Settings files are backed up
before editing; hosts/firewall changes go through one UAC prompt that the person
approves - CyberScan never elevates silently. DNS is deliberately not changed
in this version: on Windows it interacts with VPNs and per-adapter settings, so
the report recommends it instead of doing it.
"""
import copy
import hashlib
import json
import os
import re
import time

from . import agents
from .core import TRACKER_ADDRESSES
from .win import IS_WINDOWS, firewall_profiles, run

HOSTS = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                     "System32", "drivers", "etc", "hosts") if IS_WINDOWS else "/etc/hosts"
TAG = "# cyberscan"


def _appdata(*parts):
    return os.path.join(agents.appdata(), *parts)


def tools(home=None):
    """Telemetry switches, each the one its maker documents, at Windows paths."""
    home = home or os.path.expanduser("~")
    return (
        {"id": "claude-code", "name": "Claude Code",
         "file": os.path.join(home, ".claude", "settings.json"),
         "here": os.path.join(home, ".claude"),
         "set": ((("env", "DISABLE_TELEMETRY"), "1"), (("env", "DISABLE_ERROR_REPORTING"), "1")),
         "off": "Usage and error reports",
         "cost": "Claude Code's Remote Control may stop working",
         "docs": "https://code.claude.com/docs/en/data-usage"},
        {"id": "codex", "name": "Codex",
         "file": os.path.join(home, ".codex", "config.toml"),
         "here": os.path.join(home, ".codex"), "set": "analytics",
         "off": "Usage reports", "docs": "https://developers.openai.com/codex/config-advanced"},
        {"id": "gemini", "name": "Gemini CLI",
         "file": os.path.join(home, ".gemini", "settings.json"),
         "here": os.path.join(home, ".gemini", "settings.json"),
         "set": ((("privacy", "usageStatisticsEnabled"), False),),
         "off": "Usage reports", "docs": "https://geminicli.com/docs/reference/configuration"},
        {"id": "vscode", "name": "VS Code",
         "file": _appdata("Code", "User", "settings.json"),
         "here": _appdata("Code", "User"),
         "set": ((("telemetry.telemetryLevel",), "off"),),
         "off": "Usage, error and crash reports",
         "limit": "Extensions can have their own reporting.",
         "cost": "VS Code may get some new features later",
         "docs": "https://code.visualstudio.com/docs/configure/telemetry"},
        {"id": "zed", "name": "Zed",
         "file": _appdata("Zed", "settings.json"), "here": _appdata("Zed"),
         "set": ((("telemetry", "diagnostics"), False), (("telemetry", "metrics"), False)),
         "off": "Usage and crash reports", "docs": "https://zed.dev/docs/telemetry"},
        {"id": "cline", "name": "Cline",
         "file": os.path.join(home, ".cline", "data", "settings", "global-settings.json"),
         "here": os.path.join(home, ".cline", "data"),
         "set": ((("telemetryOptOut",), True),),
         "off": "Usage and error reports", "docs": "https://docs.cline.bot/more-info/telemetry"},
    )


class Unclear(Exception):
    """The file is not laid out in a way that is safe to edit."""


STRING = r'"(?:\\.|[^"\\])*"'


def plain(text):
    text = re.sub(STRING + r"|//[^\n]*|/\*.*?\*/",
                  lambda m: m[0] if m[0][0] == '"' else re.sub(r"[^\n]", " ", m[0]), text, flags=re.S)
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
    except ValueError:
        if value is None:
            raise Unclear()
        if keys[0] not in data:
            at = plain(text).index("{") + 1
            new = "%s\n  %s: %s%s%s" % (text[:at], json.dumps(keys[0]),
                                         json.dumps(wanted[keys[0]]),
                                         "," if data else "", text[at:])
        elif len(keys) == 1:
            start, end = place(text, keys[0])
            new = text[:start] + json.dumps(value) + text[end:]
        else:
            raise Unclear()
    if parse(new) != wanted:
        raise Unclear()
    return new


def set_toml(text, value):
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
    try:
        with open(path, "rb") as f:
            return f.read().decode("utf-8-sig")
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError):
        raise Unclear()


def sharing_off(tool):
    path = tool["file"]
    text = read_text(path)
    if text is None:
        return False
    if tool["set"] == "analytics":
        seen = {(s, k): v.split("#")[0].strip() for s, k, v in agents.toml_lines(path)}
        return "false" in (seen.get(("analytics", "enabled")), seen.get(("", "analytics.enabled")))
    data = parse(text)
    return all(get(data, keys) == value
               or (value == "1" and str(get(data, keys)).lower() in ("1", "true"))
               for keys, value in tool["set"])


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def turn_off(tool, state_dir):
    """Switch sharing off in one tool. Returns how to undo it."""
    path = tool["file"]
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
    else:
        undo["backup"] = os.path.join(state_dir, "backups",
                                      "%d-%s" % (time.time_ns(), os.path.basename(path)))
        os.makedirs(os.path.dirname(undo["backup"]), exist_ok=True)
        with open(undo["backup"], "wb") as f:
            f.write(old.encode())
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(new)
    if not sharing_off(tool):
        raise Unclear()
    return undo


def restore(undo, home=None):
    tool = next((t for t in tools(home) if t["id"] == undo["tool"]), None)
    if tool is None:
        raise Unclear("unknown tool")
    now = read_text(undo["path"])
    before = read_text(undo["backup"]) if undo.get("backup") else None
    if now is None:
        raise Unclear()
    if digest(now) == undo["after"]:
        if before is None:
            os.remove(undo["path"])
            return "%s is back to its own settings." % tool["name"]
        new = before
    elif tool["set"] == "analytics":
        new = set_toml(now, "true")
    else:
        new, old = now, parse(before or "")
        for keys, _ in tool["set"]:
            new = set_json(new, keys, get(old, keys))
    with open(undo["path"], "w", encoding="utf-8", newline="\n") as f:
        f.write(new)
    return "%s is back to its own settings." % tool["name"]


# ---------------------------------------------------------------- hosts blocking

def blocked_hosts(hosts_path=None):
    try:
        with open(hosts_path or HOSTS, encoding="utf-8", errors="replace") as f:
            rows = [line.split("#")[0].split() for line in f]
    except OSError:
        return set()
    return {name.lower() for row in rows if row and row[0] in ("0.0.0.0", "127.0.0.1")
            for name in row[1:]}


def known_hosts(companies):
    return [host for company in companies for host in TRACKER_ADDRESSES.get(company, ())]


def hosts_lines(hosts):
    return ["%s %s %s" % (ip, host, TAG) for host in hosts for ip in ("0.0.0.0", "::")]


def _elevated_powershell(lines, state_dir, label):
    """Write a script and run it through one UAC prompt. Returns True if it ran.

    The person sees and approves the UAC prompt; declining is a normal outcome.
    """
    if not IS_WINDOWS:
        return False
    os.makedirs(state_dir, exist_ok=True)
    script_path = os.path.join(state_dir, "elevated-%s.ps1" % label)
    with open(script_path, "w", encoding="utf-8") as f:
        f.write("$ErrorActionPreference = 'Stop'\n" + "\n".join(lines) + "\n")
    launcher = ("try { $p = Start-Process powershell.exe -Verb RunAs -Wait -PassThru "
                "-ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File','%s'); "
                "exit $p.ExitCode } catch { exit 1223 }"
                % script_path.replace("'", "''"))
    code, _ = run(["powershell.exe", "-NoProfile", "-NonInteractive",
                   "-ExecutionPolicy", "Bypass", "-Command", launcher], timeout=600)
    return code == 0


def block_hosts(hosts, state_dir):
    lines = ["Add-Content -LiteralPath '%s' -Value @(%s)" % (
        HOSTS.replace("'", "''"),
        ",".join("'" + line.replace("'", "''") + "'" for line in hosts_lines(hosts))),
        "ipconfig /flushdns | Out-Null"]
    return _elevated_powershell(lines, state_dir, "block")


def unblock_hosts(hosts, state_dir):
    wanted = set(hosts_lines(hosts))
    lines = [
        "$path = '%s'" % HOSTS.replace("'", "''"),
        "$drop = @(%s)" % ",".join("'" + line.replace("'", "''") + "'" for line in sorted(wanted)),
        "$kept = Get-Content -LiteralPath $path | Where-Object { $drop -notcontains $_.Trim() }",
        "Set-Content -LiteralPath $path -Value $kept",
        "ipconfig /flushdns | Out-Null",
    ]
    return _elevated_powershell(lines, state_dir, "unblock")


def set_firewall(enabled, profiles, state_dir):
    names = ",".join("'" + p.replace("'", "''") + "'" for p in profiles) or "'Domain','Private','Public'"
    lines = ["Set-NetFirewallProfile -Name @(%s) -Enabled %s"
             % (names, "True" if enabled else "False")]
    return _elevated_powershell(lines, state_dir, "firewall")


# ---------------------------------------------------------------- plan / apply

def plan(apps, choices=None, home=None):
    """What is protected right now, read from the real files and firewall state."""
    choices = choices or {}
    off_hosts = blocked_hosts()
    allowed = set(choices.get("allowed", []))
    rows, costs = {}, []

    def part(name, ident, text, state, fixable=True):
        if state == "open" and ident in allowed:
            state = "allowed"
        rows.setdefault(name, []).append({"id": ident, "text": text, "state": state, "fixable": fixable})

    profiles = firewall_profiles() if IS_WINDOWS else []
    if profiles:
        off = [p["name"] for p in profiles if not p["enabled"]]
        part("This PC", "win:firewall",
             "Windows Firewall for incoming connections" + (" (%s off)" % ", ".join(off) if off else ""),
             "open" if off else "protected")
    for tool in tools(home):
        if not os.path.exists(tool["here"]):
            continue
        try:
            state = "protected" if sharing_off(tool) else "open"
            part(tool["name"], "setting:" + tool["id"], tool["off"], state)
            if state == "open" and tool.get("cost"):
                costs.append(tool["cost"])
        except (Unclear, OSError):
            part(tool["name"], "setting:" + tool["id"],
                 "Its settings file could not be read, so nothing was changed.", "cant", False)
        if tool.get("limit"):
            part(tool["name"], "", tool["limit"], "cant", False)
    for app in apps or []:
        for tracker in app.get("trackers") or []:
            hosts = known_hosts([tracker["company"]])
            if not hosts:
                part(app["name"], "", "%s has no address of its own, so it can't be blocked."
                     % tracker["company"], "cant", False)
            else:
                part(app["name"], "tracker:" + tracker["company"], tracker["company"],
                     "protected" if all(h in off_hosts for h in hosts) else "open")
    out = []
    for name, parts in rows.items():
        states = {p["state"] for p in parts}
        verdict = ("open" if "open" in states
                   else "allowed" if states <= {"allowed", "cant"} and "allowed" in states
                   else "cant" if states == {"cant"}
                   else "partly" if states & {"cant", "allowed"} else "protected")
        out.append({"name": name, "verdict": verdict, "parts": parts})
    order = ("open", "partly", "cant", "allowed", "protected")
    out.sort(key=lambda r: (order.index(r["verdict"]), r["name"].lower()))
    return {"on": bool(choices.get("on")), "scanned": bool(apps), "apps": out, "costs": costs}


def open_ids(shown):
    return list(dict.fromkeys(p["id"] for a in shown["apps"] for p in a["parts"]
                              if p["state"] == "open" and p["id"]))


def apply(ids, state_dir, home=None):
    """Returns (changes with their undo, problems). Settings first, then one
    UAC prompt covers hosts + firewall together where possible."""
    done, problems = [], []
    for tool in tools(home):
        ident = "setting:" + tool["id"]
        if ident in ids:
            try:
                undo = turn_off(tool, state_dir)
                done.append({"id": ident, "text": "%s: %s turned off" % (tool["name"], tool["off"].lower()),
                             "undo": dict(undo, protect=ident)})
            except (Unclear, OSError):
                problems.append("%s's settings file could not be changed safely, so it was left alone."
                                % tool["name"])
    companies = [i.split(":", 1)[1] for i in ids if i.startswith("tracker:")]
    already = blocked_hosts()
    todo = {c: [h for h in known_hosts([c]) if h not in already] for c in companies}
    hosts = [h for c in companies for h in todo[c]]
    wall = "win:firewall" in ids
    off_profiles = [p["name"] for p in firewall_profiles() if not p["enabled"]] if wall else []
    if hosts or (wall and off_profiles):
        lines = []
        if hosts:
            lines.append("Add-Content -LiteralPath '%s' -Value @(%s)" % (
                HOSTS.replace("'", "''"),
                ",".join("'" + line.replace("'", "''") + "'" for line in hosts_lines(hosts))))
            lines.append("ipconfig /flushdns | Out-Null")
        if wall and off_profiles:
            lines.append("Set-NetFirewallProfile -Name @(%s) -Enabled True"
                         % ",".join("'" + p.replace("'", "''") + "'" for p in off_profiles))
        ran = _elevated_powershell(lines, state_dir, "shield")
        why = "" if ran else "You declined the Windows admin prompt, or it failed, so "
        if wall:
            still_off = [p["name"] for p in firewall_profiles() if not p["enabled"]]
            if not still_off:
                done.append({"id": "win:firewall", "text": "Windows Firewall turned on",
                             "undo": {"op": "firewall_off", "profiles": off_profiles,
                                      "protect": "win:firewall"}})
            else:
                problems.append(why + "Windows Firewall is still off for: %s." % ", ".join(still_off))
        if hosts:
            if set(hosts) <= blocked_hosts():
                done += [{"id": "tracker:" + c, "text": "Blocked %s" % c,
                          "undo": {"op": "unblock", "hosts": todo[c], "protect": "tracker:" + c}}
                         for c in companies if todo[c]]
            else:
                problems.append(why + "%s can still be reached." % ", ".join(companies))
    elif wall:
        done.append({"id": "win:firewall", "text": "Windows Firewall was already on", "undo": None})
    return done, problems
