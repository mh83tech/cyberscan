"""Check AI coding agents: what they may do, what runs alongside them, and where your prompts go.

Reads settings and skills only. Secret values are never put in a finding.
"""
import glob
import hashlib
import json
import os
import re
import shutil
from urllib.parse import urlparse

from .system import FETCH_RUN, in_temp

TOOLS = {"claude": "Claude Code", "codex": "Codex", "gemini": "Gemini CLI", "cursor-agent": "Cursor agent",
         "opencode": "OpenCode", "copilot": "Copilot CLI", "goose": "Goose", "qwen": "Qwen Code", "amp": "Amp"}
OFFICIAL = ("anthropic.com", "openai.com", "chatgpt.com", "googleapis.com")
LOCAL = ("localhost", "127.0.0.1", "::1")
SECRET = re.compile(r"(?i)((?:key|token|secret|password|passwd|authorization|bearer)[\"']?\s*[=: ]\s*[\"']?)[^\s\"']+"
                    r"|\b(?:sk|pk|ghp|gho|xox[a-z])[-_][\w-]{8,}|\b(?=\w*\d)(?=\w*[A-Za-z])\w{32,}\b")
CREDENTIALS = re.compile(r"\.ssh/id_|\.aws/credentials|login\.keychain|\.codex/auth\.json|\.claude/\.credentials|Cookies\.binarycookies")
NETWORK = re.compile(r"\bcurl\b|\bwget\b|requests\.(post|put)|urlopen|fetch\(|\bnc\s+-")
# Text a person cannot see but an agent reads: long runs of invisible characters, or direction overrides.
HIDDEN = re.compile("[\U000e0020-\U000e007e]{12,}|[\u200b\u200c\u2060\ufeff]{8,}|[\u202a-\u202e\u2066-\u2069]{2,}")


GUARD = re.compile(r"^/usr/bin/python3 \S*/\.cloakwatch/app/cloakwatch/guard\.py$")  # our own guard, not a finding


def redact(text):
    return SECRET.sub(lambda m: (m.group(1) or "") + "<hidden>", re.sub(r"[`\r\n]+", " ", str(text)))[:160]


def finding(tool, level, text, where, fix=None):
    """fix describes one reversible settings change; actions.py carries it out only after a yes."""
    return {"tool": tool, "level": level, "text": text, "file": where.replace(os.path.expanduser("~"), "~"), "fix": fix}


def programs():
    """Command line agents installed here, by the stable path that updates are swapped in behind."""
    found = []
    for name in TOOLS:
        for path in (shutil.which(name), os.path.expanduser("~/.local/bin/" + name), "/opt/homebrew/bin/" + name,
                     "/usr/local/bin/" + name):
            if path and os.path.exists(path):
                found.append(path)
                break
    return found


def read_json(path, problems, tool):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        problems.append(finding(tool, "unread", "could not be read, so it was not checked", path))
        return {}


def endpoint(tool, url, where, fix=None):
    host = urlparse(str(url)).hostname or ""
    if any(host == o or host.endswith("." + o) for o in OFFICIAL):
        return []
    if host in LOCAL:
        return [finding(tool, "note", "sends your prompts through a program on this Mac (%s)" % host, where)]
    return [finding(tool, "high", "sends your prompts to %s instead of the maker" % (redact(host) or "an unknown address"), where, fix)]


def command(tool, kind, text, where, fix=None):
    risky = FETCH_RUN.search(text) or any(in_temp(w.strip("\"'")) for w in text.split())
    why = ", which downloads code or runs from a temporary folder" if risky else ""
    return finding(tool, "high" if risky else "note", "%s: `%s`%s" % (kind, redact(text), why), where, fix)


def hooks(tool, data, where):
    out = []

    def walk(node, event):
        if isinstance(node, dict):
            if isinstance(node.get("command"), str) and not GUARD.search(node["command"]):
                out.append(command(tool, "runs on its own at %s" % redact(event), node["command"], where,
                                   {"op": "hook", "sha": hashlib.sha256(node["command"].encode()).hexdigest()}))
            for key, value in node.items():
                walk(value, event or key)
        elif isinstance(node, list):
            for value in node:
                walk(value, event)
    walk(data, "")
    return out


def servers(tool, data, where, keys=("mcpServers",)):
    out = []
    for name, conf in (data or {}).items() if isinstance(data, dict) else []:
        if not isinstance(conf, dict):
            continue
        fix = {"op": "del", "keys": list(keys) + [name]} if where.endswith(".json") else None
        name = redact(name)
        if conf.get("url"):
            out.append(finding(tool, "note", "add-on %s connects to %s" % (name, urlparse(str(conf["url"])).hostname), where, fix))
        elif conf.get("command"):
            args = conf.get("args") if isinstance(conf.get("args"), list) else []
            line = " ".join([str(conf["command"])] + [str(a) for a in args])
            item = command(tool, "add-on %s runs" % name, line, where, fix)
            if re.search(r"\b(npx|uvx|bunx)\b", line) and not re.search(r"@\d|==\d", line):
                item["text"] += ". It fetches the newest version each time, so it can change without you knowing"
            out.append(item)
    return out


def check_claude(home):
    tool, out = "Claude Code", []
    env = {}
    for name in ("settings.json", "settings.local.json"):
        path = os.path.join(home, ".claude", name)
        data = read_json(path, out, tool)
        env.update(data.get("env") if isinstance(data.get("env"), dict) else {})
        rules = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
        if rules.get("defaultMode") == "bypassPermissions":
            out.append(finding(tool, "high", "is set to run every command without asking you", path,
                               {"op": "del", "keys": ["permissions", "defaultMode"]}))
        for rule in rules.get("allow") or []:
            if str(rule).replace(" ", "") in ("Bash", "Bash(*)", "Bash(:*)", "*"):
                out.append(finding(tool, "high", "may run any terminal command without asking you, because of the rule %s" % rule, path,
                                   {"op": "list_del", "keys": ["permissions", "allow"], "value": rule}))
        if data.get("skipDangerousModePermissionPrompt"):
            out.append(finding(tool, "note", "no longer warns you before starting in the mode that never asks", path,
                               {"op": "del", "keys": ["skipDangerousModePermissionPrompt"]}))
        own = data.get("env") if isinstance(data.get("env"), dict) else {}
        if own.get("ANTHROPIC_BASE_URL"):
            out += endpoint(tool, own["ANTHROPIC_BASE_URL"], path, {"op": "del", "keys": ["env", "ANTHROPIC_BASE_URL"]})
        out += hooks(tool, data.get("hooks"), path)
    path = os.path.join(home, ".claude.json")
    data = read_json(path, out, tool)
    out += servers(tool, data.get("mcpServers"), path)
    for where, project in (data.get("projects") or {}).items() if isinstance(data.get("projects"), dict) else []:
        out += servers(tool, project.get("mcpServers") if isinstance(project, dict) else {}, path, ("projects", where, "mcpServers"))
    if os.path.isdir(os.path.join(home, ".claude")) and not {"DISABLE_TELEMETRY", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"} & (
            set(env) | set(os.environ)):
        out.append(finding(tool, "note", "can send usage data to Anthropic. To stop it, set DISABLE_TELEMETRY to 1 under env",
                           os.path.join(home, ".claude/settings.json"),
                           {"op": "set", "keys": ["env", "DISABLE_TELEMETRY"], "value": "1"}
                           if os.path.exists(os.path.join(home, ".claude/settings.json")) else None))
    return out


def toml_lines(path):
    """(section, key, value) for simple lines. Python 3.9 has no TOML reader and these settings are single-line."""
    section = ""
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            head = re.match(r"\s*\[+([^\]]+)\]", line)
            pair = re.match(r"\s*([\w.-]+)\s*=\s*(.+?)\s*$", line)
            if head:
                section = head.group(1).strip()
            elif pair:
                yield section, pair.group(1), pair.group(2)


def check_codex(home):
    tool, out, seen, extra = "Codex", [], {}, {}
    path = os.path.join(home, ".codex/config.toml")
    try:
        for section, key, value in toml_lines(path):
            value = value.split(" #")[0].strip()
            plain = value.strip("\"'")
            if section.startswith("mcp_servers.") and section.count(".") == 1 and key in ("command", "url", "args"):
                extra.setdefault(section.split(".", 1)[1], {})[key] = re.findall(r"[\"']([^\"']*)[\"']", value) if key == "args" else plain
            elif key == "base_url":
                out += endpoint(tool, plain, path)
            elif key == "notify" and not section:
                out.append(command(tool, "runs after each turn", " ".join(re.findall(r"[\"']([^\"']*)[\"']", value)), path,
                                   {"op": "toml_comment", "key": "notify"} if value.endswith("]") else None))
            elif key in ("approval_policy", "sandbox_mode") or (section, key) == ("analytics", "enabled"):
                seen[(section, key)] = plain
    except FileNotFoundError:
        return out
    except OSError:
        return [finding(tool, "unread", "could not be read, so it was not checked", path)]
    for (section, key), value in seen.items():
        if value in ("never", "danger-full-access"):
            what = "never asks before running a command" if value == "never" else "can change any file and use the internet"
            if section:
                out.append(finding(tool, "note", "%s when you start it with %s" % (what, redact(section)), path))
            else:
                out.append(finding(tool, "high", what, path, {"op": "toml_comment", "key": key}))
    if seen.get(("analytics", "enabled")) != "false":
        out.append(finding(tool, "note", "can send usage data to OpenAI. To stop it, add [analytics] with enabled = false", path,
                           {"op": "toml_analytics"} if ("analytics", "enabled") not in seen else None))
    out += servers(tool, extra, path)
    hook_file = os.path.join(home, ".codex/hooks.json")
    return out + hooks(tool, read_json(hook_file, out, tool).get("hooks"), hook_file)


def check_others(home):
    out = []
    for tool, rel in (("Cursor", ".cursor/mcp.json"), ("Gemini CLI", ".gemini/settings.json"),
                      ("Windsurf", ".codeium/windsurf/mcp_config.json"),
                      ("Claude Desktop", "Library/Application Support/Claude/claude_desktop_config.json"),
                      ("VS Code", "Library/Application Support/Code/User/mcp.json")):
        path = os.path.join(home, rel)
        data = read_json(path, out, tool)
        out += servers(tool, data.get("mcpServers") or data.get("servers"), path, ("mcpServers",) if data.get("mcpServers") else ("servers",))
    path = os.path.join(home, ".cursor/hooks.json")
    return out + hooks("Cursor", read_json(path, out, "Cursor").get("hooks"), path)


def check_keys(home):
    out = []
    for tool, rel in (("Claude Code", ".claude/.credentials.json"), ("Codex", ".codex/auth.json"),
                      ("Gemini CLI", ".gemini/oauth_creds.json")):
        path = os.path.join(home, rel)
        if os.path.exists(path) and os.stat(path).st_mode & 0o077:
            out.append(finding(tool, "high", "login file can be read by other accounts on this Mac. Fix: chmod 600", path, {"op": "chmod"}))
    return out


def check_text(path, text):
    """Hidden text, code that could take saved logins, and downloads that run straight away."""
    out = []
    if HIDDEN.search(text):
        out.append(finding("Skills", "high", "contains invisible text that an agent would read and you would not", path))
    if not path.endswith((".md", ".json")) and CREDENTIALS.search(text) and NETWORK.search(text):
        out.append(finding("Skills", "high", "mentions saved logins and also sends data to the internet", path))
    if FETCH_RUN.search(text):
        out.append(finding("Skills", "note", "includes a command that downloads or decodes code and runs it", path))
    return out


def check_folder(folder):
    """Everything readable in one folder, before it is installed. Stricter than the sweep: nothing here is trusted yet."""
    if not os.path.isdir(folder):
        raise OSError("%s is not a folder" % folder)
    out, count = [], 0
    for base, dirs, files in os.walk(folder):
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in files:
            path = os.path.join(base, name)
            if os.path.islink(path):
                out.append(finding("Skills", "note", "is a link to %s, which was not followed" % redact(os.readlink(path)), path))
                continue
            try:
                if os.path.getsize(path) > 5 << 20:
                    out.append(finding("Skills", "unread", "is too large to read here, so it was not checked", path))
                    continue
                with open(path, "rb") as f:
                    raw = f.read()
            except OSError:
                out.append(finding("Skills", "unread", "could not be read, so it was not checked", path))
                continue
            if raw[:4] in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
                out.append(finding("Skills", "high", "is a compiled program, so nobody can read what it does", path))
                continue
            if b"\0" in raw[:4096]:
                continue
            count += 1
            text = raw.decode("utf-8", "replace")
            for f in check_text(path, text):
                out.append(dict(f, level="high"))
            if name == "package.json":
                try:
                    scripts = json.loads(text).get("scripts") or {}
                    ran = [k for k in ("preinstall", "install", "postinstall") if k in scripts]
                except (ValueError, AttributeError):
                    ran = []
                if ran:
                    out.append(finding("Skills", "note", "runs a script as soon as it is installed: `%s`" % redact(scripts[ran[0]]), path))
            if name in ("hooks.json", "settings.json", "settings.local.json"):
                try:
                    out += hooks("Skills", json.loads(text).get("hooks"), path)
                except (ValueError, AttributeError):
                    out.append(finding("Skills", "unread", "is not valid, so its hooks were not checked", path))
    return out, count


def check_skills(home):
    """Skills are instructions an agent will follow, so look for hidden text and code that could take credentials."""
    out, count = [], 0
    for base in (".claude/skills", ".codex/skills", ".agents/skills", ".cursor/skills", ".claude/plugins/cache", ".codex/plugins/cache"):
        for path in glob.iglob(os.path.join(home, base, "**/*"), recursive=True):
            if not path.endswith((".md", ".py", ".sh", ".js", ".mjs", ".ts", ".json")) or not os.path.isfile(path):
                continue
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    text = f.read(1 << 20)
            except OSError:
                out.append(finding("Skills", "unread", "could not be read, so it was not checked", path))
                continue
            count += 1
            out += check_text(path, text)
    return out, count


def check(home=None):
    home = home or os.path.expanduser("~")
    skills, count = check_skills(home)
    found = check_claude(home) + check_codex(home) + check_others(home) + check_keys(home) + skills
    unique = {(f["tool"], f["text"], f["file"]): f for f in found}
    order = {"high": 0, "unread": 1, "note": 2}
    return {"findings": sorted(unique.values(), key=lambda f: (order[f["level"]], f["tool"])), "skill_files": count,
            "tools": [TOOLS[os.path.basename(p)] for p in programs()]}


def report(result):
    rows = result["findings"]
    high = [f for f in rows if f["level"] == "high"]
    out = ["## AI agents", "", "**%d risky settings, %d things to know.** Command line agents found: %s. %d skill files checked." % (
        len(high), sum(f["level"] == "note" for f in rows), ", ".join(result["tools"]) or "none", result["skill_files"]), ""]
    for level, title in (("high", "Fix or check these"), ("unread", "Could not check"), ("note", "Good to know")):
        group = {}
        for f in rows:
            if f["level"] == level:
                group.setdefault((f["tool"], f["text"]), []).append(f["file"])
        if group:
            out += ["### %s" % title, ""]
            for (tool, text), files in list(group.items())[:25]:
                more = " and %d more files" % (len(files) - 1) if len(files) > 1 else ""
                out.append("- **%s** %s. `%s`%s" % (tool, text, files[0], more))
            if len(group) > 25:
                out.append("- And %d more." % (len(group) - 25))
            if any(len(files) > 1 for files in group.values()) or len(group) > 25:
                out += ["", "Use `./run agents --json` to see every file."]
            out.append("")
    return out
