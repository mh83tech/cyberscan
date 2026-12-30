"""Everything that changes this Mac. Each action works on a saved finding, never on a path sent by the window,
checks that it really worked, and writes down how to reverse it."""
import hashlib
import ipaddress
import json
import os
import plistlib
import re
import shlex
import shutil
import signal
import stat
import subprocess
import time

from . import detect, system, tools
from .system import run

FIREWALL = "/usr/libexec/ApplicationFirewall/socketfilterfw"
APP_FOLDERS = ("/Applications", os.path.expanduser("~/Applications"))
START_FOLDERS = (os.path.expanduser("~/Library/LaunchAgents"), "/Library/LaunchAgents", "/Library/LaunchDaemons")


class Refused(Exception):
    """Shown to the person as is. Nothing was changed, or the text says what was."""


def admin(command):
    """Run one command as administrator. macOS shows its own password window."""
    ok, cancelled = system.admin(command)
    if cancelled:
        raise Refused("You cancelled the password window. Nothing was changed.")
    return ok


def jxa(body, *argv):
    code, out = run("/usr/bin/osascript", "-l", "JavaScript", "-e",
                    "ObjC.import('AppKit'); function run(argv) { %s }" % body, *argv, timeout=30)
    return out.strip() if code == 0 else ""


def processes(app):
    _, out = run("/bin/ps", "-axo", "pid=,comm=")
    return [int(p) for p, path in re.findall(r"^\s*(\d+)\s+(.+)$", out, re.M) if path.startswith(app + "/")]


def main_running(app):
    return jxa("return $.NSWorkspace.sharedWorkspace.runningApplications.js.some(a => a.bundleURL.js && a.bundleURL.path.js === argv[0])", app) == "true"


def check_app(path):
    if not path.endswith(".app") or os.path.dirname(path) not in APP_FOLDERS or os.path.islink(path) or not os.path.isdir(path):
        raise Refused("That app is no longer where it was. Sweep again.")
    if detect.made_by_apple(path):
        raise Refused("That app is part of macOS, so it was left alone.")


def quit_app(target):
    path = target["path"]
    check_app(path)
    if not main_running(path):
        raise Refused("It isn't open right now.")
    jxa("$.NSWorkspace.sharedWorkspace.runningApplications.js.filter(a => a.bundleURL.js && a.bundleURL.path.js === argv[0])"
        ".forEach(a => a.terminate); return 'sent'", path)
    for _ in range(16):
        if not main_running(path):
            left = len(processes(path))
            note = " %d background helper%s still running." % (left, " is" if left == 1 else "s are") if left else ""
            return "Quit %s.%s" % (os.path.basename(path)[:-4], note), {"op": "open", "path": path}
        time.sleep(0.5)
    raise Refused("It was asked to quit but is still open. It may be waiting for you to save something.")


def to_trash(path):
    # A file reference URL follows the item, so it tells us its exact name in the Trash.
    where = jxa("const u = $.NSURL.fileURLWithPath(argv[0]), r = u.fileReferenceURL; const ok = $.NSFileManager.defaultManager"
                ".trashItemAtURLResultingItemURLError(u, null, null); return ok ? r.filePathURL.path.js : ''", path)
    if os.path.lexists(path) or not where:
        raise Refused("macOS did not allow the move. Drag it to the Trash in Finder instead.")
    return where


def trash_app(target):
    path = target["path"]
    check_app(path)
    if processes(path):
        raise Refused("Quit it first, then move it to the Trash.")
    return "Moved %s to the Trash." % os.path.basename(path), {"op": "restore", "from": to_trash(path), "to": path}


def trash_file(target):
    path = target["path"]
    if not os.path.isfile(path) or os.path.islink(path):
        raise Refused("That file is no longer there.")
    return "Moved %s to the Trash." % os.path.basename(path), {"op": "restore", "from": to_trash(path), "to": path}


def service(path):
    """(label, domain, needs admin) for a startup file, after checking it is one we may touch."""
    if os.path.dirname(path) not in START_FOLDERS or os.path.islink(path):
        raise Refused("That startup item is not in a normal place, so it was left alone.")
    try:
        with open(path, "rb") as f:
            label = str(plistlib.load(f)["Label"])
    except (OSError, KeyError, ValueError, plistlib.InvalidFileException):
        raise Refused("That startup item could not be read. Sweep again.")
    if not re.fullmatch(r"[\w.\- ]+", label) or label.startswith("com.apple."):
        raise Refused("That startup item is not safe to change from here.")
    if path.startswith("/Library/LaunchDaemons/"):
        return label, "system", True
    return label, "gui/%d" % os.getuid(), False


def loaded(domain, label):
    return run("/bin/launchctl", "print", "%s/%s" % (domain, label))[0] == 0


def startup_off(path):
    label, domain, root = service(path)
    was, name = loaded(domain, label), "%s/%s" % (domain, label)
    if root:
        ok = admin(["/bin/sh", "-c", "/bin/launchctl disable %s; /bin/launchctl bootout %s || true" % (shlex.quote(name), shlex.quote(name))])
    else:
        ok = run("/bin/launchctl", "disable", name)[0] == 0
        run("/bin/launchctl", "bootout", name)
    for _ in range(10):
        if not loaded(domain, label):
            break
        time.sleep(0.5)
    else:
        ok = False
    if not ok:
        raise Refused("macOS did not turn off %s completely. Check it in System Settings > General > Login Items." % label)
    return "Turned off %s. It will not start again." % label, {"op": "startup_on", "path": path, "was_running": was}


def startup_on(path, start):
    label, domain, root = service(path)
    name = "%s/%s" % (domain, label)
    if root:
        parts = "/bin/launchctl enable %s" % shlex.quote(name)
        parts += "; /bin/launchctl bootstrap system %s" % shlex.quote(path) if start else ""
        ok = admin(["/bin/sh", "-c", parts])
    else:
        ok = run("/bin/launchctl", "enable", name)[0] == 0
        if start and not loaded(domain, label):
            run("/bin/launchctl", "bootstrap", domain, path)
    if not ok or (start and not loaded(domain, label)):
        raise Refused("macOS did not turn %s back on. Log out and in, then check again." % label)
    return "Turned %s back on." % label


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write_same_mode(path, data):
    path = os.path.realpath(path)
    mode = stat.S_IMODE(os.stat(path).st_mode)
    temp = path + ".cw-new"
    with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "wb") as f:
        f.write(data)
    os.chmod(temp, mode)
    os.replace(temp, path)


def without_hook(node, wanted):
    """Copy of a hooks tree without the one command, dropping lists and groups that end up empty."""
    if isinstance(node, list):
        kept = [without_hook(n, wanted) for n in node]
        return [n for n in kept if n not in (None, {}, [])]
    if isinstance(node, dict):
        if isinstance(node.get("command"), str) and digest(node["command"].encode()) == wanted:
            return None
        out = {k: without_hook(v, wanted) if isinstance(v, (dict, list)) else v for k, v in node.items()}
        if "hooks" in node and not out["hooks"]:
            return None
        return {k: v for k, v in out.items() if v is not None and not (v == [] and node[k])}
    return node


def edited(raw, fix):
    """New file contents for one settings change."""
    if fix["op"] == "toml_comment":
        lines, done = raw.decode().splitlines(True), False
        for i, line in enumerate(lines):
            if line.lstrip().startswith("["):
                break
            if re.match(r"\s*%s\s*=" % re.escape(fix["key"]), line):
                lines[i], done = "# " + line, True
        if not done:
            raise Refused("That setting has already changed. Sweep again.")
        return "".join(lines).encode()
    if fix["op"] == "toml_analytics":
        text = raw.decode()
        if re.search(r"(?m)^\s*\[analytics\]", text):
            raise Refused("There is already an [analytics] section. Set enabled = false in it.")
        return (text.rstrip("\n") + "\n\n[analytics]\nenabled = false\n").encode()
    data = json.loads(raw)
    if fix["op"] == "hook":
        data["hooks"] = without_hook(data.get("hooks"), fix["sha"]) or {}
    else:
        node = data
        for key in fix["keys"][:-1]:
            node = node.setdefault(key, {}) if fix["op"] == "set" else node[key]
        last = fix["keys"][-1]
        if fix["op"] == "set":
            node[last] = fix["value"]
        elif fix["op"] == "del":
            del node[last]
        elif fix["op"] == "list_del":
            node[last] = [v for v in node[last] if v != fix["value"]]
    return (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode()


def fix_setting(target, folder):
    path, fix = target["path"], target.get("fix")
    if not fix:
        raise Refused("There is no automatic fix for this one.")
    if fix["op"] == "chmod":
        old = stat.S_IMODE(os.stat(path).st_mode)
        os.chmod(path, 0o600)
        return "Only your account can read that login file now.", {"op": "chmod", "path": path, "mode": old}
    try:
        with open(path, "rb") as f:
            raw = f.read()
        new = edited(raw, fix)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        raise Refused("That settings file has changed. Sweep again.")
    if new == raw:
        raise Refused("That setting has already changed. Sweep again.")
    backup = os.path.join(folder, "backups", "%d-%s" % (time.time_ns(), os.path.basename(path)))
    os.makedirs(os.path.dirname(backup), mode=0o700, exist_ok=True)
    with os.fdopen(os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(raw)
    write_same_mode(path, new)
    return "Changed %s. Restart the agent for it to take effect." % path.replace(os.path.expanduser("~"), "~"), {
        "op": "file", "path": path, "backup": backup, "after": digest(new)}


def firewall(on):
    if not admin([FIREWALL, "--setglobalstate", "on" if on else "off"]):
        raise Refused("The firewall could not be changed.")
    if ("enabled" in run(FIREWALL, "--getglobalstate")[1]) != on:
        raise Refused("macOS accepted the change but the firewall did not switch. Check System Settings > Network > Firewall.")


def guard_command(folder):
    return "/usr/bin/python3 %s" % shlex.quote(os.path.join(folder, "app", "cloakwatch", "guard.py"))


def claude_settings():
    return os.path.expanduser("~/.claude/settings.json")


def guard_state(folder):
    """True or False, or None when Claude Code is not set up here."""
    if not os.path.isdir(os.path.dirname(claude_settings())):
        return None
    try:
        with open(claude_settings()) as f:
            groups = json.load(f).get("hooks", {}).get("PreToolUse", [])
        return any(h.get("command") == guard_command(folder) for g in groups for h in g.get("hooks", []))
    except FileNotFoundError:
        return False
    except (OSError, ValueError, AttributeError, TypeError):
        return None


def guard_on(folder):
    if guard_state(folder) is not False:
        raise Refused("The guard is already on, or Claude Code's settings could not be read.")
    install_copy(folder)
    path, raw = claude_settings(), b"{}"
    if os.path.exists(path):
        with open(path, "rb") as f:
            raw = f.read()
        backup = os.path.join(folder, "backups", "%d-settings.json" % time.time_ns())
        os.makedirs(os.path.dirname(backup), mode=0o700, exist_ok=True)
        with os.fdopen(os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(raw)
    else:
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600))
    data = json.loads(raw)
    data.setdefault("hooks", {}).setdefault("PreToolUse", []).append({
        "matcher": "Bash|Monitor|Read|Edit|Write|MultiEdit", "hooks": [{"type": "command", "command": guard_command(folder), "timeout": 10}]})
    write_same_mode(path, (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode())
    if not guard_state(folder):
        raise Refused("The guard could not be turned on.")


def guard_off(folder):
    """Takes out only the guard, so other edits made since stay."""
    if not guard_state(folder):
        raise Refused("The guard is already off.")
    with open(claude_settings(), "rb") as f:
        raw = f.read()
    write_same_mode(claude_settings(), edited(raw, {"op": "hook", "sha": digest(guard_command(folder).encode())}))


def install_copy(folder):
    """Background parts run from their own copy, so they survive a deleted download or a moved app."""
    root = os.path.join(folder, "app")
    os.makedirs(root, mode=0o700, exist_ok=True)
    shutil.copytree(os.path.dirname(os.path.abspath(__file__)), os.path.join(root, "cloakwatch"),
                    ignore=shutil.ignore_patterns("__pycache__"), dirs_exist_ok=True)
    return root


PANES = {"filevault": "FileVault", "gatekeeper": "General", "access": "Privacy_FilesAndFolders"}
EDITORS = {".vscode": "Visual Studio Code.app/Contents/Resources/app/bin/code", ".cursor": "Cursor.app/Contents/Resources/app/bin/cursor",
           ".windsurf": "Windsurf.app/Contents/Resources/app/bin/windsurf"}


def block(target):
    from . import trackers
    off = trackers.blocked()
    hosts = [h for h in trackers.known_hosts(target.get("companies", [])) if h not in off]
    if not hosts:
        raise Refused("That is already blocked.")
    if not admin(trackers.block_command(hosts)) or not set(hosts) <= trackers.blocked():
        raise Refused("macOS did not allow the change, so nothing is blocked.")
    return "Blocked %s for every app on this Mac. Restart the app to be sure." % ", ".join(target["companies"]), {"op": "unblock", "hosts": hosts}


def unblock(hosts):
    from . import trackers
    if not admin(trackers.unblock_command(hosts)) or set(hosts) & trackers.blocked():
        raise Refused("macOS did not allow the change, so it is still blocked.")


def stop_program(target):
    """End one program that is online, by its exact path."""
    _, out = run("/bin/ps", "-xo", "pid=,comm=")
    pids = [int(p) for p, path in re.findall(r"^\s*(\d+)\s+(.+)$", out, re.M) if path == target["path"] and int(p) != os.getpid()]
    if not pids:
        raise Refused("It isn't running any more.")
    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    time.sleep(1.5)
    _, out = run("/bin/ps", "-xo", "pid=,comm=")
    left = [p for p, path in re.findall(r"^\s*(\d+)\s+(.+)$", out, re.M) if path == target["path"]]
    if left:
        raise Refused("It is still running, or something started it again. Look for it under Startup items.")
    return "Stopped %s." % os.path.basename(target["path"]), None


def put_in_trash(path):
    home = os.path.expanduser("~")
    if not os.path.isdir(path) or os.path.islink(path) or not path.startswith((home + "/", "/opt/homebrew/lib/", "/usr/local/lib/")):
        raise Refused("That folder is no longer where it was. Scan again.")
    to = os.path.join(home, ".Trash", "%s %d" % (os.path.basename(path), time.time_ns()))
    try:
        os.rename(path, to)
    except OSError:
        raise Refused("macOS did not allow it, so nothing was moved.")
    return {"op": "restore", "from": to, "to": path}


def update(target):
    """Update the tool that brought a package in, with that tool's own updater."""
    path, name, home = target["path"], str(target.get("owner", "")), os.path.expanduser("~")
    if "/.npm/_npx/" in path:
        return "Cleared the old npx downloads. Fresh copies are fetched when needed.", put_in_trash(home + "/.npm/_npx")
    if not re.match(r"^(@[\w.-]+/)?[\w][\w.-]*(/[\w.-]+)?$", name):
        raise Refused("That name could not be checked, so nothing was updated.")
    before, where = None, None
    editor = next((cli for key, cli in EDITORS.items() if path.startswith("%s/%s/extensions/" % (home, key))), None)
    if editor:
        where = next((d + "/" + editor for d in APP_FOLDERS if os.path.exists(d + "/" + editor)), None)
        command = [where, "--install-extension", name.replace("/", "."), "--force"]
    elif "/uv/tools/" in path or "/pipx/venvs/" in path:
        tool = "uv" if "/uv/tools/" in path else "pipx"
        where = next((d + tool for d in (home + "/.local/bin/", "/opt/homebrew/bin/", "/usr/local/bin/", home + "/.cargo/bin/") if os.path.exists(d + tool)), None)
        command = [where, "tool", "upgrade", name] if tool == "uv" else [where, "upgrade", name]
    elif "/lib/node_modules/" in path:
        prefix = path.split("/lib/node_modules/")[0]
        where = next((p for p in (prefix + "/bin/npm", "/opt/homebrew/bin/npm", "/usr/local/bin/npm") if os.path.exists(p)), None)
        command = [where, "install", "-g", "--prefix", prefix, name + "@latest"]
        before = package_version(path)
    if not where:
        raise Refused("Its updater was not found on this Mac, so nothing was updated.")
    folder = os.path.dirname(where)
    code, out = run("/usr/bin/env", "PATH=%s:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin" % folder, *command, timeout=600)
    if code:
        raise Refused("The update did not work. %s" % next((line.strip()[:160] for line in out.splitlines() if "rror" in line), "Nothing else was changed."))
    now = package_version(path) if before else None
    if before and now == before:
        raise Refused("%s %s is already the newest version its maker offers." % (name, now))
    return "Updated %s%s." % (name, " from %s to %s" % (before, now) if now else ""), None


def package_version(path):
    try:
        with open(path + "/package.json", encoding="utf-8") as f:
            return str(json.load(f).get("version"))
    except (OSError, ValueError):
        return None


def perform(finding, action, member, folder):
    """Do one thing. Returns (what happened, how to undo it or None)."""
    target = finding["target"]
    if action not in finding["actions"] and not (action == "startup_off" and member):
        raise Refused("That is not available for this item.")
    if action == "startup_off":
        path = next((m["file"] for m in finding["members"] if m["id"] == member), None)
        if not path:
            raise Refused("That startup item is no longer listed. Sweep again.")
        return startup_off(path)
    if action == "quit":
        return quit_app(target)
    if action == "trash":
        return trash_app(target)
    if action == "trash_file":
        return trash_file(target)
    if action == "fix":
        return fix_setting(target, folder)
    if action == "reveal":
        run("/usr/bin/open", "-R", target["path"])
        return "Shown in Finder.", None
    if action == "firewall":
        firewall(True)
        return "The Mac firewall is on.", {"op": "firewall_off"}
    if action == "block":
        return block(target)
    if action == "stop":
        return stop_program(target)
    if action == "update":
        return update(target)
    if action == "trash_folder":
        return "Moved %s to the Trash." % os.path.basename(target["path"]), put_in_trash(target["path"])
    if action in PANES:
        run("/usr/bin/open", "x-apple.systempreferences:com.apple.preference.security?" + PANES[action])
        return "Apple only lets you switch this one. The right page is open.", None
    if action == "guard":
        guard_on(folder)
        return "The guard is on. It starts with your next Claude Code session.", {"op": "guard_off", "folder": folder}
    if action == "dns":
        names = tools.dns_on()
        if not names:
            raise Refused("No connection was changed. macOS may need an admin account, or a custom DNS is already set.")
        return "Known trackers are blocked on %s." % ", ".join(names), {"op": "dns_off", "names": names}
    if action == "router":
        address = ipaddress.ip_address(target["router"])
        if address.version != 4 or not address.is_private:
            raise Refused("Your router was not found. Scan again.")
        subprocess.run(["/usr/bin/pbcopy"], input="94.140.14.14\n94.140.15.15", text=True)
        run("/usr/bin/open", "http://%s/" % address)
        return "Addresses copied and your router's page is open. Look for DNS there. Note the old values first.", None
    raise Refused("Unknown action.")


def reverse(undo):
    op = undo["op"]
    if op == "open":
        if run("/usr/bin/open", undo["path"])[0]:
            raise Refused("It could not be opened.")
        return "Opened it again."
    if op == "restore":
        if os.path.lexists(undo["to"]):
            raise Refused("Something is already in its old place, so it was left in the Trash.")
        try:
            os.rename(undo["from"], undo["to"])
        except OSError:
            raise Refused("macOS did not allow it. Open the Trash, right-click it and choose Put Back.")
        return "Put it back."
    if op == "startup_on":
        return startup_on(undo["path"], undo["was_running"])
    if op == "chmod":
        os.chmod(undo["path"], undo["mode"])
        return "Put the old file permissions back."
    if op == "file":
        with open(undo["path"], "rb") as f:
            if digest(f.read()) != undo["after"]:
                raise Refused("That file has changed since, so it was not overwritten. The old copy is at %s" % undo["backup"])
        with open(undo["backup"], "rb") as f:
            write_same_mode(undo["path"], f.read())
        return "Put the old settings back."
    if op == "firewall_off":
        firewall(False)
        return "The Mac firewall is off again."
    if op == "setting":
        from . import protect
        return protect.restore(undo)
    if op == "unblock":
        unblock(undo["hosts"])
        return "It is no longer blocked."
    if op == "guard_off":
        guard_off(undo["folder"])
        return "The guard is off."
    if op == "dns_off":
        left = tools.dns_off(undo["names"])
        if left:
            raise Refused("DNS on %s could not be changed back. Clear it in System Settings > Network." % ", ".join(left))
        return "Put the old DNS setting back."
    raise Refused("This cannot be undone from here.")
