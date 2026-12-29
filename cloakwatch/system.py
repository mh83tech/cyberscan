"""Read-only checks of the running Mac: startup items, live connections, protections, exposure."""
import glob
import ipaddress
import os
import plistlib
import re
import shlex
import subprocess
from concurrent.futures import ThreadPoolExecutor

from .detect import signer

TEMP_DIRS = ("/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/Users/Shared/")
FETCH_RUN = re.compile(r"(curl|wget)[^|;]*[|;]\s*(ba|z)?sh|base64\s+(-d|-D|--decode)|osascript\s+-e", re.I)
SYSTEM = ("/System/", "/usr/bin/", "/usr/libexec/", "/usr/sbin/", "/bin/", "/sbin/")


def run(*cmd, timeout=20):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout)
        return p.returncode, p.stdout + p.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)


def admin(command, timeout=900):
    """Run one command as administrator through macOS's own password window. Returns (worked, cancelled)."""
    script = "on run argv\ndo shell script (item 1 of argv) with administrator privileges\nend run"
    code, out = run("/usr/bin/osascript", "-e", script, " ".join(shlex.quote(c) for c in command), timeout=timeout)
    return code == 0, "-128" in out


def in_temp(path):
    return path.startswith(TEMP_DIRS)


def unsigned(path):
    """Homebrew and node tools are normally unsigned, so they are not worth an alarm."""
    real = os.path.realpath(path)
    if real.startswith(("/opt/homebrew/", "/usr/local/Cellar/", os.path.expanduser("~/.nvm/"))):
        return False
    return signer(path).startswith("none")


def is_program(path):
    """True/False for a compiled program, None if this user may not read it."""
    try:
        with open(path, "rb") as f:
            return f.read(4) in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")
    except OSError:
        return None


def startup_items():
    items = []
    for folder in (os.path.expanduser("~/Library/LaunchAgents"), "/Library/LaunchAgents", "/Library/LaunchDaemons"):
        for path in sorted(glob.glob(folder + "/*.plist")):
            try:
                with open(path, "rb") as f:
                    data = plistlib.load(f)
                args = [str(a) for a in data.get("ProgramArguments") or []]
                program = str(data.get("Program") or (args[0] if args else ""))
            except Exception as exc:
                items.append({"name": os.path.basename(path), "file": path, "program": "", "reasons": [],
                              "unread": type(exc).__name__})
                continue
            reasons, line = [], " ".join(args)
            if any(in_temp(a) for a in [program] + args):
                reasons.append("runs from a temporary or shared folder")
            if FETCH_RUN.search(line):
                reasons.append("downloads or decodes code and runs it")
            item = {"name": str(data.get("Label") or os.path.basename(path)), "file": path, "program": program,
                    "reasons": reasons}
            if program.startswith("/") and os.path.isfile(program) and not program.startswith(SYSTEM):
                compiled = is_program(program)
                if compiled is None:
                    item["unread"] = "no permission to read the program"
                elif compiled and unsigned(program):
                    reasons.append("program has no developer signature")
            items.append(item)
    return items


def is_public(host):
    try:
        ip = ipaddress.ip_address(host.strip("[]").split("%")[0])
    except ValueError:
        return False
    return ip.is_global


def connections():
    """Programs with an open connection to the internet right now."""
    _, out = run("/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED", "-F", "pn")
    pids, pid = {}, None
    for line in out.splitlines():
        if line.startswith("p") and line[1:].isdigit():
            pid = line[1:]
        elif line.startswith("n") and "->" in line and pid:
            host, _, port = line.split("->", 1)[1].rpartition(":")
            if is_public(host):
                pids.setdefault(pid, set()).add("%s:%s" % (host, port))
    if not pids:
        return []
    _, out = run("/bin/ps", "-o", "pid=,comm=", "-p", ",".join(pids))
    programs = {}
    for line in out.splitlines():
        found = re.match(r"\s*(\d+)\s+(.+)$", line)
        if found and found.group(1) in pids:
            programs.setdefault(found.group(2).strip(), set()).update(pids[found.group(1)])

    def describe(item):
        path, hosts = item
        reasons = []
        if in_temp(path):
            reasons.append("runs from a temporary or shared folder")
        if path.startswith("/") and os.path.isfile(path) and not path.startswith(SYSTEM) and unsigned(path):
            reasons.append("program has no developer signature")
        return {"program": path, "destinations": sorted(hosts), "reasons": reasons}

    with ThreadPoolExecutor(8) as pool:
        return sorted(pool.map(describe, programs.items()), key=lambda c: (not c["reasons"], c["program"]))


def protections():
    """Name, on/off/None (unknown), and how to fix it."""
    checks = []
    _, out = run("/usr/bin/fdesetup", "status")
    checks.append(("Disk encryption (FileVault)", "is On" in out, "System Settings > Privacy & Security > FileVault"))
    _, out = run("/usr/sbin/spctl", "--status")
    checks.append(("App checks (Gatekeeper)", "assessments enabled" in out, "sudo spctl --master-enable"))
    _, out = run("/usr/bin/csrutil", "status")
    checks.append(("System protection (SIP)", "enabled" in out, "Restart in recovery mode and run: csrutil enable"))
    _, out = run("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate")
    checks.append(("Incoming firewall", "enabled" in out, "./run protect"))
    checks.append(("Outgoing firewall", outgoing_firewall() is not None, "./run protect"))
    return [{"name": n, "on": on, "fix": fix} for n, on, fix in checks]


def other_security():
    """Security products already here. Cloakwatch does not replace them."""
    _, out = run("/usr/bin/systemextensionsctl", "list")
    names = {"CrowdStrike Falcon": "com.crowdstrike", "SentinelOne": "com.sentinelone", "Microsoft Defender": "com.microsoft.wdav",
             "Jamf Protect": "com.jamf.protect", "BlockBlock": "com.objective-see.blockblock"}
    return [n for n, key in names.items() if key in out.lower()]


def outgoing_firewall():
    for name in ("LuLu", "Little Snitch", "Wiretap", "Radio Silence", "Vallum"):
        if os.path.isdir("/Applications/%s.app" % name):
            return name
    return None


def mask(value):
    value = value.strip()
    return value[:2] + "*" * max(4, len(value) - 4) + value[-2:] if len(value) > 6 else "***"


def exposure():
    """What an ordinary app can read here with no permission prompt. IDs are masked before they leave this function."""
    facts = []
    _, io = run("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
    for label, key in (("Computer serial number", "IOPlatformSerialNumber"), ("Hardware ID", "IOPlatformUUID")):
        found = re.search(r'"%s" = "([^"]+)"' % key, io)
        if found:
            facts.append((label, mask(found.group(1)), True))
    _, out = run("/usr/sbin/ioreg", "-rn", "AppleSmartBattery")
    found = re.search(r'"Serial" = "([^"]+)"', out)
    if found:
        facts.append(("Battery serial number", mask(found.group(1)), True))
    code, out = run("/usr/sbin/sysctl", "-n", "kern.bootsessionuuid")
    if code == 0:
        facts.append(("ID for this restart", mask(out), True))
    _, out = run("/sbin/ifconfig", "en0")
    found = re.search(r"ether ([0-9a-f:]{17})", out)
    if found:
        facts.append(("Network adapter ID", mask(found.group(1)), True))
    _, out = run("/usr/sbin/ioreg", "-c", "IOHIDSystem", "-rd1")
    found = re.search(r'"HIDIdleTime" = (\d+)', out)
    if found:
        facts.append(("Seconds since you last touched the computer", str(int(found.group(1)) // 10 ** 9), False))
    _, out = run("/bin/ps", "-axo", "comm=")
    facts.append(("Programs you are running", "%d, by name" % len(set(out.splitlines())), False))
    apps = [a for a in glob.glob("/Applications/*.app")]
    facts.append(("Apps you have installed", "%d, by name" % len(apps), False))
    code, out = run("/usr/sbin/sysctl", "-n", "hw.model")
    if code == 0:
        facts.append(("Mac model", out.strip(), False))
    return [{"what": w, "value": v, "identifies_you": i} for w, v, i in facts]
