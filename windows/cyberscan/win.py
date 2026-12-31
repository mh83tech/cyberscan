"""Read-only checks of the running Windows 11 PC: installed apps, startup
items, live connections, protections, exposure, Defender and sensor history.

Everything degrades to "unknown / not checked" rather than a false clean:
off Windows (or when a cmdlet needs admin) the check says so.
"""
import csv
import io
import ipaddress
import json
import os
import re
import subprocess
import sys
import uuid

from .agents import FETCH_RUN, in_temp

IS_WINDOWS = sys.platform.startswith("win")
SYSTEM_DIRS = ("\\windows\\system32\\", "\\windows\\syswow64\\", "\\windows\\winsxs\\")


def run(cmd, timeout=30):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)


def powershell_json(script, timeout=60):
    """Run a PowerShell snippet that prints JSON. Returns parsed data or None."""
    if not IS_WINDOWS:
        return None
    code, out = run(["powershell.exe", "-NoProfile", "-NonInteractive",
                     "-ExecutionPolicy", "Bypass", "-Command", script], timeout=timeout)
    if code != 0 or not out.strip():
        return None
    try:
        return json.loads(out)
    except ValueError:
        return None


def _reg_values(hive, subkey):
    """{name: value} for one registry key, {} if absent/unavailable."""
    if not IS_WINDOWS:
        return {}
    try:
        import winreg
        roots = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}
        out = {}
        with winreg.OpenKey(roots[hive], subkey) as key:
            i = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(key, i)
                except OSError:
                    break
                out[name] = value
                i += 1
        return out
    except OSError:
        return {}


def _reg_subkeys(hive, subkey):
    if not IS_WINDOWS:
        return []
    try:
        import winreg
        roots = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}
        out = []
        with winreg.OpenKey(roots[hive], subkey) as key:
            i = 0
            while True:
                try:
                    out.append(winreg.EnumKey(key, i))
                except OSError:
                    break
                i += 1
        return out
    except OSError:
        return []


def _clean_path(value):
    text = os.path.expandvars(str(value or "")).strip().strip('"')
    text = re.sub(r",-?\d+$", "", text)  # DisplayIcon "path,0"
    return text


# ---------------------------------------------------------------- installed apps

UNINSTALL_KEYS = (
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
)


def registry_apps():
    apps = []
    for hive, base in UNINSTALL_KEYS:
        for sub in _reg_subkeys(hive, base):
            vals = _reg_values(hive, base + "\\" + sub)
            name = str(vals.get("DisplayName") or "").strip()
            if not name or vals.get("SystemComponent") == 1:
                continue
            if re.search(r"^(KB\d+|Update for|Security Update|Microsoft Visual C\+\+.*Redistributable.*Update)",
                         name, re.I):
                continue
            location = _clean_path(vals.get("InstallLocation"))
            icon = _clean_path(vals.get("DisplayIcon"))
            if not location and icon:
                location = os.path.dirname(icon)
            if not location or not os.path.isdir(location):
                continue
            apps.append({"name": name, "path": location, "id": sub,
                         "version": str(vals.get("DisplayVersion") or "?"),
                         "publisher": str(vals.get("Publisher") or ""),
                         "main_exe": icon if icon.lower().endswith(".exe") else ""})
    return apps


def folder_apps():
    """Apps that install per-user without a useful uninstall entry (Electron etc)."""
    home = os.path.expanduser("~")
    roots = [os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs"),
             os.path.join(os.environ.get("LOCALAPPDATA", ""), "AnthropicClaude"),
             os.path.join(os.environ.get("APPDATA", ""), "npm", "node_modules")]
    apps = []
    for root in roots:
        if not root or not os.path.isdir(root):
            continue
        if root.endswith("node_modules"):
            continue  # packages command covers these; scanning all would double-count
        if os.path.basename(root) == "AnthropicClaude":
            apps.append({"name": "Claude (desktop)", "path": root, "id": "AnthropicClaude",
                         "version": "?", "publisher": "Anthropic", "main_exe": ""})
            continue
        try:
            names = sorted(os.listdir(root))
        except OSError:
            continue
        for name in names:
            path = os.path.join(root, name)
            if os.path.isdir(path) and not name.startswith("."):
                apps.append({"name": name, "path": path, "id": name, "version": "?",
                             "publisher": "", "main_exe": ""})
    return apps


def find_apps(extra=(), limit=140):
    found, seen = [], set()
    for app in registry_apps() + folder_apps():
        key = os.path.normcase(os.path.abspath(app["path"])).rstrip("\\/")
        # Skip the Windows folder itself and drive roots; they are not apps.
        if key in seen or len(key) < 4 or key.endswith(":\\windows"):
            continue
        seen.add(key)
        if not app["main_exe"]:
            app["main_exe"] = guess_main_exe(app)
        found.append(app)
    found.sort(key=lambda a: a["name"].lower())
    for path in extra:
        found.append({"name": os.path.basename(os.path.normpath(path)), "path": os.path.abspath(path),
                      "id": "", "version": "?", "publisher": "", "main_exe": ""})
    return found[:limit] if not extra else found


def guess_main_exe(app):
    folder = app["path"]
    try:
        exes = [os.path.join(folder, n) for n in os.listdir(folder)
                if n.lower().endswith(".exe") and os.path.isfile(os.path.join(folder, n))]
    except OSError:
        return ""
    if not exes:
        return ""
    name = re.sub(r"[^a-z0-9]", "", app["name"].lower())
    for exe in exes:
        stem = re.sub(r"[^a-z0-9]", "", os.path.splitext(os.path.basename(exe))[0].lower())
        if stem and (stem in name or name in stem):
            return exe
    exes.sort(key=lambda p: -os.path.getsize(p) if os.path.exists(p) else 0)
    return exes[0]


def signatures(paths):
    """{path: signer summary} via Authenticode, batched in one PowerShell call."""
    paths = [p for p in dict.fromkeys(paths) if p and os.path.isfile(p)]
    if not paths or not IS_WINDOWS:
        return {p: "unknown" for p in paths}
    script = (
        "$paths = @(" + ",".join("'" + p.replace("'", "''") + "'" for p in paths) + ");"
        "$out = foreach ($p in $paths) { try { $s = Get-AuthenticodeSignature -LiteralPath $p;"
        " [pscustomobject]@{path=$p; status=[string]$s.Status;"
        " signer=if ($s.SignerCertificate) { $s.SignerCertificate.Subject } else { '' }} }"
        " catch { [pscustomobject]@{path=$p; status='Error'; signer=''} } };"
        "$out | ConvertTo-Json -Compress"
    )
    data = powershell_json(script, timeout=120)
    if data is None:
        return {p: "unknown" for p in paths}
    if isinstance(data, dict):
        data = [data]
    out = {}
    for row in data:
        status = str(row.get("status") or "")
        signer = str(row.get("signer") or "")
        cn = re.search(r"CN=([^,]+)", signer)
        who = cn.group(1).strip().strip('"') if cn else signer[:60]
        if status == "Valid":
            out[row["path"]] = who or "signed (valid)"
        elif status == "NotSigned":
            out[row["path"]] = "none (no Authenticode signature)"
        elif status in ("HashMismatch", "NotTrusted", "UnknownError"):
            out[row["path"]] = "none that Windows trusts (%s%s)" % (status, ", calls itself " + who if who else "")
        else:
            out[row["path"]] = "unknown (%s)" % status if status else "unknown"
    return out


# ---------------------------------------------------------------- startup items

RUN_KEYS = (
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
)
SCRIPT_HOSTS = ("wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe")


def _startup_reasons(name, command):
    reasons = []
    low = command.lower()
    if in_temp(command):
        reasons.append("runs from a temporary, Downloads or Public folder")
    if FETCH_RUN.search(command):
        reasons.append("downloads or decodes code and runs it")
    if any(host in low for host in SCRIPT_HOSTS):
        reasons.append("starts through a script host (%s), a common hiding place"
                       % next(h for h in SCRIPT_HOSTS if h in low))
    if re.search(r"powershell(\.exe)?\b[^\"\n]*-(e|enc|encodedcommand)\b", low):
        reasons.append("runs encoded PowerShell, so you cannot read what it does")
    if re.search(r"\\appdata\\(local|roaming)\\[^\\]+\.(exe|dll|ps1|bat|vbs|js)\b", low):
        reasons.append("runs a loose program file from AppData")
    return reasons


def startup_items():
    items = []
    for hive, subkey in RUN_KEYS:
        for name, value in sorted(_reg_values(hive, subkey).items()):
            command = str(value)
            items.append({"name": name, "file": "%s\\%s" % (hive, subkey),
                          "program": command, "reasons": _startup_reasons(name, command)})
    folders = []
    if os.environ.get("APPDATA"):
        folders.append(os.path.join(os.environ["APPDATA"], "Microsoft", "Windows",
                                    "Start Menu", "Programs", "Startup"))
    if os.environ.get("ProgramData"):
        folders.append(os.path.join(os.environ["ProgramData"], "Microsoft", "Windows",
                                    "Start Menu", "Programs", "Startup"))
    for folder in folders:
        try:
            names = sorted(os.listdir(folder))
        except OSError:
            continue
        for name in names:
            if name.lower() == "desktop.ini":
                continue
            path = os.path.join(folder, name)
            items.append({"name": name, "file": path, "program": path,
                          "reasons": _startup_reasons(name, path)})
    return items


# ---------------------------------------------------------------- connections

def parse_netstat(text):
    """[(pid, remote host:port)] for established TCP to a public address."""
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[0].upper() == "TCP" and parts[3].upper() == "ESTABLISHED":
            remote, pid = parts[2], parts[4]
            host = remote.rsplit(":", 1)[0].strip("[]")
            try:
                ip = ipaddress.ip_address(host.split("%")[0])
            except ValueError:
                continue
            if ip.is_global and pid.isdigit():
                out.append((pid, remote))
    return out


def connections():
    if not IS_WINDOWS:
        return []
    _, out = run(["netstat.exe", "-ano", "-p", "TCP"])
    rows = parse_netstat(out)
    if not rows:
        return []
    pids = sorted({pid for pid, _ in rows})
    names = {}
    _, task = run(["tasklist.exe", "/fo", "csv", "/nh"])
    for row in csv.reader(io.StringIO(task)):
        if len(row) >= 2 and row[1].strip() in pids:
            names[row[1].strip()] = row[0].strip()
    paths = {}
    data = powershell_json(
        "Get-Process -Id @(%s) -ErrorAction SilentlyContinue | "
        "Select-Object Id,Path | ConvertTo-Json -Compress" % ",".join(pids), timeout=30)
    if isinstance(data, dict):
        data = [data]
    for row in data or []:
        if row.get("Path"):
            paths[str(row["Id"])] = row["Path"]
    grouped = {}
    for pid, remote in rows:
        program = paths.get(pid) or names.get(pid) or ("pid " + pid)
        grouped.setdefault(program, set()).add(remote)
    result = []
    for program, dests in grouped.items():
        reasons = []
        if in_temp(program):
            reasons.append("runs from a temporary, Downloads or Public folder")
        if any(host in program.lower() for host in SCRIPT_HOSTS):
            reasons.append("is a script host talking to the internet")
        result.append({"program": program, "destinations": sorted(dests), "reasons": reasons})
    return sorted(result, key=lambda c: (not c["reasons"], c["program"].lower()))


# ---------------------------------------------------------------- protections

def protections():
    """Name, on/off/None (unknown), and how to fix it."""
    if not IS_WINDOWS:
        return [{"name": "Windows protections", "on": None,
                 "fix": "run CyberScan on the Windows 11 PC to check these"}]
    script = r"""
$out = [ordered]@{}
try { $mp = Get-MpComputerStatus -ErrorAction Stop
  $out.defender = [bool]$mp.AntivirusEnabled; $out.realtime = [bool]$mp.RealTimeProtectionEnabled
  $out.tamper = [bool]$mp.IsTamperProtected } catch { $out.defender = $null }
try { $out.firewall = @((Get-NetFirewallProfile -ErrorAction Stop) |
  ForEach-Object { [pscustomobject]@{name=$_.Name; enabled=[bool]$_.Enabled} }) } catch { $out.firewall = $null }
try { $bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
  $out.bitlocker = [string]$bl.ProtectionStatus } catch { $out.bitlocker = $null }
try { $out.secureboot = [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { $out.secureboot = $null }
$out | ConvertTo-Json -Compress -Depth 4
"""
    data = powershell_json(script, timeout=60) or {}
    checks = []
    checks.append(("Microsoft Defender antivirus", data.get("defender"),
                   "Windows Security > Virus & threat protection"))
    checks.append(("Defender real-time protection", data.get("realtime"),
                   "Windows Security > Virus & threat protection > Real-time protection"))
    checks.append(("Defender tamper protection", data.get("tamper"),
                   "Windows Security > Virus & threat protection > Tamper Protection"))
    fw = data.get("firewall")
    if isinstance(fw, list) and fw:
        off = [p["name"] for p in fw if not p.get("enabled")]
        checks.append(("Windows Firewall (%s)" % (", ".join(off) + " profile off" if off else "all profiles"),
                       not off, "Shield turns it on, or Windows Security > Firewall"))
    else:
        checks.append(("Windows Firewall", None, "Windows Security > Firewall & network protection"))
    bl = data.get("bitlocker")
    checks.append(("Disk encryption (BitLocker, %s)" % (bl or "unknown"),
                   (bl == "On") if bl else None,
                   "Settings > Privacy & security > Device encryption / BitLocker"))
    checks.append(("Secure Boot", data.get("secureboot"),
                   "needs admin to read; check in UEFI/BIOS setup if this stays unknown"))
    uac = _reg_values("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Policies\System")
    checks.append(("User Account Control (UAC)", bool(uac.get("EnableLUA")) if uac else None,
                   "Control Panel > User Accounts > Change User Account Control settings"))
    rdp = _reg_values("HKLM", r"System\CurrentControlSet\Control\Terminal Server")
    if rdp:
        checks.append(("Remote Desktop off", rdp.get("fDenyTSConnections") == 1,
                       "Settings > System > Remote Desktop (turn off if you do not use it)"))
    return [{"name": n, "on": on, "fix": fix} for n, on, fix in checks]


def firewall_profiles():
    data = powershell_json(
        "Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json -Compress",
        timeout=30)
    if isinstance(data, dict):
        data = [data]
    return [{"name": str(r.get("Name")), "enabled": bool(r.get("Enabled"))} for r in data or []]


def other_security():
    if not IS_WINDOWS:
        return []
    data = powershell_json(
        "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct "
        "-ErrorAction SilentlyContinue | Select-Object displayName | ConvertTo-Json -Compress",
        timeout=30)
    if isinstance(data, dict):
        data = [data]
    return [str(r.get("displayName")) for r in data or [] if r.get("displayName")]


# ---------------------------------------------------------------- exposure

def mask(value):
    value = str(value).strip()
    return value[:2] + "*" * max(4, len(value) - 4) + value[-2:] if len(value) > 6 else "***"


def exposure(app_count=None):
    facts = []
    guid = _reg_values("HKLM", r"Software\Microsoft\Cryptography").get("MachineGuid")
    if guid:
        facts.append(("Hardware ID (MachineGuid)", mask(guid), True))
    if IS_WINDOWS:
        data = powershell_json(
            "$b = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue;"
            "$c = Get-CimInstance Win32_ComputerSystemProduct -ErrorAction SilentlyContinue;"
            "$o = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue;"
            "[pscustomobject]@{serial=$b.SerialNumber; uuid=$c.UUID; model=$c.Name;"
            " os=$o.Caption; build=$o.BuildNumber} | ConvertTo-Json -Compress", timeout=45) or {}
        if data.get("serial"):
            facts.append(("Computer serial number", mask(data["serial"]), True))
        if data.get("uuid"):
            facts.append(("Computer UUID", mask(data["uuid"]), True))
        if data.get("model"):
            facts.append(("Computer model", str(data["model"]), False))
        if data.get("os"):
            facts.append(("Windows version", "%s (build %s)" % (data["os"], data.get("build") or "?"), False))
    node = uuid.getnode()
    if node:
        mac = ":".join("%02x" % ((node >> shift) & 0xFF) for shift in (40, 32, 24, 16, 8, 0))
        facts.append(("Network adapter ID", mask(mac), True))
    if os.environ.get("COMPUTERNAME"):
        facts.append(("Computer name", mask(os.environ["COMPUTERNAME"]), True))
    if app_count is not None:
        facts.append(("Apps you have installed", "%d, by name" % app_count, False))
    return [{"what": w, "value": v, "identifies_you": i} for w, v, i in facts]


# ---------------------------------------------------------------- logs / sensors

def sensor_history():
    """Mic/camera last-use per app from the CapabilityAccessManager consent store."""
    out = []
    for kind in ("microphone", "webcam"):
        base = (r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
                "\\" + kind)
        for sub in _reg_subkeys("HKCU", base):
            if sub == "NonPackaged":
                for app in _reg_subkeys("HKCU", base + "\\NonPackaged"):
                    vals = _reg_values("HKCU", base + "\\NonPackaged\\" + app)
                    if vals.get("LastUsedTimeStop") == 0 and vals.get("LastUsedTimeStart"):
                        out.append({"app": app.replace("#", "\\"), "used": kind, "now": True})
                continue
            vals = _reg_values("HKCU", base + "\\" + sub)
            if vals.get("LastUsedTimeStop") == 0 and vals.get("LastUsedTimeStart"):
                out.append({"app": sub, "used": kind, "now": True})
    return out


def defender_history():
    if not IS_WINDOWS:
        return None
    data = powershell_json(
        "Get-MpThreatDetection -ErrorAction SilentlyContinue | Select-Object -First 20 "
        "ThreatID,InitialDetectionTime,ActionSuccess | ConvertTo-Json -Compress", timeout=45)
    if data is None:
        return None
    if isinstance(data, dict):
        data = [data]
    return [{"threat": str(r.get("ThreatID")), "when": str(r.get("InitialDetectionTime") or "")}
            for r in data]


def logs_report():
    sensors = sensor_history() if IS_WINDOWS else None
    threats = defender_history()
    out = ["# Activity look-back", ""]
    if sensors is None:
        out.append("**Not checked.** Run this on the Windows 11 PC.")
    elif sensors:
        out.append("**Using the mic or camera right now (or last use never closed):**")
        out += ["- %s used the %s" % (s["app"], s["used"]) for s in sensors]
    else:
        out.append("No app is recorded as currently using the microphone or camera.")
    out.append("")
    if threats is None:
        out.append("Defender detection history could not be read (it may need an admin account). "
                   "That is **not** the same as clean.")
    elif threats:
        out.append("**Defender detections on record:**")
        out += ["- threat %s at %s" % (t["threat"], t["when"]) for t in threats]
    else:
        out.append("Defender has no detections on record.")
    return "\n".join(out) + "\n", sensors, threats


def defender_scan(paths=None):
    """Quick scan, or a custom scan of given paths. Reports only; deletes nothing."""
    if not IS_WINDOWS:
        return 2, "Defender scan needs the Windows 11 PC."
    exe = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"),
                       "Windows Defender", "MpCmdRun.exe")
    if not os.path.isfile(exe):
        return 2, "MpCmdRun.exe not found; open Windows Security and run a scan there."
    if paths:
        lines, worst = [], 0
        for path in paths:
            code, out = run([exe, "-Scan", "-ScanType", "3", "-File", os.path.abspath(path),
                             "-DisableRemediation"], timeout=1800)
            lines.append("%s: %s" % (path, "threat found - see Windows Security" if code == 2
                                     else "no threat found" if code == 0 else "scan ended with code %d" % code))
            worst = max(worst, 3 if code == 2 else 2 if code else 0)
        return worst, "\n".join(lines)
    code, _ = run([exe, "-Scan", "-ScanType", "1", "-DisableRemediation"], timeout=1800)
    if code == 0:
        return 0, "Defender quick scan finished: no threat found. Nothing was deleted."
    if code == 2:
        return 3, "Defender found a threat. Open Windows Security > Protection history to decide."
    return 2, "Defender quick scan ended with code %d; check Windows Security." % code
