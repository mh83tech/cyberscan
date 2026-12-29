"""Two helpers that change or install something, used only after a yes: ClamAV malware scan and tracker-blocking DNS."""
import glob
import hashlib
import os
import re
import shutil
import subprocess
import sys
import urllib.request

from .home import FILTER_DNS
from .system import admin, run

NETWORKSETUP = "/usr/sbin/networksetup"
UNSET = "There aren't any DNS Servers"


GITHUB = "https://github.com/"
# Official releases, pinned by content. A changed file is refused. (address, sha256, Apple team that must have signed it)
RELEASES = {
    "lulu": (GITHUB + "objective-see/LuLu/releases/download/v4.6.0/LuLu_4.6.0.dmg",
             "dae17df4829c0974376cba7d4340a6d69f0d54ab02e7f763cac81ba3f735c6f9", "VBG97UB4TA"),
    "blockblock": (GITHUB + "objective-see/BlockBlock/releases/download/v2.5.2/BlockBlock_2.5.2.zip",
                   "7e5a332a4da6a22e8b494418c3cac241d24b43176c8bfc4bb2ef8bdc640bd4c7", "VBG97UB4TA"),
    "oversight": (GITHUB + "objective-see/OverSight/releases/download/v2.4.0/OverSight_2.4.0.zip",
                  "2352214830d0c6c827b8e010d8dea59351dcba15019683a6e4686119174b99b9", "VBG97UB4TA"),
    "clamav": (GITHUB + "Cisco-Talos/clamav/releases/download/clamav-1.5.5/clamav-1.5.5.macos.universal.pkg",
               "b69eecbfc4eba394d7ee44b07abe9d0215801c14819465876b6e5c739205fb51", "DE8Y96K9QP"),
}


def fetch(folder, key):
    """Download a pinned release. Returns its path, or None if it is not exactly the expected file."""
    url, expected, _ = RELEASES[key]
    folder = os.path.join(folder, "downloads")
    os.makedirs(folder, mode=0o700, exist_ok=True)
    path, digest = os.path.join(folder, url.rsplit("/", 1)[1]), hashlib.sha256()
    try:
        with urllib.request.urlopen(url, timeout=60) as src, open(path, "wb") as dst:
            for block in iter(lambda: src.read(1 << 20), b""):
                digest.update(block)
                dst.write(block)
    except OSError as exc:
        print("   Download failed: %s" % exc)
        return None
    if digest.hexdigest() != expected:
        os.remove(path)
        print("   Refused: the download is not the expected file.")
        return None
    return path


def trusted(path, team, kind="exec"):
    """Apple must accept it, and it must be signed by the maker we expect."""
    code, out = run("/usr/sbin/spctl", "-a", "-vv", "-t", kind, path, timeout=60)
    return code == 0 and "source=Notarized Developer ID" in out and "(%s)" % team in out


def install(folder, key):
    """Download, verify and start one tool's own installer. True once it is in place or its installer is open."""
    path, team = fetch(folder, key), RELEASES[key][2]
    if not path:
        return False
    if key == "clamav":
        if not trusted(path, team, "install"):
            return False
        command = ["/usr/sbin/installer", "-pkg", path, "-target", "/"]
        ok = subprocess.run(["/usr/bin/sudo"] + command).returncode == 0 if sys.stdin.isatty() else admin(command)[0]
        return ok and bool(clamav())
    work = os.path.join(folder, "downloads", key)
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    if path.endswith(".zip"):
        run("/usr/bin/ditto", "-xk", path, work, timeout=60)
        apps = glob.glob(work + "/*.app")
        return bool(apps) and trusted(apps[0], team) and run("/usr/bin/open", apps[0])[0] == 0
    if run("/usr/bin/hdiutil", "attach", "-nobrowse", "-readonly", "-mountpoint", work, path, timeout=60)[0]:
        return False
    try:
        target = "/Applications/LuLu.app"
        if not trusted(work + "/LuLu.app", team) or run("/usr/bin/ditto", work + "/LuLu.app", target, timeout=60)[0]:
            return False
    finally:
        run("/usr/bin/hdiutil", "detach", work)
    return run("/usr/bin/open", target)[0] == 0


def clamav():
    return shutil.which("clamscan") or next((p for p in ("/usr/local/clamav/bin/clamscan", "/opt/homebrew/bin/clamscan",
                                                         "/usr/local/bin/clamscan")
                                             if os.path.exists(p)), None)


def malware_targets(full=False):
    home = os.path.expanduser("~")
    places = [home] if full else [home + "/Downloads", home + "/Desktop", home + "/Library/LaunchAgents"]
    return [p for p in places + ["/Applications", "/Library/LaunchAgents", "/Library/LaunchDaemons",
                                 "/Library/PrivilegedHelperTools"] if os.path.isdir(p)]


def malware_scan(folder, targets):
    """Update the virus list, then scan at the lowest priority. Reports only: never deletes or moves a file."""
    scanner = clamav()
    database = os.path.join(folder, "clamav")
    os.makedirs(database, mode=0o700, exist_ok=True)
    config = os.path.join(folder, "freshclam.conf")
    with open(config, "w") as f:
        f.write("DatabaseDirectory %s\nDatabaseMirror database.clamav.net\n" % database)
    fresh = subprocess.run([os.path.join(os.path.dirname(scanner), "freshclam"), "--config-file=" + config, "--quiet"])
    if not any(n.startswith(("main.", "daily.")) for n in os.listdir(database)):
        return {"ok": False, "infected": [], "files": 0, "why": "the virus list could not be downloaded"}
    p = subprocess.run(["/usr/bin/nice", "-n", "20", scanner, "--recursive", "--infected", "--stdout", "--database=" + database]
                       + targets, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
    files = re.search(r"Scanned files: (\d+)", p.stdout)
    errors = re.search(r"Total errors: (\d+)", p.stdout)
    return {"ok": p.returncode in (0, 1) and bool(files), "infected": re.findall(r"^(.+): (.+) FOUND$", p.stdout, re.M),
            "files": int(files.group(1)) if files else 0, "unread": int(errors.group(1)) if errors else 0,
            "why": "the scanner stopped early" if p.returncode not in (0, 1) else "",
            "old_list": fresh.returncode != 0}


def dns_services():
    """Real network connections using the router's DNS. A custom DNS (work, VPN, own filter) is always left alone."""
    _, out = run(NETWORKSETUP, "-listallnetworkservices")
    names = [n for n in out.splitlines()[1:] if n and not n.startswith("*")
             and re.search(r"wi-?fi|ethernet|\blan\b", n, re.I)]
    return [n for n in names if UNSET in run(NETWORKSETUP, "-getdnsservers", n)[1]]


def dns_on():
    """Returns the connections changed, so undo can put exactly those back."""
    return [n for n in dns_services() if run(NETWORKSETUP, "-setdnsservers", n, *FILTER_DNS)[0] == 0]


def dns_off(names):
    """Undo, but only where our own setting is still in place."""
    failed = []
    for name in names:
        if run(NETWORKSETUP, "-getdnsservers", name)[1].split() == list(FILTER_DNS):
            if run(NETWORKSETUP, "-setdnsservers", name, "Empty")[0] != 0:
                failed.append(name)
    return failed
