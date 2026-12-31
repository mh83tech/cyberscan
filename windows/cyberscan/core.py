"""Find cloaked payloads in installed Windows apps. Reads files only; never runs app code.

Adapted from upstream cloakwatch/detect.py + trackers.py (MIT, see LICENSE/NOTICE).
The rule is based on what a hidden payload has to look like, not on any product name:
encrypted bytes are uniformly random and carry no recognisable file format.

Windows differences: PE (.exe/.dll/.node) is code, Electron app.asar is unpacked in
memory, per-app file/byte caps keep a Program Files scan finite, and a truncated
scan is reported as truncated - never as clean.
"""
import base64
import binascii
import hashlib
import json
import math
import os
import re
import struct
from collections import Counter

MIN_SIZE = 4096
SAMPLE = 1 << 20
CODE_EXT = (".js", ".mjs", ".cjs", ".jsc")
TEXT_EXT = CODE_EXT + (".html", ".htm", ".json", ".txt", ".xml", ".config")
PE_EXT = (".exe", ".dll", ".node", ".sys", ".ocx", ".cpl", ".scr")
# Extensions whose contents are expected to be compressed/binary media or data.
# They are still checked for a disguised header where that applies (png/jpg/font),
# but are not flagged merely for looking random.
SKIP_OPAQUE_EXT = (
    ".pak", ".zip", ".7z", ".rar", ".gz", ".xz", ".bz2", ".cab", ".msi", ".nupkg",
    ".mp3", ".mp4", ".m4a", ".ogg", ".wav", ".flac", ".webm", ".mkv", ".avi",
    ".db", ".sqlite", ".sqlite3", ".mdb", ".idx", ".pack", ".wasm", ".pyc",
    ".ico", ".cur", ".bmp", ".gif", ".webp", ".avif", ".tif", ".tiff",
    ".pdf", ".chm", ".hlp", ".mui", ".cat", ".tlb", ".winmd", ".dat-wal",
)
DISGUISE_EXT = (".png", ".jpg", ".jpeg", ".woff", ".woff2")
MAX_FILES_PER_APP = 6000
MAX_BYTES_PER_APP = 900 << 20
MAX_FILE_READ = 64 << 20

MAGIC = (
    b"wOF2", b"wOFF", b"\x89PNG", b"PK\x03\x04", b"PK\x05\x06", b"\xff\xd8\xff", b"GIF8", b"RIFF", b"\x1f\x8b",
    b"OggS", b"ID3", b"\xff\xfb", b"\xff\xf3", b"\xff\xf1", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe", b"MZ", b"\x7fELF", b"\x28\xb5\x2f\xfd", b"BZh", b"%PDF", b"\x00asm", b"icns",
    b"\x00\x00\x01\x00", b"\xfd7zXZ", b"\x00\x01\x00\x00", b"OTTO", b"\x1a\x45\xdf\xa3", b"fLaC", b"bplist",
    b"BOMStore", b"7z\xbc\xaf", b"\x04\x22\x4d\x18", b"bvx", b"!<arch>", b"xar!", b"FORM", b"caff", b"SQLite",
    b"Cr24", b"II*\x00", b"MM\x00*", b"glTF", b"NIBArchive", b"MSCF", b"Rar!", b"\x00\x00\x00\x18ftyp",
    b"\x00\x00\x00\x20ftyp", b"true", b"ttcf", b"\x00\x01\x00\x00",
)

# Strings that let an app recognise this machine or watch the person using it.
CAPABILITIES = {
    "hardware ID (MachineGuid)": rb"MachineGuid|IOPlatformUUID|gethostuuid|/etc/machine-id",
    "computer serial number": rb"Win32_BIOS|IOPlatformSerialNumber|SerialNumber.{0,40}BIOS",
    "volume / disk serial": rb"GetVolumeInformation|volumeSerialNumber",
    "time since you last touched the computer": rb"GetLastInputInfo|HIDIdleTime|getSystemIdleTime",
    "key press and mouse activity": rb"GetAsyncKeyState|SetWindowsHookEx|WH_KEYBOARD|addGlobalMonitorForEvents",
    "list of running programs": rb"CreateToolhelp32Snapshot|EnumProcesses|runningApplications",
    "screen contents": rb"BitBlt|PrintWindow|DesktopDuplication|CGWindowListCreateImage|SCScreenshotManager",
    "webcam or microphone": rb"MediaCapture|VideoCaptureDevice|AudioCapture|getUserMedia",
    "debugger detection": rb"IsDebuggerPresent|CheckRemoteDebuggerPresent|P_TRACED",
    "browser cookies / saved logins": rb"Login Data|Cookies\.binarycookies|logins\.json|Local State",
}
CAP_RE = {k: re.compile(v) for k, v in CAPABILITIES.items()}
CAP_WORDS = {k: [max(re.findall(rb"[A-Za-z/ -]{4,}", part), key=len) for part in v.split(b"|")]
             for k, v in CAPABILITIES.items()}
# Compressed tables from public libraries, matched by exact content so the name cannot be borrowed.
KNOWN_PUBLIC = {
    "90b02ee1703d7e9c3caf8721e425bbaac14222153f143e63efdf0ecb26c76daa",  # unicode-properties
    "ca8d200ef8da765eecfb22ce8b4e0a79e26193b37b1551906f6b69cedd12c7e5",  # brotli
}
B64_RE = re.compile(rb"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{8192,}={0,2}")

# Known device fingerprinting / session-replay / usage tracking code inside apps.
# Finding the code shows an app is able to contact that company; it does not show
# what was sent. kind: device = can recognise this PC again, record = can replay
# what you do in the app, usage = counts what you use.
KNOWN_TRACKERS = (
    ("Sift", "device", ("cdn.sift.com", "cdn.siftscience.com", "hexagon-analytics.com", "hexagon-cdn.com", "s-cdn.anthropic.com")),
    ("Fingerprint", "device", ("fpcdn.io", "fpjs.io", "api.fpjs.io", "fpnpmcdn.net")),
    ("ThreatMetrix", "device", ("h.online-metrix.net", "online-metrix.net")),
    ("iovation", "device", ("mpsnare.iesnare.com", "ci-mpsnare.iovation.com")),
    ("HUMAN", "device", ("client.perimeterx.net", "client.px-cloud.net", "client.px-cdn.net")),
    ("DataDome", "device", ("js.datadome.co", "api-js.datadome.co")),
    ("SEON", "device", ("cdn.seondf.com", "seondf.com")),
    ("Riskified", "device", ("beacon.riskified.com",)),
    ("Signifyd", "device", ("cdn-scripts.signifyd.com",)),
    ("FullStory", "record", ("edge.fullstory.com", "rs.fullstory.com")),
    ("Hotjar", "record", ("static.hotjar.com", "script.hotjar.com")),
    ("LogRocket", "record", ("cdn.logrocket.io", "cdn.lr-ingest.io", "r.lr-ingest.io")),
    ("Mouseflow", "record", ("cdn.mouseflow.com",)),
    ("Smartlook", "record", ("web-sdk.smartlook.com", "rec.smartlook.com")),
    ("Microsoft Clarity", "record", ("www.clarity.ms",)),
    ("Segment", "usage", ("api.segment.io", "cdn.segment.com")),
    ("Mixpanel", "usage", ("api.mixpanel.com", "api-js.mixpanel.com")),
    ("Amplitude", "usage", ("api.amplitude.com", "api2.amplitude.com")),
    ("PostHog", "usage", ("app.posthog.com", "us.i.posthog.com", "eu.i.posthog.com")),
    ("Google Analytics", "usage", ("www.google-analytics.com", "ssl.google-analytics.com")),
)
NAMED_TRACKERS = (
    ("Umber Finch", re.compile(rb"umber[-_ ]?finch", re.I), (b"umber", b"Umber", b"UMBER")),
    ("Glistening Summit", re.compile(rb"glistening[-_ ]?summit", re.I), (b"glistening", b"Glistening", b"GLISTENING")),
)
TRACKER_KIND = {company: kind for company, kind, _ in KNOWN_TRACKERS}
TRACKER_ADDRESSES = {company: hosts for company, _, hosts in KNOWN_TRACKERS}
# Browsers carry lists of trackers in order to block them.
BROWSER_NAMES = ("chrome", "firefox", "brave", "msedge", "edge", "opera", "vivaldi", "duckduckgo", "tor browser", "arc", "zen")
REFERENCE_WORDS = (b"totalExecutionTime", b"totalOccurrences")
_HOST_PART = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-"


def entropy(data):
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values()) if n else 0.0


def looks_random(data):
    """True if bytes are statistically indistinguishable from encrypted data.

    Chi-square over 256 byte values: random data scores about 255 +/- 23.
    Compressed data nearly always scores far higher.
    """
    data = data[64:64 + SAMPLE]
    n = len(data)
    if n < MIN_SIZE - 64:
        return False
    counts = Counter(data)
    expected = n / 256
    chi2 = sum((counts.get(i, 0) - expected) ** 2 for i in range(256)) / expected
    return chi2 < 370


def disguise(data):
    """Return why a file that claims a known format is not really that format, else None."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        pos = 8
        while pos + 12 <= len(data):
            size, kind = struct.unpack(">I4s", data[pos:pos + 8])
            pos += 12 + size
            if kind == b"IEND":
                tail = data[pos:]
                return "encrypted data hidden after the end of an image" if looks_random(tail) else None
        return "claims to be an image but is not a valid one" if looks_random(data) else None
    if data[:4] in (b"wOF2", b"wOFF") and len(data) >= 12:
        size = struct.unpack(">I", data[8:12])[0]
        if size != len(data) and looks_random(data[size:] if size < len(data) else data):
            return "claims to be a font but carries extra encrypted data"
    if data.startswith(b"\xff\xd8\xff"):
        end = data.rfind(b"\xff\xd9")
        if end > 0 and looks_random(data[end + 2:]):
            return "encrypted data hidden after the end of an image"
    return None


def opaque_reason(data, name=""):
    if len(data) < MIN_SIZE:
        return None
    if data.startswith(MAGIC) or data[4:8] == b"ftyp":
        return disguise(data)
    if name.lower().endswith(SKIP_OPAQUE_EXT):
        return None
    return "encrypted, with no recognisable file type" if looks_random(data) else None


def asar_members(path, fake=None):
    """Yield (name, bytes) from an Electron archive. Impossible entries go to `fake`."""
    total = os.path.getsize(path)
    with open(path, "rb") as f:
        head = f.read(16)
        if len(head) < 16:
            raise ValueError("archive too short")
        _, hsize, _, jsize = struct.unpack("<4I", head)
        if jsize > total:
            raise ValueError("bad archive header")
        tree = json.loads(f.read(jsize))
        base = 8 + hsize
        stack = [("", tree)]
        while stack:
            prefix, node = stack.pop()
            for name, entry in node.get("files", {}).items():
                full = prefix + "/" + name
                if "files" in entry:
                    stack.append((full, entry))
                elif "offset" in entry and not entry.get("unpacked"):
                    start, size = base + int(entry["offset"]), int(entry.get("size", 0))
                    if start + size > total:
                        if fake is not None:
                            fake.append(full)
                        continue
                    f.seek(start)
                    yield full, f.read(min(size, MAX_FILE_READ))


def _wanted(name):
    low = name.lower()
    if low.endswith(".asar"):
        return True
    if low.endswith(CODE_EXT + TEXT_EXT + PE_EXT + DISGUISE_EXT):
        return True
    if low.endswith(SKIP_OPAQUE_EXT):
        return False
    # Unknown / no extension / .dat / .bin / .blob etc: the locked-file candidates.
    return True


def bundle_files(app, fake=None, stats=None):
    """Yield (relative name, bytes) for files worth checking, looking inside asar.

    stats, if given, is a dict updated with files/bytes/truncated so a capped
    scan is never reported as a complete one.
    """
    if stats is None:
        stats = {}
    stats.setdefault("files", 0)
    stats.setdefault("bytes", 0)
    stats.setdefault("truncated", False)
    if os.path.isfile(app):
        with open(app, "rb") as f:
            data = f.read(MAX_FILE_READ)
        stats["files"] += 1
        stats["bytes"] += len(data)
        yield os.path.basename(app), data
        return
    for root, dirs, files in os.walk(app):
        # Do not follow junctions/symlinks out of the app folder.
        dirs[:] = [d for d in dirs
                   if not os.path.islink(os.path.join(root, d))
                   and d.lower() not in ("$recycle.bin", "system volume information")]
        for name in files:
            if stats["files"] >= MAX_FILES_PER_APP or stats["bytes"] >= MAX_BYTES_PER_APP:
                stats["truncated"] = True
                return
            full = os.path.join(root, name)
            try:
                if os.path.islink(full) or not os.path.isfile(full):
                    continue
                size = os.path.getsize(full)
            except OSError:
                continue
            # Small code/text files still matter: a 20-byte main.js naming a
            # locked file is what turns "unclear" into "cannot be inspected".
            if not _wanted(name) or (size < 64 and not name.lower().endswith(CODE_EXT + TEXT_EXT)):
                continue
            rel = os.path.relpath(full, app)
            try:
                if name.lower().endswith(".asar"):
                    for member, data in asar_members(full, fake):
                        if stats["files"] >= MAX_FILES_PER_APP or stats["bytes"] >= MAX_BYTES_PER_APP:
                            stats["truncated"] = True
                            return
                        stats["files"] += 1
                        stats["bytes"] += len(data)
                        yield rel + member, data
                else:
                    with open(full, "rb") as f:
                        data = f.read(MAX_FILE_READ)
                    stats["files"] += 1
                    stats["bytes"] += len(data)
                    yield rel, data
            except (OSError, ValueError, KeyError, RecursionError):
                if fake is not None:
                    fake.append(rel + " (could not be opened)")


def is_code(name, data):
    low = name.lower()
    return low.endswith(CODE_EXT) or low.endswith(PE_EXT) or data[:2] == b"MZ" \
        or data[:4] in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\x7fELF")


def whole_host(data, host):
    """True if the full address is there, not just the middle of a longer one."""
    at = data.find(host)
    while at >= 0:
        before, after = data[at - 1:at] if at else b"", data[at + len(host):at + len(host) + 1]
        if (not before or before not in _HOST_PART + b".") and (not after or after not in _HOST_PART):
            near = data[max(0, at - 3000):at + 3000]
            if not all(word in near for word in REFERENCE_WORDS):
                return True
        at = data.find(host, at + 1)
    return False


def trackers_in(name, data):
    low = name.lower()
    if not (low.endswith(TEXT_EXT) or low.endswith(PE_EXT) or data[:2] == b"MZ"):
        return []
    found = [(company, kind, host) for company, kind, hosts in KNOWN_TRACKERS
             for host in hosts if whole_host(data, host.encode())]
    if len({company for company, _, _ in found}) > 7:
        return []  # a block list, not a tracker
    return found + [(n, "device", "") for n, pattern, words in NAMED_TRACKERS
                    if any(w in data for w in words) and pattern.search(data)]


def program_root(path):
    """What to scan for a command-line tool: its npm package folder, or the file."""
    real = os.path.realpath(path)
    folder = os.path.dirname(real)
    while "node_modules" in folder and os.path.basename(folder) != "node_modules":
        if os.path.isfile(os.path.join(folder, "package.json")):
            return folder
        folder = os.path.dirname(folder)
    return real


def scan_app(app, info=None, signer="unknown"):
    """Hidden files, fingerprinting/tracking code and device-reading capabilities.

    info: {name, path, id, version, publisher, main_exe} from discovery (win.py).
    signer: Authenticode summary for the main exe, or "unknown" off Windows.
    """
    info = dict(info or {})
    path = info.get("path") or app
    result = {
        "name": info.get("name") or os.path.basename(os.path.normpath(path)),
        "path": path,
        "id": info.get("id") or "",
        "version": str(info.get("version") or "?"),
        "publisher": info.get("publisher") or "",
        "main_exe": info.get("main_exe") or "",
        "signer": signer,
        "locked": [], "capabilities": {}, "trackers": [], "errors": [],
        "files": 0, "bytes": 0, "truncated": False, "fake_entries": 0, "skipped": False,
    }
    scan_root = program_root(path) if os.path.isfile(path) else path
    opaque, caps, fake, trackers = {}, {}, [], {}
    stats = {}
    is_browser = any(b in result["name"].lower() for b in BROWSER_NAMES)
    try:
        for name, data in bundle_files(scan_root, fake, stats):
            if is_code(name, data) or name.lower().endswith(TEXT_EXT):
                for cap, pattern in CAP_RE.items():
                    if cap not in caps and any(w in data for w in CAP_WORDS[cap]) and pattern.search(data):
                        caps[cap] = name
                if not is_browser:
                    for company, kind, host in trackers_in(name, data):
                        row = trackers.setdefault(company, {"company": company, "kind": kind, "hosts": [], "files": []})
                        if host and host not in row["hosts"]:
                            row["hosts"].append(host)
                        if name not in row["files"] and len(row["files"]) < 3:
                            row["files"].append(name)
                if name.lower().endswith(CODE_EXT[:3]):
                    for match in B64_RE.finditer(data):
                        try:
                            raw = base64.b64decode(match.group()[:len(match.group()) // 4 * 4])
                        except binascii.Error:
                            continue
                        if hashlib.sha256(raw).hexdigest() not in KNOWN_PUBLIC and opaque_reason(raw):
                            key = "%s @%d" % (name, match.start())
                            opaque[key] = {"file": key, "size": len(raw),
                                           "sha256": hashlib.sha256(raw).hexdigest(),
                                           "why": "encrypted block written inside program code",
                                           "opened_by": [name]}
                # Code files themselves are not "locked files" - a PE/JS file is
                # inspectable in principle, however obfuscated.
                continue
            why = opaque_reason(data, name)
            if why:
                opaque[name] = {"file": name, "size": len(data),
                                "sha256": hashlib.sha256(data).hexdigest(),
                                "why": why, "opened_by": []}
        wanted = {os.path.basename(n).encode(): n for n in opaque if " @" not in n}
        if wanted:  # second pass only when something was found
            stats2 = {}
            for name, data in bundle_files(scan_root, None, stats2):
                if is_code(name, data):
                    for base, target in wanted.items():
                        if base and base in data and name not in opaque[target]["opened_by"]:
                            opaque[target]["opened_by"].append(name)
    except (OSError, ValueError, KeyError, RecursionError) as exc:
        result["errors"].append("%s: %s" % (type(exc).__name__, exc))
    result["files"] = stats.get("files", 0)
    result["bytes"] = stats.get("bytes", 0)
    result["truncated"] = bool(stats.get("truncated"))
    result["locked"] = sorted(opaque.values(), key=lambda o: (not o["opened_by"], o["file"]))
    result["capabilities"] = caps
    result["trackers"] = sorted(trackers.values(), key=lambda r: r["company"])
    result["fake_entries"] = len(fake)
    if fake:
        result["errors"].append("%d archive entries could not be inspected" % len(fake))
    return result


def grade(result):
    """bad = the app's own code names a locked file, or a booby-trapped archive.
    unsure = locked file nobody names, unsigned, unreadable, or scan truncated."""
    if result.get("skipped"):
        return "ok"
    if any(o["opened_by"] for o in result["locked"]) or result.get("fake_entries"):
        return "bad"
    if result["locked"] or result["errors"] or result.get("truncated") or not result["files"] \
            or str(result.get("signer", "")).startswith("none"):
        return "unsure"
    return "ok"


def compare(old, new):
    """What an update added: new locked files and new device-reading abilities."""
    before = {(o["file"], o["sha256"]) for o in old.get("locked", [])}
    names = {o["file"] for o in old.get("locked", [])}
    return {
        "locked_new": [o for o in new["locked"] if o["file"] not in names],
        "locked_changed": [o for o in new["locked"]
                           if o["file"] in names and (o["file"], o["sha256"]) not in before],
        "capabilities_new": sorted(set(new["capabilities"]) - set(old.get("capabilities", {}))),
        "signer_changed": old.get("signer") not in (None, "unknown", new["signer"])
        and new["signer"] != "unknown",
    }
