"""Find cloaked payloads in installed apps. Reads files only; never runs app code.

The rule is based on what a hidden payload has to look like, not on any product name:
encrypted bytes are uniformly random and carry no recognisable file format.
"""
import base64
import binascii
import hashlib
import json
import math
import os
import plistlib
import re
import struct
import subprocess
from collections import Counter

MIN_SIZE = 4096
SAMPLE = 1 << 20
CODE_EXT = (".js", ".mjs", ".cjs", ".jsc")

MAGIC = (
    b"wOF2", b"wOFF", b"\x89PNG", b"PK\x03\x04", b"PK\x05\x06", b"\xff\xd8\xff", b"GIF8", b"RIFF", b"\x1f\x8b",
    b"OggS", b"ID3", b"\xff\xfb", b"\xff\xf3", b"\xff\xf1", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe", b"MZ", b"\x7fELF", b"\x28\xb5\x2f\xfd", b"BZh", b"%PDF", b"\x00asm", b"icns",
    b"\x00\x00\x01\x00", b"\xfd7zXZ", b"\x00\x01\x00\x00", b"OTTO", b"\x1a\x45\xdf\xa3", b"fLaC", b"bplist",
    b"BOMStore", b"7z\xbc\xaf", b"\x04\x22\x4d\x18", b"bvx", b"!<arch>", b"xar!", b"FORM", b"caff", b"SQLite",
    b"Cr24", b"II*\x00", b"MM\x00*", b"glTF", b"NIBArchive",
)

# Strings that let an app recognise this machine or watch the person using it.
CAPABILITIES = {
    "computer serial number": rb"IOPlatformSerialNumber",
    "hardware ID": rb"IOPlatformUUID|gethostuuid|MachineGuid|/etc/machine-id",
    "logic board or chip ID": rb"mlb-serial-number|unique-chip-id",
    "restart ID": rb"kern\.bootsessionuuid|/random/boot_id",
    "time since you last touched the computer": rb"HIDIdleTime|getSystemIdleTime|CGEventSourceSecondsSinceLastEventType",
    "whether your screen is locked": rb"CGSSessionScreenIsLocked",
    "key press and mouse activity": rb"CGEventTapCreate|[\"'`]input-event[\"'`]|addGlobalMonitorForEvents",
    "list of running programs": rb"proc_listallpids|proc_listpids|runningApplications",
    "screen contents": rb"CGWindowListCreateImage|SCScreenshotManager|SCStream\b",
    "debugger detection": rb"P_TRACED|inspector\.url\(\)|CheckRemoteDebuggerPresent",
}
CAP_RE = {k: re.compile(v) for k, v in CAPABILITIES.items()}
# The longest plain word in each alternative. If none is in the file, the pattern cannot match.
CAP_WORDS = {k: [max(re.findall(rb"[A-Za-z/-]{4,}", part), key=len) for part in v.split(b"|")] for k, v in CAPABILITIES.items()}
# Compressed tables from public libraries, matched by exact content so the name cannot be borrowed.
KNOWN_PUBLIC = {
    "90b02ee1703d7e9c3caf8721e425bbaac14222153f143e63efdf0ecb26c76daa",  # unicode-properties
    "ca8d200ef8da765eecfb22ce8b4e0a79e26193b37b1551906f6b69cedd12c7e5",  # brotli
}
B64_RE = re.compile(rb"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{8192,}={0,2}")


def entropy(data):
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values()) if n else 0.0


def looks_random(data):
    """True if bytes are statistically indistinguishable from encrypted data.

    Chi-square over 256 byte values: random data scores about 255 +/- 23. Compressed
    data nearly always scores far higher, which separates 'locked' from 'zipped'.
    """
    data = data[64:64 + SAMPLE]  # skip any small header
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


def opaque_reason(data):
    if len(data) < MIN_SIZE:
        return None
    if data.startswith(MAGIC) or data[4:8] == b"ftyp":
        return disguise(data)
    return "encrypted, with no recognisable file type" if looks_random(data) else None


def asar_members(path, fake=None):
    """Yield (name, bytes) from an Electron archive. Impossible entries are appended to `fake`, not read."""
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
                    yield full, f.read(size)


def bundle_files(app, fake=None):
    """Yield (relative name, bytes) for every regular file in the app, looking inside asar archives."""
    if os.path.isfile(app):
        with open(app, "rb") as f:
            yield os.path.basename(app), f.read(512 << 20)
        return
    for root, dirs, files in os.walk(app):
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d)) and d != "_CodeSignature"]
        for name in files:
            full = os.path.join(root, name)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            rel = os.path.relpath(full, app)
            if name.endswith(".asar"):
                for member, data in asar_members(full, fake):
                    yield rel + member, data
            elif os.path.getsize(full) >= 64:
                with open(full, "rb") as f:
                    yield rel, f.read(64 << 20)


def is_code(name, data):
    return name.endswith(CODE_EXT) or data[:4] in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")


def apple_issued(path):
    """Anyone can make a certificate with any name. Only one issued by Apple says who the maker is."""
    try:
        p = subprocess.run(["/usr/bin/codesign", "--verify", "--ignore-resources", "-R", "=anchor apple generic", path],
                           capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return True  # could not test, so do not accuse
    return "failed to satisfy" not in p.stderr


def signer(path):
    try:
        out = subprocess.run(["/usr/bin/codesign", "-dv", "--verbose=2", path], capture_output=True, text=True,
                             timeout=20).stderr
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    found = re.search(r"^Authority=(.+)$", out, re.M)
    if found:
        return found.group(1) if apple_issued(path) else 'none that Apple recognises (it calls itself "%s")' % found.group(1)[:60]
    if "Signature=adhoc" in out:
        return "none (self-made signature)"
    return "none" if "not signed" in out else "unknown"


APPLE = ('=anchor apple or (anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] exists '
         'and identifier "com.apple.dt.Xcode")')


def made_by_apple(app):
    """True only if the signature itself proves Apple made it; a name or bundle ID alone is not enough."""
    try:
        return subprocess.run(["/usr/bin/codesign", "--verify", "--ignore-resources", "-R", APPLE, app],
                              capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def program_root(path):
    """What to scan for a command line tool: its npm package folder, or the single program file."""
    real = os.path.realpath(path)
    folder = os.path.dirname(real)
    while "node_modules" in folder and os.path.basename(folder) != "node_modules":
        if os.path.isfile(os.path.join(folder, "package.json")):
            return folder
        folder = os.path.dirname(folder)
    return real


def program_info(path):
    root, version = program_root(path), None
    try:
        with open(os.path.join(root, "package.json")) as f:
            version = json.load(f).get("version")
    except (OSError, ValueError, AttributeError):
        found = re.search(r"\d+\.\d+\.\d+", root)
        version = found.group() if found else None
    return {"name": os.path.basename(path) + " (command line)", "path": path, "id": "", "version": str(version or "?")}


def app_info(app):
    if not app.endswith(".app"):
        return program_info(app)
    try:
        with open(os.path.join(app, "Contents/Info.plist"), "rb") as f:
            info = plistlib.load(f)
    except Exception:
        info = {}
    return {"name": os.path.basename(app)[:-4], "path": app, "id": info.get("CFBundleIdentifier", ""),
            "version": str(info.get("CFBundleShortVersionString") or info.get("CFBundleVersion") or "?")}


def scan_app(app):
    """Hidden files, plus known fingerprinting and tracking code."""
    from . import trackers
    result = scan_files(app)
    result["trackers"] = [] if result.get("skipped") else trackers.find(app, result.get("id") or "")
    return result


def scan_files(app):
    result = app_info(app)
    single = not app.endswith(".app")
    if single:
        app = program_root(app)
    script = single and (os.path.isdir(app) or not is_code("", open(app, "rb").read(4)))
    result.update(signer="not signed (normal for a script package)" if script else signer(app), locked=[], capabilities={}, errors=[], files=0)
    result["skipped"] = not single and made_by_apple(app)
    if result["skipped"]:
        result["fake_entries"] = 0
        return result
    opaque, caps, fake = {}, {}, []
    try:
        for name, data in bundle_files(app, fake):
            result["files"] += 1
            if is_code(name, data):
                for cap, pattern in CAP_RE.items():
                    if cap not in caps and any(w in data for w in CAP_WORDS[cap]) and pattern.search(data):
                        caps[cap] = name
                if single or name.endswith(CODE_EXT[:3]):
                    for match in B64_RE.finditer(data):
                        try:
                            raw = base64.b64decode(match.group()[:len(match.group()) // 4 * 4])
                        except binascii.Error:
                            continue
                        if hashlib.sha256(raw).hexdigest() not in KNOWN_PUBLIC and opaque_reason(raw):
                            key = "%s @%d" % (name, match.start())
                            opaque[key] = {"file": key, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                                           "why": "encrypted block written inside program code", "opened_by": [name]}
                continue
            why = opaque_reason(data)
            if why:
                opaque[name] = {"file": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                                "why": why, "opened_by": []}
        wanted = {os.path.basename(n).encode(): n for n in opaque if " @" not in n}
        if wanted:  # second pass only when something was found: which code mentions the locked file?
            for name, data in bundle_files(app):
                if is_code(name, data):
                    for base, target in wanted.items():
                        if base in data:
                            opaque[target]["opened_by"].append(name)
    except (OSError, ValueError, KeyError, RecursionError) as exc:
        result["errors"].append("%s: %s" % (type(exc).__name__, exc))
    result["locked"] = sorted(opaque.values(), key=lambda o: (not o["opened_by"], o["file"]))
    result["capabilities"] = caps
    result["fake_entries"] = len(fake)
    return result


def find_apps(extra=()):
    found = []
    for base in ("/Applications", "/Applications/Utilities", os.path.expanduser("~/Applications")):
        if os.path.isdir(base):
            found += [os.path.join(base, n) for n in sorted(os.listdir(base)) if n.endswith(".app")]
    return found + [os.path.abspath(e) for e in extra]


def compare(old, new):
    """What an update added: new locked files and new device-reading abilities."""
    before = {(o["file"], o["sha256"]) for o in old.get("locked", [])}
    names = {o["file"] for o in old.get("locked", [])}
    return {
        "locked_new": [o for o in new["locked"] if o["file"] not in names],
        "locked_changed": [o for o in new["locked"] if o["file"] in names and (o["file"], o["sha256"]) not in before],
        "capabilities_new": sorted(set(new["capabilities"]) - set(old.get("capabilities", {}))),
        "signer_changed": old.get("signer") not in (None, "unknown", new["signer"]) and new["signer"] != "unknown",
    }
