"""Look back through macOS's own logs for things a scan at one moment can miss. Read-only.

macOS lets only admin accounts read the main log, so "could not look" is always reported, never shown as clean.
"""
import datetime
import json
import plistlib
import re
import subprocess

RECEIPTS = "/Library/Receipts/InstallHistory.plist"
SENSORS = {"mic": "microphone", "cam": "camera", "scr": "screen recording", "aud": "system audio"}
XPROTECT = 'subsystem BEGINSWITH "com.apple.XProtectFramework" AND category BEGINSWITH "XPEvent"'
ACTIVITY = ('subsystem == "com.apple.controlcenter" AND category == "sensor-indicators" AND '
            'eventMessage BEGINSWITH "Active activity attributions changed to"')


UNFINISHED = "PluginCanceled"


def query(predicate, hours):
    """Log entries as dicts, or None if the log could not be read."""
    try:
        p = subprocess.run(["/usr/bin/nice", "-n", "15", "/usr/bin/log", "show", "--info", "--style", "ndjson", "--last",
                            "%dh" % hours, "--predicate", predicate], capture_output=True, text=True, errors="replace", timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if p.returncode or "Could not open" in p.stderr:
        return None
    rows = []
    for line in p.stdout.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict) and row.get("eventMessage"):
            rows.append(row)
    return rows


def sensor_use(rows):
    """Which apps used the mic, camera or screen, how often it started, and when last."""
    used, before = {}, set()
    for row in rows:
        now = set(re.findall(r'"(mic|cam|scr|aud):([\w.\- ]+)"', row["eventMessage"]))
        for kind, app in now - before:
            item = used.setdefault((kind, app), {"app": app, "used": SENSORS[kind], "times": 0, "last": ""})
            item["times"] += 1
            item["last"] = str(row.get("timestamp", ""))[:16]
        before = now
    return sorted(used.values(), key=lambda u: (u["used"], u["app"]))


def apple_detections(rows):
    """Anything Apple's own malware remover reported other than a clean result."""
    found = {}
    for row in rows:
        try:
            event = json.loads(row["eventMessage"])
        except ValueError:
            continue
        status = event.get("status_message") if isinstance(event, dict) else None
        if status and status not in ("NoThreatDetected", "Success", UNFINISHED):
            scanner = str(row.get("processImagePath", "")).rsplit("/", 1)[-1]
            found[(scanner, status)] = {"scanner": scanner, "result": re.sub(r"[^\w .-]", "", str(status))[:60],
                                        "when": str(row.get("timestamp", ""))[:16]}
    return list(found.values())


def unfinished(rows):
    """Apple checks that were cancelled. They found nothing, but they did not clear anything either."""
    return sum('"%s"' % UNFINISHED in row["eventMessage"] for row in rows)


def installs(hours):
    """Packages installed recently. Every account can read this list."""
    try:
        with open(RECEIPTS, "rb") as f:
            rows = plistlib.load(f)
    except (OSError, ValueError, plistlib.InvalidFileException):
        return None
    since = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) - datetime.timedelta(hours=hours)
    return [{"name": str(r.get("displayName", "?"))[:80], "when": r["date"].strftime("%Y-%m-%d %H:%M"),
             "by": str(r.get("processName", ""))[:40]} for r in rows if r.get("date") and r["date"] > since]


def check(hours=24):
    apple, activity = query(XPROTECT, hours), query(ACTIVITY, hours)
    return {"hours": hours, "apple": None if apple is None else apple_detections(apple),
            "unfinished": unfinished(apple or []),
            "sensors": None if activity is None else sensor_use(activity), "installs": installs(hours)}


def report(result):
    out = ["## What the logs show (last %d hours)" % result["hours"], ""]
    locked = "**Not checked.** macOS only lets an admin account read this log."
    if result["apple"] is None:
        out.append("- Apple's malware scanner: " + locked)
    elif result["apple"]:
        out += ["- **Apple's malware scanner reported %s** (%s, %s)" % (a["result"], a["scanner"], a["when"]) for a in result["apple"]]
    else:
        out.append("- Apple's malware scanner: no threats reported.")
    if result["sensors"] is None:
        out.append("- Microphone, camera and screen use: " + locked)
    else:
        out += ["- `%s` used the %s, started %d times, last at %s" % (s["app"], s["used"], s["times"], s["last"])
                for s in result["sensors"]] or ["- Microphone, camera and screen: no use recorded."]
    if result["installs"] is None:
        out.append("- Installed packages: **not checked**, the list could not be read.")
    else:
        out += ["- Installed: %s (%s, by %s)" % (i["name"], i["when"], i["by"]) for i in result["installs"]] or [
            "- Installed packages: none."]
    return out + [""]
