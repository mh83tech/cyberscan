"""Known device fingerprinting, screen recording and usage tracking code inside apps, and a real block for it.

Finding the code shows an app is able to contact that company. It does not show what was sent. Reads files only."""
import os
import re

HOSTS = "/etc/hosts"
TAG = "# cloakwatch"
# kind: device = can recognise this Mac again, record = can replay what you do in the app, usage = counts what you use
KNOWN = (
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
# Checks with no address of their own, so they can be named but not blocked.
NAMED = (("Umber Finch", re.compile(rb"umber[-_ ]?finch", re.I), (b"umber", b"Umber", b"UMBER")),
         ("Glistening Summit", re.compile(rb"glistening[-_ ]?summit", re.I), (b"glistening", b"Glistening", b"GLISTENING")))
KIND = {company: kind for company, kind, _ in KNOWN}
ADDRESSES = {company: hosts for company, _, hosts in KNOWN}
# Browsers carry lists of trackers in order to block them.
BROWSERS = ("com.google.Chrome", "org.mozilla.", "com.brave.", "com.apple.", "company.thebrowser.", "com.microsoft.edgemac", "com.operasoftware.",
            "com.vivaldi.", "com.duckduckgo.", "org.torproject.", "app.zen-browser.")
TEXT = (".js", ".mjs", ".cjs", ".html", ".asar", ".json", ".plist")
PROGRAM = (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")
BIGGEST = 400 << 20
# Google Lighthouse ships a reference list of third parties. Being named in it is not being used.
REFERENCE = (b"totalExecutionTime", b"totalOccurrences")
PART = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-"


def whole(data, host):
    """True if the full address is there, not just the middle of a longer one."""
    at = data.find(host)
    while at >= 0:
        before, after = data[at - 1:at] if at else b"", data[at + len(host):at + len(host) + 1]
        if (not before or before not in PART + b".") and (not after or after not in PART):
            near = data[max(0, at - 3000):at + 3000]
            if not all(word in near for word in REFERENCE):
                return True
        at = data.find(host, at + 1)
    return False


def look(path):
    """Companies named in one file. A file naming many of them is a block list, not a tracker."""
    try:
        if os.path.islink(path) or not 16 <= os.path.getsize(path) <= BIGGEST:
            return []
        with open(path, "rb") as f:
            head = f.read(4)
            if not path.lower().endswith(TEXT) and head not in PROGRAM:
                return []
            data = head + f.read()
    except OSError:
        return []
    found = [(company, kind, host) for company, kind, hosts in KNOWN for host in hosts if whole(data, host.encode())]
    if len({company for company, _, _ in found}) > 7:
        return []
    return found + [(name, "device", "") for name, pattern, words in NAMED if any(w in data for w in words) and pattern.search(data)]


def find(app, bundle_id=""):
    if bundle_id.startswith(BROWSERS):
        return []
    paths = [app] if os.path.isfile(app) else [os.path.join(base, name) for base, _, names in os.walk(app) for name in names]
    out = {}
    for path in paths:
        for company, kind, host in look(path):
            row = out.setdefault(company, {"company": company, "kind": kind, "hosts": [], "files": []})
            if host and host not in row["hosts"]:
                row["hosts"].append(host)
            short = os.path.relpath(path, app) if path != app else os.path.basename(path)
            if short not in row["files"] and len(row["files"]) < 3:
                row["files"].append(short)
    return sorted(out.values(), key=lambda r: r["company"])


def same_app(apps):
    """Old, staged and backup copies of one app count as one app."""
    groups = {}
    for a in apps:
        groups.setdefault(a.get("id") or a.get("path") or a["name"], []).append(a)
    out = []
    for group in groups.values():
        best = min(group, key=lambda a: (a["name"].startswith("."), len(a["name"])))
        found = {}
        for a in [best] + group:
            for t in a.get("trackers") or []:
                found.setdefault(t["company"], t)
        out.append(dict(best, trackers=list(found.values()), copies=len(group), paths=[a["path"] for a in group if a.get("path")]))
    return out


def blocked():
    """Addresses this Mac already refuses to look up."""
    try:
        with open(HOSTS, encoding="utf-8", errors="replace") as f:
            rows = [line.split("#")[0].split() for line in f]
    except OSError:
        return set()
    return {name.lower() for row in rows if row and row[0] in ("0.0.0.0", "127.0.0.1") for name in row[1:]}


def known_hosts(companies):
    return [host for company in companies for host in ADDRESSES.get(company, ())]


REFRESH = "/usr/bin/dscacheutil -flushcache; /usr/bin/killall -HUP mDNSResponder; true"


def block_command(hosts):
    lines = ["%s %s %s" % (ip, host, TAG) for host in hosts for ip in ("0.0.0.0", "::")]
    return ["/bin/sh", "-c", "printf '\\n' >> \"$0\" && printf '%s\\n' \"$@\" >> \"$0\" && { " + REFRESH + "; }", HOSTS] + lines


def unblock_command(hosts):
    """Removes only the lines this app added."""
    rules = [x for host in hosts for x in ("-e", "/^[0:.]* %s %s$/d" % (host.replace(".", "\\."), TAG))]
    return ["/bin/sh", "-c", "/usr/bin/sed -i '' \"$@\" \"$0\" && { " + REFRESH + "; }", HOSTS] + rules
