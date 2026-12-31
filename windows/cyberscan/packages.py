"""Check installed developer packages and editor extensions against OSV.dev.

Only package names and versions are sent, and only when the person asks.
Adapted from upstream cloakwatch/packages.py (MIT) with Windows install roots
and urllib instead of /usr/bin/curl.
"""
import glob
import json
import os
import re
import urllib.request
from concurrent.futures import ThreadPoolExecutor

API = "https://api.osv.dev/v1/"
RANK = {"MALICIOUS": 0, "CRITICAL": 1, "HIGH": 2, "MODERATE": 3, "MEDIUM": 3, "LOW": 4}


def fetch(path, body=None):
    data = json.dumps(body).encode() if body else None
    req = urllib.request.Request(API + path, data=data,
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": "CyberScan-Windows11"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def node_package(path):
    try:
        with open(os.path.join(path, "package.json"), encoding="utf-8-sig") as f:
            data = json.load(f)
        return str(data["name"]), str(data["version"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def installed(home=None):
    """(ecosystem, name, version, folder) for account-wide tools, not project deps."""
    home = home or os.path.expanduser("~")
    appdata = os.environ.get("APPDATA") or os.path.join(home, "AppData", "Roaming")
    local = os.environ.get("LOCALAPPDATA") or os.path.join(home, "AppData", "Local")
    found = {}
    roots = [os.path.join(appdata, "npm", "node_modules"),
             os.path.join(home, ".npm-global", "lib", "node_modules")]
    roots += glob.glob(os.path.join(local, "npm-cache", "_npx", "*", "node_modules"))
    roots += glob.glob(os.path.join(home, ".nvm", "versions", "node", "*", "lib", "node_modules"))
    for root in roots:
        for path in glob.glob(os.path.join(root, "[!.@]*")) + glob.glob(os.path.join(root, "@*", "*")):
            item = node_package(path)
            if item:
                found.setdefault(("npm",) + item, path)
    # uv / pipx tools on Windows: %APPDATA%\uv\tools, %LOCALAPPDATA%\pipx\venvs, ~/.local/...
    tool_roots = [os.path.join(appdata, "uv", "tools"), os.path.join(local, "uv", "tools"),
                  os.path.join(local, "pipx", "venvs"), os.path.join(home, ".local", "share", "uv", "tools"),
                  os.path.join(home, ".local", "pipx", "venvs")]
    for root in tool_roots:
        for path in glob.glob(os.path.join(root, "*", "Lib", "site-packages", "*.dist-info")) + \
                glob.glob(os.path.join(root, "*", "lib", "python*", "site-packages", "*.dist-info")):
            name, _, version = os.path.basename(path)[:-len(".dist-info")].partition("-")
            if version:
                found.setdefault(("PyPI", re.sub(r"[-_.]+", "-", name).lower(), version), path)
    for base in (".vscode", ".cursor", ".windsurf", ".antigravity"):
        for path in glob.glob(os.path.join(home, base, "extensions", "*")):
            try:
                with open(os.path.join(path, "package.json"), encoding="utf-8-sig") as f:
                    data = json.load(f)
                found.setdefault(("VSCode", "%s/%s" % (data["publisher"], data["name"]),
                                  str(data["version"])), path)
            except (OSError, ValueError, KeyError, TypeError):
                continue
    return [key + (path,) for key, path in sorted(found.items())]


def owner(eco, name, path):
    for pattern in (r"[\\/]uv[\\/]tools[\\/]([^\\/]+)[\\/]", r"[\\/]pipx[\\/]venvs[\\/]([^\\/]+)[\\/]"):
        found = re.search(pattern, path)
        if found:
            return found.group(1)
    return "npx downloads" if "_npx" in path else name


def severity(vuln):
    if vuln["id"].startswith("MAL-"):
        return "MALICIOUS"
    return str((vuln.get("database_specific") or {}).get("severity") or "UNKNOWN").upper()


def fixed_in(vuln, name):
    out = [e["fixed"] for a in vuln.get("affected", [])
           if a.get("package", {}).get("name", "").lower() == name.lower()
           for r in a.get("ranges", []) for e in r.get("events", []) if "fixed" in e]
    return out[-1] if out else None


def check(items=None):
    """Raises OSError if OSV could not be reached, so failure is never shown as clear."""
    items = installed() if items is None else items
    hits, ids = [], set()
    for start in range(0, len(items), 500):
        part = items[start:start + 500]
        try:
            answer = fetch("querybatch", {"queries": [{"package": {"ecosystem": e, "name": n},
                                                       "version": v} for e, n, v, _ in part]})["results"]
        except Exception as exc:
            raise OSError("OSV.dev could not be reached: %s" % exc)
        if len(answer) != len(part):
            raise OSError("incomplete answer from OSV.dev")
        for item, result in zip(part, answer):
            found = [v["id"] for v in result.get("vulns") or []]
            if found:
                hits.append((item, found))
                ids.update(found)

    def detail(ident):
        try:
            return ident, fetch("vulns/" + ident)
        except Exception:
            return ident, {"id": ident}
    with ThreadPoolExecutor(8) as pool:
        details = dict(pool.map(detail, sorted(ids)))
    out = []
    for (eco, name, version, path), found in hits:
        rows = sorted((details[i] for i in found), key=lambda v: RANK.get(severity(v), 5))
        out.append({"ecosystem": eco, "name": name, "version": version, "path": path,
                    "owner": owner(eco, name, path), "worst": severity(rows[0]),
                    "issues": [{"id": v["id"], "severity": severity(v),
                                "summary": str(v.get("summary") or "")[:160],
                                "fixed": fixed_in(v, name)} for v in rows]})
    return {"checked": len(items), "hits": out}


def report(result):
    out = ["## Packages", "",
           "**%d packages and extensions checked against OSV.dev, %d with known problems.**"
           % (result["checked"], len(result["hits"])), ""]
    for hit in result["hits"]:
        out.append("- **%s %s** (%s, via %s): %s" % (
            hit["name"], hit["version"], hit["ecosystem"], hit["owner"],
            "; ".join("%s %s%s" % (i["severity"], i["id"],
                                   ", fixed in " + i["fixed"] if i["fixed"] else "")
                      for i in hit["issues"][:3])))
    if result["hits"]:
        out += ["", "Update or remove the tool that brought each one in. A known problem in a "
                    "package is not proof it was used against you."]
    return out
