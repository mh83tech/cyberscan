"""Check installed developer packages and editor extensions against OSV.dev, the public list of known-bad versions.

Only package names and versions are sent. It runs only when the person asks for it."""
import glob
import json
import os
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor

API = "https://api.osv.dev/v1/"
RANK = {"MALICIOUS": 0, "CRITICAL": 1, "HIGH": 2, "MODERATE": 3, "MEDIUM": 3, "LOW": 4}


def fetch(path, body=None):
    cmd = ["/usr/bin/curl", "-sSf", "--proto", "=https", "--max-time", "30", API + path]
    done = subprocess.run(cmd + (["--data-binary", "@-"] if body else []), input=json.dumps(body) if body else None,
                          capture_output=True, text=True, timeout=40)
    if done.returncode:
        raise OSError(done.stderr.strip()[:200] or "no answer")
    return json.loads(done.stdout)


def node_package(path):
    try:
        with open(os.path.join(path, "package.json"), encoding="utf-8") as f:
            data = json.load(f)
        return str(data["name"]), str(data["version"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def installed(home=None):
    """(ecosystem, name, version, folder) for tools installed for the whole account, not inside single projects."""
    home, found = home or os.path.expanduser("~"), {}
    roots = ["/opt/homebrew/lib/node_modules", "/usr/local/lib/node_modules", home + "/.npm-global/lib/node_modules"]
    roots += glob.glob(home + "/.nvm/versions/node/*/lib/node_modules") + glob.glob(home + "/.npm/_npx/*/node_modules")
    for root in roots:
        for path in glob.glob(root + "/[!.@]*") + glob.glob(root + "/@*/*"):
            item = node_package(path)
            if item:
                found.setdefault(("npm",) + item, path)
    for base in (".local/share/uv/tools", ".local/pipx/venvs", ".local/share/pipx/venvs"):
        for path in glob.glob("%s/%s/*/lib/python*/site-packages/*.dist-info" % (home, base)):
            name, _, version = os.path.basename(path)[:-len(".dist-info")].partition("-")
            found.setdefault(("PyPI", re.sub(r"[-_.]+", "-", name).lower(), version), path)
    for base in (".vscode", ".cursor", ".windsurf", ".antigravity"):
        for path in glob.glob("%s/%s/extensions/*" % (home, base)):
            try:
                with open(path + "/package.json", encoding="utf-8") as f:
                    data = json.load(f)
                found.setdefault(("VSCode", "%s/%s" % (data["publisher"], data["name"]), str(data["version"])), path)
            except (OSError, ValueError, KeyError, TypeError):
                continue
    return [key + (path,) for key, path in sorted(found.items())]


def owner(eco, name, path):
    """The thing a person would update: the tool that brought a package in, or the package itself."""
    for pattern in (r"/uv/tools/([^/]+)/", r"/pipx/venvs/([^/]+)/"):
        found = re.search(pattern, path)
        if found:
            return found.group(1)
    return "npx downloads" if "/.npm/_npx/" in path else name


def severity(vuln):
    if vuln["id"].startswith("MAL-"):
        return "MALICIOUS"
    return str((vuln.get("database_specific") or {}).get("severity") or "UNKNOWN").upper()


def fixed_in(vuln, name):
    out = [e["fixed"] for a in vuln.get("affected", []) if a.get("package", {}).get("name", "").lower() == name.lower()
           for r in a.get("ranges", []) for e in r.get("events", []) if "fixed" in e]
    return out[-1] if out else None


def check(items=None):
    """Raises OSError if the list could not be reached, so a failed check is never shown as clear."""
    items = installed() if items is None else items
    hits, ids = [], set()
    for start in range(0, len(items), 500):
        part = items[start:start + 500]
        answer = fetch("querybatch", {"queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v, _ in part]})["results"]
        if len(answer) != len(part):
            raise OSError("incomplete answer")
        for item, result in zip(part, answer):
            found = [v["id"] for v in result.get("vulns") or []]
            if found:
                hits.append((item, found))
                ids.update(found)

    def detail(ident):
        try:
            return ident, fetch("vulns/" + ident)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            return ident, {"id": ident}
    with ThreadPoolExecutor(8) as pool:
        details = dict(pool.map(detail, sorted(ids)))
    out = []
    for (eco, name, version, path), found in hits:
        rows = sorted((details[i] for i in found), key=lambda v: RANK.get(severity(v), 5))
        out.append({"ecosystem": eco, "name": name, "version": version, "path": path, "owner": owner(eco, name, path), "worst": severity(rows[0]),
                    "issues": [{"id": v["id"], "severity": severity(v), "summary": str(v.get("summary") or "")[:160],
                                "fixed": fixed_in(v, name)} for v in rows]})
    return {"checked": len(items), "hits": out}
