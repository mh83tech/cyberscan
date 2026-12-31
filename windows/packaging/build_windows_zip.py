#!/usr/bin/env python3
"""Build CyberScan-Windows11.zip: this folder + the official CPython
embeddable distribution (x64), so the result runs double-click with
nothing to install. The interpreter is downloaded from python.org and
verified by SHA-256; it is never committed to git.

Usage:  python packaging/build_windows_zip.py [--out dist]
"""
import argparse
import hashlib
import io
import os
import sys
import urllib.request
import zipfile

PYTHON_VERSION = "3.12.8"
PYTHON_URL = ("https://www.python.org/ftp/python/%s/python-%s-embed-amd64.zip"
              % (PYTHON_VERSION, PYTHON_VERSION))
PYTHON_SHA256 = "8d3f33be9eb810f23c102f08475af2854e50484b8e4e06275e937be61ce3d2fb"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {"__pycache__", "python", "dist", ".git"}
SKIP_FILES = {".gitignore", ".gitattributes"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=os.path.join(ROOT, "dist"))
    args = parser.parse_args()
    print("Downloading %s" % PYTHON_URL)
    with urllib.request.urlopen(PYTHON_URL, timeout=120) as resp:
        blob = resp.read()
    digest = hashlib.sha256(blob).hexdigest()
    if digest != PYTHON_SHA256:
        print("SHA-256 mismatch: got %s, expected %s. Refusing to build."
              % (digest, PYTHON_SHA256), file=sys.stderr)
        return 1
    os.makedirs(args.out, exist_ok=True)
    target = os.path.join(args.out, "CyberScan-Windows11.zip")
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as out:
        for base, dirs, files in os.walk(ROOT):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for name in sorted(files):
                if name in SKIP_FILES or name.endswith((".pyc", ".zip")):
                    continue
                path = os.path.join(base, name)
                arc = os.path.join("CyberScan-Windows11", os.path.relpath(path, ROOT))
                out.write(path, arc)
        with zipfile.ZipFile(io.BytesIO(blob)) as embed:
            for name in embed.namelist():
                data = embed.read(name)
                if name == "python312._pth":
                    # Let the bundled interpreter find the cyberscan package.
                    data = b"python312.zip\r\n.\r\n..\r\n"
                out.writestr(os.path.join("CyberScan-Windows11", "python", name), data)
    print("Wrote %s (%.1f MB)" % (target, os.path.getsize(target) / 1e6))
    print("SHA-256 %s" % hashlib.sha256(open(target, "rb").read()).hexdigest())
    return 0


if __name__ == "__main__":
    sys.exit(main())
