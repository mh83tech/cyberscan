"""Scan app bundles given as arguments and print findings. Used for the before/after check in docs/EVIDENCE.md."""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cloakwatch import detect

previous = None
for path in sys.argv[1:]:
    start = time.time()
    r = detect.scan_app(path)
    print("%s %s | %d files | %.1fs | signer: %s | errors: %s" % (r["name"], r["version"], r["files"], time.time() - start,
                                                               r["signer"], r["errors"]))
    for o in r["locked"][:12]:
        print("   LOCKED %s | %d bytes | %s | opened by %s" % (o["file"], o["size"], o["why"], o["opened_by"][:2]))
    if len(r["locked"]) > 12:
        print("   ... and", len(r["locked"]) - 12, "more")
    print("   can read:", ", ".join(r["capabilities"]) or "nothing listed")
    if previous and previous["name"] == r["name"]:
        d = detect.compare(previous, r)
        print("   since %s: new locked %s | changed %s | new abilities %s" % (
            previous["version"], [o["file"] for o in d["locked_new"]], [o["file"] for o in d["locked_changed"]],
            d["capabilities_new"]))
    previous = r
