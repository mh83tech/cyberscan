"""End-to-end check with two real app versions: python3 tests/real_update.py OLD.app NEW.app

Swaps OLD for NEW at one path, as an auto-update does, and runs the watcher exactly as launchd would.
"""
import os
import plistlib
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
home = tempfile.mkdtemp()
os.environ["CLOAKWATCH_HOME"] = home
from cloakwatch import cli

plist = os.path.join(home, "agent.plist")
with open(plist, "wb") as f:
    plistlib.dump(cli.agent_plist(), f)
print(subprocess.run(["/usr/bin/plutil", "-lint", plist], capture_output=True, text=True).stdout.strip())
job = cli.agent_plist()
live = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(sys.argv[1]))), "Claude-live.app")


def tick():
    env = dict(job["EnvironmentVariables"], CLOAKWATCH_HOME=home, HOME=os.environ["HOME"], PATH="/usr/bin:/bin")
    p = subprocess.run(job["ProgramArguments"] + [live, "--quiet"], env=env, cwd="/", capture_output=True, text=True)
    return p.returncode, p.stdout.strip() or "(no alerts)", p.stderr.strip()


for label, source in (("old version", sys.argv[1]), ("after update", sys.argv[2])):
    os.rename(source, live)
    try:
        print(label, "->", *tick())
        print(label, "again ->", *tick())
    finally:
        os.rename(live, source)
