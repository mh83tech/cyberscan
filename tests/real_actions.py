"""Real macOS check of the buttons, using only throwaway items it creates and removes: python3 tests/real_actions.py"""
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ["CLOAKWATCH_HOME"] = tempfile.mkdtemp()
from cloakwatch import actions, api, findings

LABEL = "dev.cloakwatch.selftest"
AGENT = os.path.expanduser("~/Library/LaunchAgents/%s.plist" % LABEL)
APPS = os.path.expanduser("~/Applications")
APP = APPS + "/Sweep Self Test.app"
DOMAIN = "gui/%d" % os.getuid()
made_folder = not os.path.isdir(APPS)


def last():
    return api.read("history.json", [])[-1]["n"]


def expect(name, ok):
    print(("PASS " if ok else "FAIL ") + name)
    if not ok:
        raise SystemExit(1)


try:
    os.makedirs(os.path.dirname(AGENT), exist_ok=True)
    with open(AGENT, "wb") as f:
        plistlib.dump({"Label": LABEL, "ProgramArguments": ["/bin/sleep", "600"], "RunAtLoad": True}, f)
    subprocess.run(["/bin/launchctl", "bootstrap", DOMAIN, AGENT], check=True)
    items = [{"name": LABEL, "file": AGENT, "program": "/bin/sleep", "reasons": ["test"]}]
    api.finish(api.pack("full", findings.from_startup(items), [], [], ["startup"]))
    row = api.read(api.LAST, {})["findings"][0]
    api.act(row["id"], "startup_off", row["members"][0]["id"])
    expect("startup item is off", not actions.loaded(DOMAIN, LABEL) and os.path.exists(AGENT))
    expect("result shows it as done", bool(api.read(api.LAST, {})["findings"][0].get("done")))
    api.undo(last())
    expect("undo turns it back on", actions.loaded(DOMAIN, LABEL))

    os.makedirs(APP + "/Contents/MacOS")
    with open(APP + "/Contents/Info.plist", "wb") as f:
        plistlib.dump({"CFBundleName": "Sweep Self Test", "CFBundleIdentifier": LABEL + ".app", "CFBundleExecutable": "t",
                       "CFBundlePackageType": "APPL", "CFBundleShortVersionString": "1", "LSUIElement": True}, f)
    source = tempfile.mkdtemp() + "/t.m"
    with open(source, "w") as f:
        f.write("#import <AppKit/AppKit.h>\nint main(void){[NSApplication sharedApplication];[NSApp run];return 0;}\n")
    subprocess.run(["clang", "-framework", "AppKit", "-o", APP + "/Contents/MacOS/t", source], check=True)
    subprocess.run(["/usr/bin/open", "-g", APP], check=True)
    for _ in range(20):
        if actions.main_running(APP):
            break
        time.sleep(0.5)
    expect("test app is open", actions.main_running(APP))
    before = actions.processes(APP)
    entry = {"name": "Sweep Self Test", "id": LABEL + ".app", "path": APP, "trackers": [{"company": "Sift", "kind": "device", "hosts": [], "files": []}]}
    api.write("state.json", {"engine": api.__version__, "alerts": [], "apps": {APP: entry}})
    api.restart("Sweep Self Test")
    for _ in range(20):
        if actions.main_running(APP):
            break
        time.sleep(0.5)
    expect("restart closes it and opens it again", actions.main_running(APP) and actions.processes(APP) != before)
    row = findings.make("apps", "review", "Self test", "w", "d", "k", ["quit", "trash", "ignore"], target={"path": APP})
    api.finish(api.pack("full", [row], [], [], ["apps"]))
    try:
        api.act(row["id"], "trash")
        expect("an open app is not trashed", False)
    except actions.Refused as exc:
        expect("an open app is not trashed: %s" % exc, os.path.isdir(APP))
    api.act(row["id"], "quit")
    expect("quit closes it", not actions.processes(APP))
    api.act(row["id"], "trash")
    expect("trash moves it", not os.path.exists(APP))
    try:
        api.undo(last())
        expect("undo puts it back", os.path.isdir(APP))
    except actions.Refused as exc:
        print("NOTE undo from Trash was refused here: %s" % exc)
finally:
    subprocess.run(["/bin/launchctl", "bootout", "%s/%s" % (DOMAIN, LABEL)], capture_output=True)
    subprocess.run(["/bin/launchctl", "enable", "%s/%s" % (DOMAIN, LABEL)], capture_output=True)
    if os.path.exists(AGENT):
        os.remove(AGENT)
    shutil.rmtree(APP, ignore_errors=True)
    if made_folder and os.path.isdir(APPS) and not os.listdir(APPS):
        os.rmdir(APPS)
