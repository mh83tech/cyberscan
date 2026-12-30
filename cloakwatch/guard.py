"""The guard: Claude Code runs this before a tool call. It asks the person about risky steps and stops saved logins from being sent out.

Stands alone on purpose, so it starts fast. It reads one request on stdin, writes a decision or nothing, and never sends anything.
It works on patterns, so it catches common risky commands and not every possible one."""
import json
import os
import re
import sys
import time

LOGINS = re.compile(r"\.ssh/id_|\.aws/credentials|\.config/gcloud/|login\.keychain|Cookies\.binarycookies|\.codex/auth\.json|"
                    r"\.claude/\.credentials|\.netrc\b|\.npmrc\b|find-(generic|internet)-password|dump-keychain")
SENDS = re.compile(r"\b(curl|wget|nc|ncat|scp|rsync|sftp|ftp)\b|requests\.(post|put)|urlopen|fetch\(")
RULES = (
    (re.compile(r"\b(curl|wget)\b[^\n]*\|\s*(sudo\s+)?((ba|z|da)?sh|python3?|node|perl|ruby|osascript)\b|"
                r"\b(ba|z)?sh\s+(-c\s+)?[\"']?(<\(|\$\()\s*(curl|wget)"), "It downloads code and runs it straight away."),
    (re.compile(r"base64\s+(-d|-D|--decode)[^\n]*\|\s*(sudo\s+)?((ba|z|da)?sh|python3?|node|osascript)\b"), "It runs code that was hidden by encoding."),
    (re.compile(r"\brm\s+(-\w+\s+)*-\w*[rR]\w*\s+(-\w+\s+)*[\"']?(/|~|\$HOME|\$\{HOME\}|/Users/[^/\s]+)/?\*?[\"']?(\s|$|;|&)"),
     "It deletes your whole home folder or disk."),
    (re.compile(r"\bgit\b[^\n;|&]*\bpush\b[^\n;|&]*(\s--force(?!-with-lease)\b|\s-f\b)"), "It overwrites history on the remote repository."),
    (re.compile(r"Library/Launch(Agents|Daemons)|\bcrontab\s+(-e\b|-(\s|$)|[^-\s])|launchctl\s+(load|bootstrap)"), "It makes a program start on its own."),
    (re.compile(r"\b(csrutil\s+disable|spctl\s+(--master-disable|--global-disable)|xattr\s+[^\n]*com\.apple\.quarantine|"
                r"--setglobalstate\s+off)"), "It turns off one of your Mac's protections."),
)
STARTS = re.compile(r"/Library/Launch(Agents|Daemons)/|/\.(zshrc|zprofile|zshenv|bashrc|bash_profile|profile)$|/\.claude/settings[^/]*\.json$")


def decide(tool, data):
    """(decision, reason) or None when there is nothing to say."""
    if tool in ("Bash", "Monitor"):
        text = str(data.get("command") or "")
        if LOGINS.search(text):
            if SENDS.search(text):
                return "deny", "It reads a saved login and contacts the internet in one step."
            return "ask", "It reads a saved login."
        return next((("ask", why) for rule, why in RULES if rule.search(text)), None)
    path = str(data.get("file_path") or "")
    if LOGINS.search(path):
        return "ask", "It opens a saved login."
    if tool in ("Edit", "Write", "MultiEdit") and STARTS.search(path):
        return "ask", "It changes a file that runs on its own or controls the agent."
    return None


def main():
    try:
        request = json.load(sys.stdin)
        found = decide(str(request.get("tool_name")), request.get("tool_input") or {})
    except (ValueError, AttributeError):
        return 0
    if not found:
        return 0
    name = os.environ.get("CLOAKWATCH_NAME", "Security guard")
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": found[0],
                                             "permissionDecisionReason": "%s: %s" % (name, found[1])}}))
    try:  # what and when, never the command itself: it could contain a secret
        log = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "guard.jsonl")
        with os.fdopen(os.open(log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "a") as f:
            f.write(json.dumps({"at": time.strftime("%Y-%m-%d %H:%M"), "did": found[0], "why": found[1]}) + "\n")
    except OSError:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
