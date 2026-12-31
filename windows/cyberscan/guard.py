"""The guard: Claude Code runs this before a tool call. It asks the person
about risky steps and stops saved logins from being sent out.

Windows version of upstream cloakwatch/guard.py (MIT): PowerShell download-and-run,
encoded commands, registry Run keys, scheduled tasks, Defender/firewall switches,
and Windows credential paths. Stands alone on purpose, so it starts fast. It reads
one request on stdin, writes a decision or nothing, and never sends anything.
It works on patterns, so it catches common risky commands and not every one.
"""
import json
import os
import re
import sys
import time

LOGINS = re.compile(
    r"\.ssh[\\/]id_|\.aws[\\/]credentials|\.config[\\/]gcloud[\\/]|\.codex[\\/]auth\.json"
    r"|\.claude[\\/]\.credentials|\.netrc\b|\.npmrc\b|Login Data|logins\.json"
    r"|Local State|Cookies\b|vault\.ya?ml|cmdkey\s+/list", re.I)
SENDS = re.compile(r"\b(curl|wget|nc|ncat|scp|sftp|ftp)\b|Invoke-WebRequest|Invoke-RestMethod"
                   r"|\biwr\b|\birm\b|requests\.(post|put)|urlopen|fetch\(|Start-BitsTransfer", re.I)
RULES = (
    (re.compile(r"\b(curl|wget)\b[^\n]*\|\s*(sudo\s+)?((ba|z|da)?sh|python3?|node|perl|ruby)\b"
                r"|\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod|curl|wget)\b[^\n]*\|\s*(iex|Invoke-Expression)\b"
                r"|\biex\s*\(\s*(iwr|irm|Invoke-WebRequest|New-Object\s+Net\.WebClient)", re.I),
     "It downloads code and runs it straight away."),
    (re.compile(r"base64\s+(-d|-D|--decode)[^\n]*\|\s*(sudo\s+)?((ba|z|da)?sh|python3?|node)\b"
                r"|powershell(\.exe)?\b[^\n]*-(e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{40,}"
                r"|\[Convert\]::FromBase64String[^\n]*(iex|Invoke-Expression)", re.I),
     "It runs code that was hidden by encoding."),
    (re.compile(r"\brm\s+(-\w+\s+)*-\w*[rR]\w*\s+(-\w+\s+)*[\"']?(/|~|\$HOME|\$\{HOME\}|/Users/[^/\s]+)/?\*?[\"']?(\s|$|;|&)"
                r"|Remove-Item\b[^\n]*-Recurse[^\n]*(\s[A-Za-z]:\\(\s|$|;|\"|')|\s\$env:(USERPROFILE|SystemDrive)\b|\s~(\s|$|;|\\?\*))"
                r"|\b(del|rd|rmdir)\s+/[sq]\b[^\n]*\s[A-Za-z]:\\(\s|$|;)"
                r"|Format-Volume|Clear-Disk|Initialize-Disk", re.I),
     "It deletes your whole home folder or disk."),
    (re.compile(r"\bgit\b[^\n;|&]*\bpush\b[^\n;|&]*(\s--force(?!-with-lease)\b|\s-f\b)"),
     "It overwrites history on the remote repository."),
    (re.compile(r"CurrentVersion[\\/](Run|RunOnce)\b|reg(\.exe)?\s+add\b[^\n]*\\Run\b"
                r"|schtasks(\.exe)?\s+/create|Register-ScheduledTask|New-ScheduledTask"
                r"|Start Menu[\\/]Programs[\\/]Startup|Library/Launch(Agents|Daemons)"
                r"|\bcrontab\s+(-e\b|-(\s|$)|[^-\\s])|launchctl\s+(load|bootstrap)", re.I),
     "It makes a program start on its own."),
    (re.compile(r"Set-MpPreference\b[^\n]*-Disable|DisableRealtimeMonitoring"
                r"|netsh\s+advfirewall\s+set\s+\w+\s+state\s+off"
                r"|Set-NetFirewallProfile\b[^\n]*-Enabled\s+(\$?false|0)"
                r"|reg(\.exe)?\s+add\b[^\n]*EnableLUA[^\n]*/d\s+0"
                r"|\b(csrutil\s+disable|spctl\s+(--master-disable|--global-disable))", re.I),
     "It turns off one of this PC's protections."),
    (re.compile(r"certutil(\.exe)?\s+[^\n]*-urlcache|bitsadmin\s+/transfer|mshta(\.exe)?\s+https?://"
                r"|rundll32(\.exe)?\s+[^\n]*https?://|regsvr32(\.exe)?\s+/s\s+/n\s+/u\s+/i:https?://", re.I),
     "It uses a built-in Windows tool to fetch and run code from the internet."),
)
STARTS = re.compile(
    r"Start Menu[\\/]Programs[\\/]Startup[\\/]|CurrentVersion[\\/](Run|RunOnce)"
    r"|[\\/]\.(zshrc|zprofile|bashrc|bash_profile|profile)$"
    r"|[\\/]\.claude[\\/]settings[^\\/]*\.json$"
    r"|Documents[\\/]PowerShell[\\/]Microsoft\.PowerShell_profile\.ps1$", re.I)


def decide(tool, data):
    """(decision, reason) or None when there is nothing to say."""
    if tool in ("Bash", "Monitor", "PowerShell"):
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
    name = os.environ.get("CYBERSCAN_NAME", "CyberScan guard")
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                             "permissionDecision": found[0],
                                             "permissionDecisionReason": "%s: %s" % (name, found[1])}}))
    try:  # what and when, never the command itself: it could contain a secret
        state = os.environ.get("CYBERSCAN_HOME") or os.path.join(
            os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "CyberScan")
        os.makedirs(state, exist_ok=True)
        with open(os.path.join(state, "guard.jsonl"), "a", encoding="utf-8") as f:
            f.write(json.dumps({"at": time.strftime("%Y-%m-%d %H:%M"),
                                "did": found[0], "why": found[1]}) + "\n")
    except OSError:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
