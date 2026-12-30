# Security

CyberScan is a security tool, so a bug in it matters. Thank you for looking.

**Please do not open a public issue for a security problem.** Use GitHub's private report instead: the **Security** tab of this repo, then **Report a vulnerability**. Say what you found, how to reproduce it, and which version (`./run --version`, or the version in the app's About box).

We read every report and answer within a few days. Fixes ship as a new release, and we credit you in the release notes unless you ask us not to.

## What CyberScan changes on your Mac

So you can judge the risk yourself:

- **Shield** edits only the documented settings files of the AI tools it lists, adds lines tagged `# cloakwatch` to `/etc/hosts`, and turns on the Mac firewall. The last two ask for your password in macOS's own window. Every change is saved in History and can be undone; undo removes only lines CyberScan added.
- **Fix buttons** (quit, Trash, startup item off, agent setting) act on one item after you confirm it, and each one can be undone from History, except updates.
- CyberScan keeps its results, History and backups in `~/.cloakwatch`. It uploads nothing. The packages check sends package names and versions to OSV.dev when you ask for it.
