# Notice

This folder is a Windows 11 port of CyberScan, adapted from the macOS
implementation in this repository (MIT license, see `../LICENSE`).
Detection rules, the tracker list, agent checks, Shield switches, the
home-network check and the guard follow the upstream design; the Windows
system integration (Authenticode, Defender, registry startup items,
Windows Firewall, hosts-file blocking, Task Scheduler) is new.

Release zips bundle the official CPython embeddable distribution for
Windows x64 from python.org, under the Python Software Foundation License
(included in the zip as `python/LICENSE.txt`). The interpreter is not
committed to git; `packaging/build_windows_zip.py` downloads it, verifies
its SHA-256, and assembles the zip. That script is the only build step.

This port is not code-signed. Windows SmartScreen may warn about files
downloaded from the internet.
