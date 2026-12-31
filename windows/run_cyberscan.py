#!/usr/bin/env python3
"""Launcher: works from any working directory, with the bundled Python or a
system Python 3.9+. CyberScan.cmd calls this; so does Task Scheduler."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cyberscan.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
