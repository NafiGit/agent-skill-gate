#!/usr/bin/env python3
"""DEMO DATA: benign use of subprocess, listing tracked files and counting lines."""

import subprocess

listing = subprocess.run(["git", "ls-files"], capture_output=True, text=True, check=True)
total = 0
for name in listing.stdout.splitlines():
    with open(name, "rb") as handle:
        total += sum(1 for _ in handle)
print(total)
