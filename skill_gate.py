#!/usr/bin/env python3
"""Shim so that ``python3 skill_gate.py <path>`` works from anywhere."""

import os
import sys

# Explicit, so that isolated mode (``python3 -I``) still finds the package.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from agent_skill_gate.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
