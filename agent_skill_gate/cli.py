"""Command-line interface.

Exit codes: 0 below the --fail-on threshold, 1 threshold met without a BLOCK
verdict, 2 threshold met with a BLOCK verdict, 3 the scan could not be done.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from typing import NoReturn

from . import __version__
from .model import SEVERITIES, Report, printable
from .report import render_html, render_text
from .scanner import scan

EXIT_OK, EXIT_FLAGGED, EXIT_BLOCK, EXIT_ERROR = 0, 1, 2, 3


class _Parser(argparse.ArgumentParser):
    """argparse exits 2 on usage errors, which would look like BLOCK."""

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(EXIT_ERROR, f"{self.prog}: error: {printable(message)}\n")


def exit_code(report: Report, fail_on: str) -> int:
    """Map a report and threshold to a process exit code."""
    if fail_on == "never":
        return EXIT_OK
    at_or_above = SEVERITIES[: SEVERITIES.index(fail_on) + 1]
    if not any(report.counts[s] for s in at_or_above):
        return EXIT_OK
    return EXIT_BLOCK if report.verdict == "BLOCK" else EXIT_FLAGGED


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return the exit code."""
    parser = _Parser(prog="agent_skill_gate",
                     description="Static pre-install check for agent skill folders.")
    parser.add_argument("path", help="skill folder (or single file) to scan")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--html", metavar="FILE", help="also write a self-contained HTML report")
    parser.add_argument("--fail-on", choices=(*SEVERITIES, "never"), default="high",
                        help="lowest severity that gives a non-zero exit (default: high)")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)

    # Fail closed: any problem must give a non-zero exit, never a silent pass.
    try:
        report = scan(args.path)
        if args.html:
            with open(args.html, "w", encoding="utf-8") as handle:
                handle.write(render_html(report))
        print(json.dumps(report.to_dict(), indent=2) if args.json else render_text(report))
    except Exception as error:  # noqa: BLE001
        print(f"error: {printable(str(error))}", file=sys.stderr)
        return EXIT_ERROR
    return exit_code(report, args.fail_on)
