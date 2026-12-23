"""Walk a skill folder and collect findings. Files are only ever read."""

from __future__ import annotations

import os
import stat
from pathlib import Path

from .model import SEVERITIES, Finding, Report, printable
from .rules import RULE_NAMES, check_text

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_FILES = 5000
EXECUTABLE_MAGIC = (
    b"MZ",  # Windows PE
    b"\x7fELF",
    b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe",  # Mach-O
    b"\xca\xfe\xba\xbe",  # universal binary or Java class
)


def _note(severity: str, rule: str, rel: str, explanation: str, evidence: str = "") -> Finding:
    """A finding about a path rather than a line of text."""
    return Finding(severity, rule, RULE_NAMES[rule], printable(rel), 0, printable(evidence), explanation)


def _scan_file(path: Path, rel: str, report: Report) -> None:
    """Read one file (never following symlinks) and add its findings."""
    try:
        info = os.lstat(path)
        if stat.S_ISLNK(info.st_mode):
            report.findings.append(_note("medium", "SG010", rel,
                                         "Symbolic link was not followed; inspect its target.",
                                         f"-> {os.readlink(path)}"))
            return
        if not stat.S_ISREG(info.st_mode):
            report.findings.append(_note("medium", "SG010", rel,
                                         "Not a regular file (pipe, socket or device); skipped."))
            return
        with open(path, "rb") as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
    except OSError as error:
        report.findings.append(_note("medium", "SG010", rel,
                                     "File could not be read, so it was not checked.",
                                     error.strerror or type(error).__name__))
        return

    report.files_scanned += 1
    if len(data) > MAX_FILE_BYTES:
        data = data[:MAX_FILE_BYTES]
        report.findings.append(_note("medium", "SG010", rel,
                                     f"File is larger than {MAX_FILE_BYTES} bytes; only the start was checked."))
    if data.startswith(EXECUTABLE_MAGIC):
        report.findings.append(_note("medium", "SG011", rel,
                                     "Compiled executable bundled with the skill. "
                                     "Its behaviour cannot be reviewed by this tool."))
        return

    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = data.decode("utf-16", errors="replace")
    else:
        if b"\0" in data[:8192]:
            # Still scanned: a stray NUL must not be a way to hide a script.
            report.findings.append(_note("low", "SG010", rel,
                                         "Binary content; only readable text in it was checked."))
        text = data.decode("utf-8", errors="replace")
    report.findings.extend(check_text(rel, text.replace("\r\n", "\n")))


def _scan_tree(root: Path, report: Report) -> None:
    """Scan every file under ``root``, skipping ``.git``."""

    def on_error(error: OSError) -> None:
        rel = os.path.relpath(error.filename or str(root), root)
        report.findings.append(_note("medium", "SG010", rel,
                                     "Directory could not be read, so it was not checked."))

    seen = 0
    for current, dirs, files in os.walk(root, onerror=on_error, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        here = Path(current)
        for name in dirs:
            path = here / name
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                _scan_file(path, rel, report)
            elif name == "node_modules" and "node_modules" not in here.relative_to(root).parts:
                report.findings.append(_note("medium", "SG002", rel,
                                             "Skill ships its own node_modules: third-party code that is easy "
                                             "to skip in review and may differ from the published packages."))
        for name in sorted(files):
            seen += 1
            if seen > MAX_FILES:
                report.findings.append(_note("medium", "SG010", ".",
                                             f"More than {MAX_FILES} files; the rest were not checked."))
                return
            _scan_file(here / name, (here / name).relative_to(root).as_posix(), report)


def scan(target: str | os.PathLike[str]) -> Report:
    """Scan a skill folder (or a single file) and return a report.

    Raises FileNotFoundError if ``target`` does not exist.
    """
    root = Path(target).resolve(strict=True)
    report = Report(target=printable(str(target)))

    if root.is_dir():
        _scan_tree(root, report)
        if not (root / "SKILL.md").is_file():
            report.findings.append(_note("low", "SG010", ".",
                                         "No SKILL.md at the top level. Is this a skill folder?"))
    else:
        _scan_file(root, root.name, report)

    if not report.files_scanned:
        report.findings.append(_note("medium", "SG010", ".", "No files were read, so nothing has been checked."))
    report.findings.sort(key=lambda f: (SEVERITIES.index(f.severity), f.file, f.line, f.rule))
    return report
