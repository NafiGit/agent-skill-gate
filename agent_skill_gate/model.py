"""Data types shared by the scanner, rules and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITIES: tuple[str, ...] = ("high", "medium", "low")
EVIDENCE_LIMIT = 160


def printable(text: str) -> str:
    """Neutralise control, bidi and unencodable characters from scanned content."""
    return "".join(c if c.isprintable() else "?" for c in text)


@dataclass(frozen=True)
class Finding:
    """One flagged pattern in one file."""

    severity: str
    rule: str
    name: str
    file: str
    line: int
    evidence: str
    explanation: str


@dataclass
class Report:
    """Result of scanning one skill."""

    target: str
    files_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)

    @property
    def counts(self) -> dict[str, int]:
        """Number of findings per severity."""
        return {s: sum(f.severity == s for f in self.findings) for s in SEVERITIES}

    @property
    def verdict(self) -> str:
        """BLOCK on any high, REVIEW on any medium, otherwise PASS."""
        if self.counts["high"]:
            return "BLOCK"
        return "REVIEW" if self.counts["medium"] else "PASS"

    def to_dict(self) -> dict[str, object]:
        """JSON-serialisable form of the report."""
        return {
            "target": self.target,
            "verdict": self.verdict,
            "files_scanned": self.files_scanned,
            "counts": self.counts,
            "findings": [asdict(f) for f in self.findings],
        }
