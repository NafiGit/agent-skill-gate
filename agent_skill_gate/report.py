"""Text and HTML renderers."""

from __future__ import annotations

from html import escape

from .model import SEVERITIES, Finding, Report

VERDICT_TEXT = {
    "BLOCK": "High-severity findings. Do not let an agent load this skill.",
    "REVIEW": "Medium-severity findings. Read the flagged lines before using it.",
    "PASS": "No high or medium findings. This is not a guarantee of safety.",
}
DEMO_NOTE = (
    "The sample fixtures in this project's examples/ folder are demo data: synthetic, harmless "
    "files that only imitate risky patterns."
)


def _location(finding: Finding) -> str:
    return f"{finding.file}:{finding.line}" if finding.line else finding.file


def render_text(report: Report) -> str:
    """Human-readable terminal output."""
    counts = report.counts
    lines = [
        f"agent-skill-gate: {report.target}",
        f"Verdict: {report.verdict}  ({VERDICT_TEXT[report.verdict]})",
        f"Files scanned: {report.files_scanned}  " + "  ".join(f"{s}: {counts[s]}" for s in SEVERITIES),
    ]
    for f in report.findings:
        lines.append("")
        lines.append(f"[{f.severity.upper()}] {f.rule} {f.name}  {_location(f)}")
        if f.evidence:
            lines.append(f"    > {f.evidence}")
        lines.append(f"    {f.explanation}")
    return "\n".join(lines)


_CSS = """
body{margin:0;padding:32px 20px;background:#0f1216;color:#e6e9ee;font:15px/1.5 system-ui,sans-serif}
main{max-width:1000px;margin:auto}
h1{font-size:22px;margin:0 0 4px}
.muted{color:#9aa4b2;overflow-wrap:anywhere}
.verdict{margin:20px 0;padding:16px 20px;border-radius:8px;border:1px solid;background:#171b21}
.verdict strong{font-size:28px;display:block}
.BLOCK,.high{color:#ff7b72}.REVIEW,.medium{color:#f0b95b}.PASS{color:#6fd68a}.low{color:#8ab4f8}
.counts{display:flex;gap:12px;flex-wrap:wrap}
.counts div{background:#171b21;border:1px solid #2a313b;border-radius:8px;padding:10px 20px}
.counts b{font-size:22px;display:block}
.scroll{overflow-x:auto;margin-top:20px}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;vertical-align:top;padding:10px;border-bottom:1px solid #2a313b}
code{font:13px ui-monospace,monospace;background:#1d232c;padding:2px 5px;border-radius:4px;overflow-wrap:anywhere}
footer{margin-top:24px;border-top:1px solid #2a313b;padding-top:12px}
"""


def _row(finding: Finding) -> str:
    evidence = f"<code>{escape(finding.evidence)}</code><br>" if finding.evidence else ""
    return (
        f'<tr><td class="{finding.severity}"><b>{finding.severity.upper()}</b></td>'
        f'<td>{escape(finding.rule)}<br><span class="muted">{escape(finding.name)}</span></td>'
        f"<td><code>{escape(_location(finding))}</code></td>"
        f"<td>{evidence}{escape(finding.explanation)}</td></tr>"
    )


def render_html(report: Report) -> str:
    """A single self-contained HTML page. All scanned content is escaped."""
    counts = report.counts
    table = "<p>No findings.</p>"
    if report.findings:
        table = (
            '<div class="scroll"><table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th>'
            "<th>Evidence and explanation</th></tr></thead><tbody>"
            + "".join(_row(f) for f in report.findings)
            + "</tbody></table></div>"
        )
    boxes = "".join(f'<div><b class="{s}">{counts[s]}</b>{s}</div>' for s in SEVERITIES)
    return (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        f"<title>agent-skill-gate: {report.verdict}</title><style>{_CSS}</style></head><body><main>"
        "<h1>agent-skill-gate report</h1>"
        f'<div class="muted">{escape(report.target)} &middot; {report.files_scanned} files scanned</div>'
        f'<div class="verdict {report.verdict}"><strong>{report.verdict}</strong>'
        f"{VERDICT_TEXT[report.verdict]}</div>"
        f'<div class="counts">{boxes}</div>{table}'
        '<footer class="muted">Static pattern scan; nothing was executed. A PASS is not proof of safety. '
        f"{DEMO_NOTE}</footer></main></body></html>\n"
    )
