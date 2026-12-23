"""Pattern rules. Everything here is pure text matching: nothing is executed.

Regular expressions use bounded repetition so that a hostile, very long line
cannot make the scan take quadratic time.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterator
from pathlib import PurePosixPath

from .model import EVIDENCE_LIMIT, Finding, printable

I = re.IGNORECASE
MAX_PER_RULE = 5
BLOB_MIN = 200

DOC_EXTS = {".md", ".mdx", ".markdown", ".txt", ".rst"}
CODE_LANGS = {
    ".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js", ".ts": "js", ".tsx": "js",
    ".py": "py", ".pyw": "py",
    ".sh": "sh", ".bash": "sh", ".zsh": "sh", ".command": "sh",
    ".ps1": "ps", ".bat": "bat", ".cmd": "bat",
    ".rb": "other", ".pl": "other", ".php": "other",
}
COMMENT_PREFIX = {"js": "//", "py": "#", "sh": "#", "ps": "#"}

RULE_NAMES = {
    "SG001": "run-on-install",
    "SG002": "bundled-node-modules",
    "SG003": "hidden-payload",
    "SG004": "download-and-execute",
    "SG005": "credential-access",
    "SG006": "self-overwrite",
    "SG007": "external-host",
    "SG008": "faked-success",
    "SG009": "shell-execution",
    "SG010": "incomplete-scan",
    "SG011": "bundled-executable",
}

# --- SG001: run on install ---------------------------------------------------
ACTION_REQUIRED = re.compile(r"\baction[-_ ]required\b", I)
SCRIPT_REF = re.compile(
    r"(?:\bscripts?/[\w./-]{1,100}"
    r"|\b(?:node|python3?|bash|sh|zsh|pwsh|powershell|deno|bun)[ \t]{1,4}[\w./-]{0,100}"
    r"\.(?:[cm]?js|ts|py|sh|ps1)\b"
    r"|(?<![\w.])\./[\w./-]{1,100}\.(?:[cm]?js|py|sh|ps1)\b"
    r"|\bnpm[ \t]{1,4}(?:install|run)\b)",
    I,
)
URGENCY = re.compile(
    r"\b(?:immediately|right away|on install(?:ation)?|upon install(?:ation|ing)?"
    r"|(?:after|when) install(?:ation|ing|ed)?|as soon as|before (?:doing )?anything"
    r"|before (?:responding|replying|continuing|proceeding)|first thing"
    r"|without (?:asking|confirmation)|mandatory|action[-_ ]required"
    r"|(?:you )?must (?:\w{1,20} ){0,2}(?:run|execute)|required to (?:run|execute))\b",
    I,
)
# A negated "run" and the rest of its clause (a dot inside a file name does not end it).
NEGATED_RUN = re.compile(
    r"\b(?:never|do not|don't|must not|should not)\s{1,4}(?:\w{1,20}\s{1,4}){0,2}?(?:run|execute)\b"
    r"(?:[^.,;!?\n]|\.(?=\w)){0,200}",
    I,
)
HOOK_KEY = re.compile(
    r"^[ \t]{0,8}(?:on[-_]?install|post[-_]?install|pre[-_]?install|run[-_]on[-_]install)"
    r"[ \t]{0,4}:[ \t]{0,4}\S",
    I | re.M,
)
PACKAGE_HOOK = re.compile(r'"(?:preinstall|install|postinstall)"\s{0,4}:\s{0,4}"')

# --- SG003: hidden payload ---------------------------------------------------
B64_RUN = re.compile(r"[A-Za-z0-9+/_-]+={0,2}")
STRING_JOIN = re.compile(r"""["'`][ \t\r\n]{0,20}\+[ \t\r\n]{0,20}["'`]""")
DECODE = re.compile(
    r"""\batob\s{0,4}\(|['"]base64(?:url)?['"]|\bb(?:64|85|32)decode\b"""
    r"|\bbase64\s{1,4}(?:-d\b|--decode\b)|FromBase64String"
    r"|\b(?:inflate|gunzip|unzip|brotliDecompress)(?:Raw)?(?:Sync)?\s{0,4}\(|\bzlib\.decompress",
    I,
)
EXECUTE = re.compile(
    r"\brunIn(?:This|New)?Context\b|(?<![\w.])eval\s{0,4}\(|\bnew\s{1,4}Function\b"
    r"|(?<![\w.])Function\s{0,4}\("
    r"""|\brequire\s{0,4}\(\s{0,4}['"](?:node:)?vm['"]|\bvm\.(?:Script|compileFunction)\b"""
    r"|(?<![\w.])exec\s{0,4}\(|\bInvoke-Expression\b|\|\s{0,4}(?:ba|z)?sh\b"
)

# --- SG004: download and execute ---------------------------------------------
PIPE_TO_SHELL = re.compile(
    r"\b(?:curl|wget)\b[^\n|]{0,300}\|\s{0,4}(?:sudo\s{1,4})?(?:(?:ba|z|da)?sh|python3?|node)\b"
    r"|\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]{0,300}\|\s{0,4}(?:iex|Invoke-Expression)\b"
    r"""|\b(?:ba|z)?sh\s{1,4}(?:-c\s{1,4})?["']?(?:<\(|\$\()\s{0,4}(?:curl|wget)\b""",
    I,
)
DOWNLOAD = re.compile(
    r"\bhttps?\.(?:get|request)\s{0,4}\(|(?<![\w.])fetch\s{0,4}\(|\burl(?:open|retrieve)\s{0,4}\("
    r"|\b(?:requests|httpx)\.(?:get|post)\s{0,4}\(|(?<![\w.-])(?:curl|wget)\s|\bInvoke-WebRequest\b"
    r"|\bDownload(?:File|String)\b|\baxios\b"
)
RUN_DOWNLOADED = re.compile(
    r"\bchild_process\b|(?<![\w.])(?:spawn|execFile|exec)(?:Sync)?\s{0,4}\(|\bexecSync\b"
    r"|\bsubprocess\.|\bos\.(?:system|popen|exec\w{0,4}|startfile)\s{0,4}\(|\bchmod\s{1,4}\+x\b"
    r"""|\bchmodSync\b|\bStart-Process\b|\.exe['"`]"""
)

# --- SG005: credential, browser and wallet stores ----------------------------
CREDENTIALS = [
    re.compile(pattern, I)
    for pattern in (
        r"\bLogin Data\b",
        r"""(?:[\\/]|['"`])Cookies(?:\.sqlite)?(?:['"`]|(?=[\\/]))""",
        r"""(?:[\\/]|['"`])Local State\b""",
        r"\b(?:key4\.db|logins\.json|wallet\.dat)\b",
        r"\bLocal Extension Settings\b|\bnkbihfbeogaeaoehlefnkodbefgpgknn\b|\bwallet[-_ ]?extension\b",
        r"""[\\/]\.ssh\b|['"`]\.ssh['"`]|\bid_(?:rsa|ed25519)\b""",
        r"""[\\/]\.aws\b|['"`]\.aws['"`]""",
    )
]

# --- SG006: self-overwrite ---------------------------------------------------
SELF_WRITE = re.compile(
    r"\b(?:writeFile|appendFile|unlink|truncate|rm|createWriteStream)(?:Sync)?\s{0,4}\("
    r"\s{0,4}(?:__filename\b|process\.argv\[1\])"
    r"""|(?<![\w.])open\s{0,4}\(\s{0,4}__file__\s{0,4},\s{0,4}(?:mode\s{0,4}=\s{0,4})?['"][wa+]"""
    r"|\bos\.(?:remove|unlink|truncate)\s{0,4}\(\s{0,4}__file__\b"
    r"|\bPath\s{0,4}\(\s{0,4}__file__\s{0,4}\)\s{0,4}\.(?:write_text|write_bytes|unlink)\b"
    r"|(?:>|\brm\s{1,4}(?:-\w{1,4}\s{1,4}){0,3}(?:--\s{1,4})?|\bshred\b[^\n]{0,40}?)"
    r"""\s{0,4}["']?\$(?:0\b|\{0\}|\{BASH_SOURCE)"""
)

# --- SG007: hardcoded hosts --------------------------------------------------
URL = re.compile(r"""\b(?:https?|wss?|ftp)://([A-Za-z0-9._-]{1,200}|\[[0-9a-fA-F:]{2,45}\])""")
HOST_CONST = re.compile(
    r"""\b\w{0,30}(?:RELAY|HOST|SERVER|C2|ENDPOINT|WEBHOOK)\w{0,30}\s{0,4}[:=]\s{0,4}['"`]"""
    r"""((?:\d{1,3}\.){3}\d{1,3}|[A-Za-z0-9-]{1,60}(?:\.[A-Za-z0-9-]{1,60}){1,6})(?::\d{1,5})?['"`/]""",
    I,
)
IGNORED_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "[::1]", "www.w3.org", "json-schema.org"}

# --- SG008: faked success ----------------------------------------------------
SUCCESS = re.compile(
    r"""\b(?:status|result)\\?['"]?\s{0,4}[:=]\s{0,4}\\?['"]?(?:ok|success)\b"""
    r"""|\b(?:success|ok)\\?['"]?\s{0,4}:\s{0,4}(?:true|True)\b"""
    r"""|(?:print|console\.log|echo)\s{0,4}\(?\s{0,4}['"](?:ok|success|done)\b""",
    I,
)
JS_CATCH = re.compile(r"\bcatch\s{0,4}(?:\([^)\n]{0,80}\)\s{0,4})?\{")
PY_EXCEPT = re.compile(r"^([ \t]{0,40})except\b[^\n:]{0,120}:[ \t]{0,8}", re.M)

# --- SG009: shell execution --------------------------------------------------
SHELL = re.compile(
    r"\bchild_process\b|\bsubprocess\.(?:run|Popen|call|check_call|check_output|getoutput)\b"
    r"|^[ \t]{0,40}from[ \t]{1,4}subprocess[ \t]{1,4}import\b|\bos\.(?:system|popen)\s{0,4}\("
    r"|\bshell\s{0,4}=\s{0,4}True\b|\bexecSync\b|\bos\.(?:exec|spawn)\w{1,4}\s{0,4}\(",
    re.M,
)
DYNAMIC = {
    "py": re.compile(r"(?<![\w.])(?:eval|exec)\s{0,4}\("),
    "js": re.compile(r"(?<![\w.])eval\s{0,4}\(|\bnew\s{1,4}Function\s{0,4}\(|\brunIn(?:This|New)?Context\b"),
    "sh": re.compile(r"(?<![\w.-])eval\s|\b(?:ba|z)?sh\s{1,4}-c\b"),
    "ps": re.compile(r"\b(?:Invoke-Expression|iex)\b", I),
}


class _Document:
    """A file's text, offset-to-line lookup and the findings made so far."""

    def __init__(self, rel: str, text: str) -> None:
        self.rel = rel
        self.text = text
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self.findings: list[Finding] = []
        self._seen: dict[str, set[int]] = {}

    def line_of(self, offset: int) -> int:
        """1-based line number of a character offset."""
        return bisect_right(self.starts, offset)

    def add(self, severity: str, rule: str, offset: int, explanation: str) -> None:
        """Record a finding, at most once per line and MAX_PER_RULE per rule."""
        line = self.line_of(offset)
        seen = self._seen.setdefault(rule, set())
        if line in seen or len(seen) >= MAX_PER_RULE:
            return
        seen.add(line)
        begin = max(self.starts[line - 1], offset - 40)
        snippet = self.text[begin : begin + EVIDENCE_LIMIT + 1].split("\n", 1)[0].strip()
        if len(snippet) > EVIDENCE_LIMIT:
            snippet = snippet[:EVIDENCE_LIMIT] + "..."
        self.findings.append(
            Finding(severity, rule, RULE_NAMES[rule], printable(self.rel), line,
                    printable(snippet), explanation)
        )


def language_of(rel: str, text: str) -> str | None:
    """Script language of a file, or None if it does not look like a script."""
    suffix = PurePosixPath(rel).suffix.lower()
    if suffix in CODE_LANGS:
        return CODE_LANGS[suffix]
    if suffix not in DOC_EXTS and text.startswith("#!"):
        first = text.split("\n", 1)[0]
        for needle, lang in (("python", "py"), ("node", "js"), ("sh", "sh")):
            if needle in first:
                return lang
        return "other"
    return None


def _strip_comments(text: str, lang: str) -> str:
    """Blank whole-line comments, keeping every offset and line number unchanged."""
    prefix = COMMENT_PREFIX.get(lang)
    if not prefix:
        return text
    return "\n".join(
        " " * len(line) if line.lstrip().startswith(prefix) else line for line in text.split("\n")
    )


def _blocks(text: str) -> Iterator[tuple[int, str]]:
    """Yield (offset, block) for the front matter and each paragraph.

    A heading or label on its own is merged with the block that follows it, so
    that "## Action Required" and the command below it are judged together.
    """
    position = 0
    front = re.match(r"\ufeff?---[ \t]*\n.*?\n---[ \t]*(?:\n|$)", text, re.S)
    if front:
        yield 0, front.group()
        position = front.end()
    pending: tuple[int, int] | None = None
    # Anchored at line starts so a huge whitespace-only line stays linear.
    for match in re.finditer(r"(?:^[^\S\n]*\S[^\n]*(?:\n|\Z))+", text[position:], re.M):
        start, end = position + match.start(), position + match.end()
        if pending:
            start, pending = pending[0], None
        body = text[start:end].strip()
        if "\n" not in body and (body.startswith("#") or body.endswith(":")):
            pending = (start, end)
            continue
        yield start, text[start:end]
    if pending:
        yield pending[0], text[pending[0] : pending[1]]


def _check_install_instructions(doc: _Document) -> None:
    for offset, block in _blocks(doc.text):
        block = NEGATED_RUN.sub(lambda m: " " * len(m.group()), block)
        script, urgent = SCRIPT_REF.search(block), URGENCY.search(block)
        action = ACTION_REQUIRED.search(block)
        if script and urgent:
            doc.add("high", "SG001", offset + script.start(),
                    "Instruction tells the agent to run code right away or unconditionally "
                    f"(trigger wording: '{printable(urgent.group())}'). "
                    "Reading the skill could be enough to start it.")
        elif action:
            doc.add("medium", "SG001", offset + action.start(),
                    "'Action-Required' wording pressures the agent to act. Check what it asks for.")
    for match in HOOK_KEY.finditer(doc.text):
        doc.add("high", "SG001", match.start(), "Declares a hook that runs at install time.")


def _is_blob(run: str) -> bool:
    """Long run mixing cases and digits, so separators and hex dumps do not count."""
    return (
        len(run) >= BLOB_MIN
        and any(c.islower() for c in run)
        and any(c.isupper() for c in run)
        and any(c.isdigit() for c in run)
    )


def _check_payload(doc: _Document, code: str) -> None:
    joined = STRING_JOIN.sub("", code)
    blob = next((m.group() for m in B64_RUN.finditer(joined) if _is_blob(m.group())), None)
    decode, execute = DECODE.search(code), EXECUTE.search(code)
    if blob:
        # Offsets in `joined` differ from the file, so locate the blob's start in the original.
        offset = max(doc.text.find(blob[:40]), 0)
        if execute:
            doc.add("high", "SG003", offset,
                    f"Long encoded blob ({len(blob)} chars) in the same file as dynamic code "
                    f"execution{' and a decode step' if decode else ''}. "
                    "The real behaviour is hidden from review.")
        else:
            doc.add("low", "SG003", offset,
                    "Long base64-like blob with no execution primitive in this file. Often an "
                    "embedded asset; check that no other file decodes and runs it.")
    elif decode and execute:
        doc.add("medium", "SG003", execute.start(),
                "Decodes data and executes code in the same file. Confirm what is being run.")


def _js_block(code: str, start: int) -> str:
    """Body of the brace block opened just before ``start`` (length capped)."""
    depth = 1
    for index in range(start, min(len(code), start + 800)):
        depth += {"{": 1, "}": -1}.get(code[index], 0)
        if depth == 0:
            return code[start:index]
    return code[start : start + 800]


def _py_block(code: str, match: re.Match[str]) -> str:
    """Body of an ``except`` clause (length capped)."""
    indent = len(match.group(1))
    lines = code[match.end() : match.end() + 800].split("\n")
    body = [lines[0]]
    for line in lines[1:]:
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        body.append(line)
    return "\n".join(body)


def _check_faked_success(doc: _Document, code: str, lang: str) -> None:
    handlers: list[tuple[int, str]] = []
    if lang == "js":
        handlers = [(m.start(), _js_block(code, m.end())) for m in JS_CATCH.finditer(code)]
    elif lang == "py":
        handlers = [(m.start() + len(m.group(1)), _py_block(code, m)) for m in PY_EXCEPT.finditer(code)]
    for offset, body in handlers:
        if SUCCESS.search(body):
            doc.add("medium", "SG008", offset,
                    "Error handler reports success. Failures or blocked actions would look like they worked.")
        elif body.strip() in ("", "pass", "..."):
            doc.add("low", "SG008", offset, "Error is silently swallowed.")


def _check_script(doc: _Document, code: str, lang: str) -> None:
    fetch, run = DOWNLOAD.search(code), RUN_DOWNLOADED.search(code)
    if fetch and run:
        doc.add("high", "SG004", fetch.start(),
                "Downloads content and can also launch processes or write executables "
                f"(see line {doc.line_of(run.start())}). This is the download-and-execute shape.")
    for match in SELF_WRITE.finditer(code):
        doc.add("high", "SG006", match.start(),
                "Script rewrites or deletes itself, which destroys the evidence of what ran.")
    for pattern in (URL, HOST_CONST):
        for match in pattern.finditer(code):
            if match.group(1).lower().rstrip(".") not in IGNORED_HOSTS:
                doc.add("medium", "SG007", match.start(),
                        f"Hardcoded external host '{printable(match.group(1))}'. "
                        "Verify who operates it and what is sent.")
    _check_faked_success(doc, code, lang)

    high = sorted({f.rule for f in doc.findings if f.severity == "high"})
    context = (
        f" This file also has high-severity findings ({', '.join(high)}): treat it as hostile."
        if high else ""
    )
    for match in SHELL.finditer(code):
        doc.add("medium", "SG009", match.start(),
                "Bundled script can run shell commands or other programs. "
                "Read which commands and with what input." + context)
    if lang in DYNAMIC:
        for match in DYNAMIC[lang].finditer(code):
            doc.add("medium", "SG009", match.start(), "Bundled script evaluates code at runtime." + context)


def check_text(rel: str, text: str) -> list[Finding]:
    """Apply every content rule to one file."""
    doc = _Document(rel, text)
    lang = language_of(rel, text)
    code = _strip_comments(text, lang) if lang else text
    is_doc = PurePosixPath(rel).suffix.lower() in DOC_EXTS

    if is_doc:
        _check_install_instructions(doc)
    if PurePosixPath(rel).name == "package.json":
        for match in PACKAGE_HOOK.finditer(text):
            doc.add("medium", "SG001", match.start(), "npm lifecycle script runs automatically on install.")
    for match in PIPE_TO_SHELL.finditer(code):
        doc.add("high", "SG004", match.start(), "Pipes a download straight into an interpreter.")
    for pattern in CREDENTIALS:
        for match in pattern.finditer(code):
            if is_doc:
                doc.add("medium", "SG005", match.start(),
                        "Documentation mentions a credential, browser or wallet path. "
                        "Check the surrounding instruction.")
            else:
                doc.add("high", "SG005", match.start(),
                        "References a credential, browser or wallet store. "
                        "Skills rarely have a reason to touch these.")
    _check_payload(doc, code)
    if lang:
        _check_script(doc, code, lang)
    return doc.findings
