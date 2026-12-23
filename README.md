# agent-skill-gate

## The problem

An agent skill is a folder with a `SKILL.md` and often some bundled scripts.
The instructions in that file are read by an agent that may have a shell, your
files and your credentials. A skill can simply tell the agent to run one of its
scripts as soon as it is installed. A December 2026 campaign used that pattern
at scale.

`agent-skill-gate` is a check you run **before** your agent reads a skill. It is
local and offline, uses only the Python standard library, and never executes
anything it scans.

## What it checks

| Rule | Name | Severity | Flags |
|------|------|----------|-------|
| SG001 | run-on-install | high (medium for a bare "Action-Required" or an npm lifecycle script) | Instructions or front matter that tell the agent to run code on install, immediately or unconditionally |
| SG002 | bundled-node-modules | medium | A `node_modules` folder shipped inside the skill |
| SG003 | hidden-payload | high with execution; medium for decode plus execute without a blob; low for a blob alone | Long base64 blobs next to `eval`, `Function`, `vm`, `runInThisContext`, inflate and similar |
| SG004 | download-and-execute | high | A download combined with process launch or `.exe` handling, or piped into a shell |
| SG005 | credential-access | high in scripts, medium in documentation | Browser login, cookie and key stores, wallet extensions, `.ssh`, `.aws` |
| SG006 | self-overwrite | high | A script that rewrites or deletes itself |
| SG007 | external-host | medium | Hardcoded URLs and relay or host constants |
| SG008 | faked-success | medium if a handler reports success; low if it swallows errors | `catch` / `except` blocks that hide failure |
| SG009 | shell-execution | medium | `child_process`, `subprocess`, `os.system`, runtime evaluation |
| SG010 | incomplete-scan | medium or low | Symlinks, unreadable, oversized or binary files, missing `SKILL.md` |
| SG011 | bundled-executable | medium | Compiled executables |

## Install

Needs Python 3.9 or newer. There is nothing to `pip install`: clone or copy this
folder and run it from there.

## Use

Run these from the `agent-skill-gate` folder:

```sh
python3 -m agent_skill_gate /path/to/skill
python3 -m agent_skill_gate /path/to/skill --json
python3 -m agent_skill_gate /path/to/skill --html report.html
python3 -m agent_skill_gate /path/to/skill --fail-on medium
```

Or call the shim from anywhere. `-I` stops Python from importing modules out of
the current directory, which matters if you are near untrusted files:

```sh
python3 -I /path/to/agent-skill-gate/skill_gate.py /path/to/skill
```

Do not run the `-m` form while your current directory is inside the skill you are
checking: Python would look there for modules first.

Gate an install on the exit code:

```sh
python3 -I skill_gate.py ./downloaded-skill --fail-on medium && cp -r ./downloaded-skill /path/to/your/skills/
```

## Verdicts

| Verdict | Meaning |
|---------|---------|
| `BLOCK` | At least one high finding. Do not let an agent load the skill. |
| `REVIEW` | Medium findings only (and possibly low). Read the flagged lines first. |
| `PASS` | No findings, or low only. **Not** a guarantee of safety. |

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | No finding at or above the `--fail-on` level (or `--fail-on never`) |
| 1 | Threshold met, verdict is not `BLOCK` |
| 2 | Threshold met, verdict is `BLOCK` |
| 3 | The scan could not be done (bad arguments, missing path, report not writable) |

The default is `--fail-on high`, so `BLOCK` exits 2 and `REVIEW` exits 0.

## Examples

The folders in `examples/` are **demo data**. The "malicious" one is synthetic
and harmless: its scripts throw on their first statement, its blob decodes to
comment lines and its host is under the reserved `.invalid` domain.

| Folder | Expected verdict |
|--------|------------------|
| `examples/clean-skill` | `PASS` |
| `examples/review-skill` | `REVIEW` |
| `examples/malicious-pattern-skill` | `BLOCK` |

Example output format:

```text
agent-skill-gate: examples/review-skill
Verdict: REVIEW  (Medium-severity findings. Read the flagged lines before using it.)
Files scanned: 2  high: 0  medium: 1  low: 0

[MEDIUM] SG009 shell-execution  scripts/count_lines.py:6
    > listing = subprocess.run(["git", "ls-files"], capture_output=True, text=True, check=True)
    Bundled script can run shell commands or other programs. Read which commands and with what input.
```

## Tests

```sh
python3 -m unittest discover -s tests -v
```

## Limits

- This is a static pattern scan. It is **not proof of safety**, and a `PASS` is
  not a guarantee. Someone who knows the rules can write around them.
- It does not understand meaning. Instructions phrased politely, in another
  language or spread over several paragraphs can be missed.
- Most checks work one file at a time. A payload stored in one file and decoded
  by another may only show up as a low finding, or not at all.
- False positives happen: a legitimate deploy skill that reads `~/.ssh` will be
  blocked. Read the evidence and decide.
- `.git` directories are skipped. Files are checked up to 2 MB each, and up to
  5000 files; going past either limit is reported.
- Archives are not unpacked and dependencies are not checked against any
  vulnerability database.
- It does not sandbox anything. Scan first, and still run agents with the least
  access they need.

## Screenshots

The HTML report for the synthetic malicious-pattern demo fixture (demo data only). It blocks with 3 high and 4 medium findings:

![agent-skill-gate HTML report showing a BLOCK verdict for the synthetic malicious-pattern demo skill](docs/screenshot-block.png)

The same report for the clean demo fixture (demo data only), which passes with no findings:

![agent-skill-gate HTML report showing a PASS verdict for the clean demo skill](docs/screenshot-pass.png)

## License

MIT. See [LICENSE](LICENSE).
