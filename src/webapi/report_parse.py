"""Read the structure of the pipeline's markdown report, so the report views present the
results exactly as that report does.

The comprehensive report is the reference presentation: its "All Findings" table lists
the reported issues (related findings grouped under a lead, e.g. ``VG-013 (+VG-002,
VG-004)``); findings absent from it are hardening items. Each reported issue has a
``### <ID>: <title>`` section with the description, exploitation, how it was proven and
the remediation. Everything here is text processing of agent-written content: no
rendering, no execution.
"""
from __future__ import annotations

import re

FINDING_ID = r"(?:VG|SCA-VULN|CH|INTEGRITY)-\d+"

# Vigilo's own rating lines inside a finding section repeat (and may contradict) the final
# ratings the views show: they are dropped from the write-ups.
_META_LINE = re.compile(r"^\*\*(?:Severity|Status|Location|Fix|Verification|CVSS|Confidence):\*\*.*$\n?", re.M)
# Executive-summary sentences that quote counts (shown as tiles instead).
# Possessive quantifiers: no backtracking over whitespace, so hostile text (a long run of
# spaces) costs linear time.
_COUNTS = re.compile(r"\b\d+\s++(?:(?:unique|canonical)\s++)?(?:\*\*)?findings\b|\b\d+\s++(?:Critical|High|Medium|Low)\b", re.I)
_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_PRIORITY = re.compile(r"^\W*(?:priorit|the highest-leverage|applying these)", re.I)
_PROOF_LABELS = r"Setup|Steps|Observed output|What this proves|Limitations|Proof of impact"


def norm_severity(value: str) -> str:
    s = (value or "").strip().strip("*_ ").lower()   # "**High**" is "high"
    return {"informational": "info", "none": "info", "": "info"}.get(s, s)


def _scan(md_text: str) -> list[tuple[str, bool]]:
    """The lines, each marked True when inside a fenced code block (fence lines
    included): a ``## ...`` line in a code block is code, not a heading."""
    out, fence = [], ""
    for line in md_text.split("\n"):
        m = _FENCE.match(line)
        if fence:
            out.append((line, True))
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence) and not line[m.end():].strip():
                fence = ""
        elif m and not (m.group(1)[0] == "`" and "`" in line[m.end():]):
            fence = m.group(1)
            out.append((line, True))
        else:
            out.append((line, False))
    return out


def _is_heading(line: str, level: int) -> bool:
    """A heading of this level or higher (``##`` stops a ``###`` section)."""
    m = re.match(r"^(#{1,6}) ", line)
    return bool(m) and len(m.group(1)) <= level


def _blocks(md_text: str, start: re.Pattern, level: int) -> list[tuple[re.Match, str]]:
    """(match of the heading line, body) for each heading matching ``start``; a body
    runs to the next heading of the same or a higher level outside code blocks."""
    lines = _scan(md_text)
    out, cur, body = [], None, []
    for line, code in lines:
        text = line.rstrip("\r")
        if not code and _is_heading(text, level):
            if cur is not None:
                out.append((cur, "\n".join(body).strip()))
                cur, body = None, []
            m = start.match(text)
            if m:
                cur = m
                continue
        if cur is not None:
            body.append(line)
    if cur is not None:
        out.append((cur, "\n".join(body).strip()))
    return out


def section(md_text: str, heading: str) -> str:
    """Body of a ``## heading`` chapter."""
    found = _blocks(md_text, re.compile(rf"^## {re.escape(heading)}\s*$"), 2)
    return found[0][1] if found else ""


def _cells(line: str, raw: bool = False) -> list[str]:
    """Cells of a markdown table row, as GitHub-flavoured markdown splits them: on every
    ``|`` except an escaped one (``\\|``), before any inline markup (so a code span
    does not protect a pipe). Linear time."""
    cells, cur, i, n = [], [], 0, len(line)
    while i < n:
        c = line[i]
        if c == "\\" and i + 1 < n and line[i + 1] == "|":
            cur.append("|")
            i += 2
            continue
        if c == "|":
            cells.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    cells.append("".join(cur))
    if cells and not cells[0].strip():
        cells = cells[1:]
    if cells and not cells[-1].strip():
        cells = cells[:-1]
    return cells if raw else [c.strip() for c in cells]


def reported_table(md_text: str) -> list[dict]:
    """Rows of the "### All Findings" table: lead id, grouped ids, severity, title, status."""
    found = _blocks(md_text, re.compile(r"^### All Findings\s*$"), 3)
    rows, width, seen = [], 0, set()
    for line in (found[0][1] if found else "").splitlines():
        raw = _cells(line.strip(), raw=True)
        if len(raw) < 6:
            continue
        width = width or len(raw)            # the header row gives the number of columns
        if len(raw) > width:                 # an unescaped "|" in the title: keep it there, as written
            extra = len(raw) - width
            raw = raw[:4] + ["|".join(raw[4:5 + extra])] + raw[5 + extra:]
        cells = [c.strip() for c in raw]
        lead = re.match(rf"\**({FINDING_ID})\**(?:\s*\(\+([^)]*)\))?", cells[1])
        if lead and lead.group(1) not in seen:   # a repeated row adds nothing
            seen.add(lead.group(1))
            rows.append({"id": lead.group(1), "members": re.findall(FINDING_ID, lead.group(2) or ""),
                         "severity": norm_severity(cells[3]) if cells[3] else "", "title": cells[4], "status": cells[5]})
    return rows


def finding_sections(md_text: str) -> dict[str, str]:
    """``### <ID>: title`` sections, up to the next finding or chapter (headings inside
    code blocks do not count)."""
    out: dict[str, str] = {}
    for m, body in _blocks(md_text, re.compile(rf"^### ({FINDING_ID})\b"), 3):
        out.setdefault(m.group(1), body)
    return out


def internal_commit(md_text: str) -> str:
    """The commit named in the report header: the pipeline's own workspace commit."""
    m = re.search(r"^\*\*Branch:\*\*.*?\*\*Commit:\*\*\s*`?([0-9a-f]{7,40})`?", md_text, re.M)
    return m.group(1) if m else ""


def with_source_commit(md_text: str, commit: str, branch: str = "") -> str:
    """Show the analysed source instead of the workspace commit: every mention of the
    workspace commit is replaced, and the header line names the real commit (and the
    branch when known), or is dropped when the source commit is unknown)."""
    hc = internal_commit(md_text)
    if hc and commit and not commit.startswith(hc):
        md_text = re.sub(rf"\b{hc}[0-9a-f]*\b", commit[:len(hc)], md_text)
    parts = ([f"**Branch:** `{branch}`"] if branch else []) + ([f"**Commit:** `{commit}`"] if commit else [])
    line = " | ".join(parts) + "\n" if commit else ""   # an unknown branch is left out, not "n/a"
    return re.sub(r"^\*\*Branch:\*\*.*$\n?", line, md_text, count=1, flags=re.M)


def clean_writeup(sec: str, demonstrated: bool) -> str:
    sec = _META_LINE.sub("", sec)
    # the proof script source sits in raw <details>; raw HTML is never rendered
    sec = re.sub(r"<summary>([^<\n]{0,500})</summary>", r"**\1**\n", sec)   # bounded: linear time
    sec = re.sub(r"</?details>", "", sec)
    # the labelled items (1. Setup, 2. Steps, ...) are lead-ins, not a list: otherwise the
    # real steps nested between code blocks render with broken numbering
    sec = re.sub(rf"^[ \t]*\d+\.[ \t]+(\*\*(?:{_PROOF_LABELS})\.?\*\*)", r"\n\1", sec, flags=re.M)
    if not demonstrated:
        sec = sec.replace("How this was proven", "How this was checked")
    return re.sub(r"\n{3,}", "\n\n", sec).strip()


def writeup_parts(sec: str) -> dict[str, str]:
    """A cleaned section split into how it can be exploited / how it was proven or
    checked / remediation. The description paragraph is left out (shown on its own)."""
    proof_at = re.search(r"^#{4,5} How this was (?:proven|checked)\b.*$", sec, re.M)
    remed_at = re.search(r"^#{4,5} Remediation\b.*$", sec, re.M)
    end_exploit = proof_at.start() if proof_at else (remed_at.start() if remed_at else len(sec))
    exploit = re.sub(r"^\*\*Description\.\*\*.*?(?=\n\s*\n|\Z)", "", sec[:end_exploit], flags=re.M | re.S)
    proof = ""
    if proof_at:
        end = remed_at.start() if remed_at and remed_at.start() > proof_at.start() else len(sec)
        proof = sec[proof_at.end():end]
    remed = sec[remed_at.end():] if remed_at else ""
    return {"exploit": exploit.strip(), "proof": proof.strip(), "remediation": remed.strip()}


def executive_summary(md_text: str) -> dict[str, list[str]]:
    """Scope paragraph, main risks and priorities, without the sentences quoting counts."""
    paras = []
    for p in (p.strip() for p in re.split(r"\n\s*\n", section(md_text, "Executive Summary"))):
        if not p or p.startswith(("#", "|")):
            continue
        sentences = re.split(r"(?<=[.!?])\s+(?=[A-Z*])", p)
        if _COUNTS.search(sentences[0]):
            continue  # the paragraph that tallies findings
        kept = [x for x in sentences if not _COUNTS.search(x)]
        if kept:
            paras.append(" ".join(kept))
    rest = paras[1:]
    return {"scope": paras[:1], "risks": [p for p in rest if not _PRIORITY.search(p)],
            "priorities": [p for p in rest if _PRIORITY.search(p)]}


def root_causes(md_text: str) -> list[dict]:
    body = section(md_text, "Systemic Root Causes")
    out = []
    for part in re.split(r"^### Root Cause \d+:\s*", body, flags=re.M)[1:]:
        title, _, rest = part.partition("\n")
        rest = re.split(r"^#{1,3} ", rest, flags=re.M)[0]
        affected = re.search(r"\*\*Affected findings:\*\*\s*([^\n]*)", rest)
        remediation = re.search(r"\*\*Remediation:\*\*\s*(.*)", rest, re.S)
        desc = rest[:remediation.start()] if remediation else rest
        desc = re.sub(r"\*\*Affected findings:\*\*[^\n]*", "", desc).strip()
        out.append({"title": title.strip(), "affected": re.findall(FINDING_ID, affected.group(1)) if affected else [],
                    "description": desc, "remediation": remediation.group(1).strip() if remediation else ""})
    return out


def header_value(md_text: str, key: str) -> str:
    m = re.search(rf"^\*\*{key}:\*\*([^\n]*)", md_text, re.M)   # linear: no backtracking
    return m.group(1).strip().strip("`").strip() if m else ""


def models(md_text: str) -> list[str]:
    v = header_value(md_text, "Models") or header_value(md_text, "Model")
    return [x.strip(" `") for x in v.split(",") if x.strip(" `")]


def live_target(md_text: str) -> str:
    v = header_value(md_text, "Target")
    return "" if not v or "code-only" in v.lower() else v
