"""Shareable report for a white-box run: a self-contained HTML page, and the package for
code owners (the page plus the proposed patches, the proof scripts and the pipeline's
raw reports, in one zip).

Deterministic: it reformats what the pipeline already produced (``report_view`` and the
markdown report, read through ``report_parse``); no model is called. The page embeds its
data as escaped JSON, renders it with ``textContent``, converts markdown with raw HTML
disabled, and carries a CSP that forbids any external load, so agent-written text can
neither run script nor fetch anything.
"""
from __future__ import annotations

import html
import io
import json
import logging
import re
import tempfile
import zipfile
from collections.abc import Callable, Iterable
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from typing import BinaryIO

from markdown_it import MarkdownIt

ASSETS = Path(__file__).with_name("report_assets")
log = logging.getLogger(__name__)
# raw HTML off; images off: agent-written markdown must not make the reader's browser fetch anything
_MD = MarkdownIt("commonmark", {"html": False, "linkify": False}).enable("table").disable("image")

README = """{name} - security assessment
========================================

Open security-assessment.html in a web browser: it is the report.

What else is in this folder:

  patches/                 Proposed fixes, one .patch file per finding or group of
                           findings. Generated automatically: review before applying.
  proof-scripts/           The proof scripts Vigilo wrote to reproduce findings.
  raw-vigilo-reports/      Vigilo's original reports in markdown, from which the HTML
                           report is generated. Complementary: the HTML report presents
                           their findings and analysis; read these for the complete
                           original text (for example the coverage notes).
"""


@lru_cache(maxsize=1)
def _assets() -> tuple[str, str]:
    return (ASSETS / "report.css").read_text(encoding="utf-8"), (ASSETS / "report.js").read_text(encoding="utf-8")


def _render(md_text: str) -> str:
    return _MD.render(md_text) if md_text else ""


def _package_paths(text: str) -> str:
    """The pipeline's texts point at its own folder layout: use the package's names."""
    text = text.replace("deliverables/harnesses/", "proof-scripts/").replace("deliverables/patches/", "patches/")
    return re.sub(r"(?<![\w/])harnesses/", "proof-scripts/", text)


def _finding(f: dict) -> dict:
    """The page's finding shape (shared with the standalone report generator)."""
    w = f.get("writeup") or {}
    out = {
        "id": f["id"], "title": f["title"], "source": f["source"], "category": f["category"],
        "severity": f["severity"], "prover": f["proof"], "confidence": f["confidence"],
        "possible_fp": f["possible_false_positive"], "in_report": f["in_report"], "cwe": f["cwe"],
        "location": f["location"], "description": f["description"], "attack_path": f["attack_path"],
        "entry_point": f["entry_point"], "source_sink": f["data_flow"], "preconditions": f["preconditions"],
        "prover_summary": f["proof_summary"], "witness": f["proof_input"], "rationale": f["rationale"],
        "framing_correction": f["note"], "conditional_on": f["conditional_on"], "reachability": f["reachability"],
        "package": f["package"], "fixed_version": f["fixed_version"], "cves": f["cves"], "manifest": f["manifest"],
        "fix_branch": "yes" if f["has_fix"] else "", "fix_status": f["fix_status"], "fix_method": f["fix_method"],
        "proof_script": f["proof_script"], "patches": f["patches"], "evidence": f.get("evidence", ""),
        "legit": f.get("legitimate_reason", ""), "combines": f.get("combines", []),
        "hardening": f.get("hardening", False), "member_of": f.get("member_of", ""),
        "accepted_risk": f.get("accepted_risk", ""),
        "members": [{"id": m["id"], "title": m["title"], "location": m["location"], "prover": m["proof"],
                     "proof_script": m["proof_script"], "severity": m["severity"]} for m in f.get("members", [])],
        "member_ids": " ".join(m["id"] for m in f.get("members", [])),
        "demonstrated_by": f.get("demonstrated_by", []), "partial_by": f.get("partial_by", []),
    }
    if w:
        out["full_html"] = "1"
        for key, part in (("exploit_html", "exploit"), ("proof_html", "proof"), ("remed_html", "remediation")):
            if w.get(part):
                out[key] = _render(w[part])
    return out


def _lines(value) -> list[str]:
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    return [x.strip() for x in str(value or "").splitlines() if x.strip()]


def page_data(view: dict, *, name: str, commit: str = "", branch: str = "", source: str = "",
              finished_at: datetime | None = None, scan_config: dict | None = None,
              standalone: bool = True, run_key: str = "") -> dict:
    fixes = view.get("fixes") or {}
    sc = scan_config or {}
    summary = view.get("summary") or {}
    return {
        "key": "report", "name": name, "standalone": standalone,
        "run_key": run_key,   # keeps each report's "Reviewed" ticks apart in the browser
        "findings": [_finding(f) for f in view.get("findings") or []],
        "fix_branches": fixes.get("patches", 0), "fix_findings": fixes.get("findings_covered", 0),
        "fix_verification": {"pass": fixes.get("verified", 0), "fail": fixes.get("incomplete", 0),
                             "not_tested": fixes.get("not_verified", 0)},
        "meta": {"commit": commit, "branch": branch, "source": source},
        "context": {"description": str(sc.get("description") or "").strip(),
                    "focus": _lines(sc.get("focus")), "avoid": _lines(sc.get("avoid"))},
        "date": f"{finished_at.day} {finished_at:%B %Y}" if finished_at else "",
        "live_target": view.get("live_target", ""),
        "models": view.get("models", []),
        "dependencies_checked": view.get("dependencies_checked", True),
        "accepted_risks": view.get("accepted_risks"),
        "scope_html": [_render(p) for p in summary.get("scope", [])],
        "risks_html": [_render(p) for p in summary.get("risks", [])],
        "priorities_html": [_render(p) for p in summary.get("priorities", [])],
        "root_causes": [{"title": r["title"], "affected": r["affected"], "desc_html": _render(r["description"]),
                         "remediation_html": _render(r["remediation"])} for r in view.get("root_causes", [])],
        "paths": {"proof": "proof-scripts/", "patches": "patches/",
                  "full": "raw-vigilo-reports/assessment-report.md",
                  "remediation": "raw-vigilo-reports/remediation-report.md" if view.get("remediation_markdown") else ""},
    }


def _safe_json(obj) -> str:
    # inside <script type="application/json">: never let data close the tag
    return json.dumps(obj, ensure_ascii=False).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def render(data: dict) -> str:
    css, js = _assets()
    title = f"{data['name']} — security assessment"
    reported = sum(1 for f in data["findings"]
                   if not f.get("member_of") and not f.get("hardening") and not f.get("accepted_risk"))
    subtitle = f"{reported} reported issue{'' if reported == 1 else 's'} · white-box assessment by Vigilo"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:">
<title>{html.escape(title)}</title><style>{css}</style></head>
<body><div class="viz-root"><div class="wrap wide">
<header class="top"><div><h1>{html.escape(title)}</h1><div class="sub">{html.escape(subtitle)}</div></div>
<button class="btn" id="theme" type="button">Toggle light / dark</button></header>
<p class="note">Confidential: contains unpublished vulnerability details.</p>
<main id="app"></main>
</div></div>
<script type="application/json" id="data">{_safe_json(data)}</script>
<script>{js}</script>
</body></html>"""


def package_folder(name: str) -> str:
    """The package's top folder: the repository name made safe as one path component
    (no separators, no leading dots, no control characters), so the zip cannot write
    outside the folder it is extracted into."""
    clean = re.sub(r"[\\/\x00-\x1f\x7f]+", "-", name or "")
    clean = re.sub(r"^[.\s-]+|[\s-]+$", "", re.sub(r"\s+", " ", clean))
    return f"{clean or 'Repository'} - security assessment"


def _open_source(source):
    if isinstance(source, (bytes, bytearray)):
        return io.BytesIO(source)
    return source()


def package_zip(data: dict, view: dict, patches: Iterable[tuple[str, object]],
                proof_scripts: Iterable[tuple[str, object]], max_bytes: int) -> BinaryIO:
    """The code-owner package: the report, the patches, the proof scripts and the raw
    reports, under one top folder, in a spooled temporary file positioned at 0 (it
    moves to disk when large, so memory stays small).

    ``patches`` / ``proof_scripts`` are (relative name, source) pairs; a source is the
    content, or a function opening it (read only when written, never more than the
    room left). The report, raw reports and README are always written; when the
    patches and proof scripts would exceed ``max_bytes``, the rest is left out and
    listed in MISSING-FILES.txt, and the README says so."""
    folder = package_folder(data.get("name", ""))
    pkg = dict(data, standalone=False, findings=[
        {k: (_package_paths(v) if k.endswith("_html") and isinstance(v, str) else v) for k, v in f.items()}
        for f in data["findings"]])
    tmp = tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024)
    missing: list[str] = []
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zf:
        def write(rel: str, content: bytes) -> None:
            zf.writestr(folder + "/" + "/".join(p.replace("\\", "_") for p in rel.split("/")), content)

        write("security-assessment.html", render(pkg).encode("utf-8"))
        write("raw-vigilo-reports/assessment-report.md", _package_paths(view.get("report_markdown") or "").encode("utf-8"))
        if view.get("remediation_markdown"):
            write("raw-vigilo-reports/remediation-report.md", _package_paths(view["remediation_markdown"]).encode("utf-8"))
        total = 0
        for prefix, items in (("patches", patches), ("proof-scripts", proof_scripts)):
            for name, source in items:
                rel = f"{prefix}/{name}"
                if missing:                       # past the cap: list the rest, read nothing more
                    missing.append(rel)
                    continue
                fh = _open_source(source)
                if fh is None:
                    continue
                with fh:
                    content = fh.read(max(0, max_bytes - total) + 1)
                if total + len(content) > max_bytes:
                    missing.append(rel)
                    continue
                total += len(content)
                write(rel, content)
        readme = README.format(name=data.get("name", ""))
        if missing:
            readme += ("\nSome files did not fit in this package (size limit) and are listed in\n"
                       "MISSING-FILES.txt. Download them from the run page in Vigilo.\n")
            write("MISSING-FILES.txt", ("\n".join(missing) + "\n").encode("utf-8"))
            log.warning("report package for %s left out %d file(s) over the size limit", data.get("name"), len(missing))
        write("README.txt", readme.encode("utf-8"))
    tmp.seek(0)
    return tmp
