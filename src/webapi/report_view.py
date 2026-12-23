"""Structured view of a white-box run's results, for the in-app report page.

Joins the deliverables the pipeline writes (findings index, findings assessment,
dependency scan, remediation manifest, patches, proof scripts) into one document per
finding with its final severity and confidence, its proof result, the proposed patch
and whether the fix was verified. The markdown reports are passed through as text;
the UI renders them without raw HTML.

Everything here is agent-written content: it is read through ``safefs`` (no symlinks),
size-capped, and treated as data only.
"""
from __future__ import annotations

import json
import re
from typing import Any

from src.webapi import report_parse, safefs
from src.webapi.reports import REPORT_FILENAME, _deliverable_parts, patch_names

SEV_ORDER = ["critical", "high", "medium", "low", "info"]

JSON_MAX_BYTES = 16 * 1024 * 1024
MARKDOWN_MAX_BYTES = 4 * 1024 * 1024
PATCH_MAX_BYTES = 60 * 1024
PATCHES_TOTAL_MAX_BYTES = 4 * 1024 * 1024
PROOF_DIR = "harnesses"

_FINDING_ID = re.compile(report_parse.FINDING_ID)


def _read(data_dir: str, session_id: str, *rel: str, max_bytes: int) -> bytes | None:
    return safefs.read_bytes(data_dir, *_deliverable_parts(session_id, *rel), max_bytes=max_bytes)


def _json(data_dir: str, session_id: str, rel: str) -> Any:
    raw = _read(data_dir, session_id, rel, max_bytes=JSON_MAX_BYTES)
    if raw is None:
        return None
    try:
        return json.loads(raw.decode("utf-8", errors="replace"))
    except (ValueError, RecursionError):   # malformed, or nested too deep to parse
        return None


def _list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _branch_ids(branch: dict) -> list[str]:
    """A fix branch's finding ids: a list, or a single id given as a string."""
    ids = branch.get("finding_ids")
    if isinstance(ids, str):
        ids = [ids]
    return [i for i in _list(ids) if isinstance(i, str) and i]


_MAX_DEPTH = 8   # agent JSON nested deeper than this is not text anyone needs to read


def _text(value: Any, depth: int = 0) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if depth >= _MAX_DEPTH:
        return ""
    if isinstance(value, (list, tuple)):
        return "\n".join(_text(v, depth + 1) for v in value if v not in (None, ""))
    if isinstance(value, dict):
        try:
            return json.dumps(value, indent=1, ensure_ascii=False)
        except (ValueError, RecursionError):
            return ""
    return str(value)


def _items(value: Any) -> list[str]:
    """A list-or-text field (attack steps, preconditions) as a list of plain strings."""
    if value in (None, ""):
        return []
    if isinstance(value, (list, tuple)):
        return [t for t in (_text(v).strip() for v in value) if t]
    return [_text(value)]


def norm_severity(value: Any) -> str:
    s = _text(value).strip().lower()
    if not s:
        return "info"
    return {"informational": "info", "none": "info"}.get(s, s)


def norm_confidence(value: Any) -> str:
    s = _text(value).strip().lower().replace("_", "-")
    return s or "unrated"


def neutral_wording(text: str) -> str:
    """Show the internal "critique" stage as the "assessment" it is for the reader."""
    return re.sub(r"[Cc]ritique", lambda m: "Assessment" if m.group(0)[0] == "C" else "assessment", text)


def proof_script_names(data_dir: str, session_id: str) -> list[str]:
    return [n for n in safefs.list_regular(data_dir, *_deliverable_parts(session_id, PROOF_DIR))
            if not n.startswith(".")]


def _annotations(critique: Any) -> dict[str, dict]:
    ann = critique.get("annotations") if isinstance(critique, dict) else None
    if isinstance(ann, list):
        ann = {k: a for a in ann if isinstance(a, dict)
               for k in [a.get("id") or a.get("finding_id")] if isinstance(k, str)}
    if not isinstance(ann, dict):
        return {}
    return {k: v for k, v in ann.items() if isinstance(k, str) and isinstance(v, dict)}


def _location(f: dict) -> str:
    file = f.get("file") or f.get("file_path")  # integrity findings use file_path/line_numbers
    if file in (None, "", "None"):
        return ""
    line = f.get("line")
    if line in (None, "", "None"):
        nums = re.findall(r"\d+", _text(f.get("line_numbers")))
        line = nums[0] if nums else ""
    return f"{file}:{line}" if line not in (None, "", "None") else str(file)


def _ids(value: Any) -> list[str]:
    """Finding ids from a list, or from its string form ("['VG-005', 'VG-006']")."""
    if isinstance(value, list):
        return [_text(v) for v in value if v]
    return re.findall(r"[A-Z]+(?:-[A-Z]+)?-\d+", _text(value))


def build_report_view(data_dir: str, session_id: str, commit: str = "") -> dict | None:
    """The report view for a run, or None when the run has no findings index.

    ``commit`` is the analysed source commit (when known): it replaces the pipeline's
    workspace commit wherever the report texts mention it."""
    index = _json(data_dir, session_id, "findings_index.json")
    if not isinstance(index, dict) or not isinstance(index.get("by_type"), dict):
        return None
    ann = _annotations(_json(data_dir, session_id, "findings_critique.json"))

    sca_doc = _json(data_dir, session_id, "sca_findings.json")
    sca = {v["ID"]: v for v in _list(sca_doc.get("vulnerabilities"))
           if isinstance(v, dict) and isinstance(v.get("ID"), str)} if isinstance(sca_doc, dict) else {}

    manifest = _json(data_dir, session_id, "remediation_manifest.json")
    branches = [b for b in _list(manifest.get("branches")) if isinstance(b, dict)] if isinstance(manifest, dict) else []
    branch_of: dict[str, dict] = {}
    for b in branches:
        for fid in _branch_ids(b):
            branch_of.setdefault(fid, b)

    patches: dict[str, list[dict]] = {}
    budget = PATCHES_TOTAL_MAX_BYTES
    for name in patch_names(data_dir, session_id):
        ids = _FINDING_ID.findall(name)
        if not ids:
            continue
        raw = _read(data_dir, session_id, "patches", name, max_bytes=PATCH_MAX_BYTES + 1) or b""
        keep = raw[:max(0, min(PATCH_MAX_BYTES, budget))]
        # cut by the per-patch limit or by the overall budget: either way, say so
        truncated = len(keep) < len(raw)
        diff = keep.decode("utf-8", errors="replace")
        budget -= len(keep)   # bytes, like the limits
        for fid in ids:
            patches.setdefault(fid, []).append({"name": name, "diff": diff, "truncated": truncated})

    proofs = set(proof_script_names(data_dir, session_id))

    findings: list[dict] = []
    for typ, items in index["by_type"].items():
        if not isinstance(items, list):
            continue
        is_dep = typ == "supply_chain"
        for f in items:
            if not isinstance(f, dict):
                continue
            fid = _text(f.get("ID") or f.get("id"))
            a = ann.get(fid, {})
            sv = sca.get(fid, {}) if is_dep else {}
            br = branch_of.get(fid, {})
            # the proof script may be Python or shell: VG-002_harness.py, VG-017_harness.sh
            own = sorted(n for n in proofs if n.startswith(f"{fid}_harness.") and not n.endswith(".pyc"))
            proof = next((n for n in own if n.endswith(".py")), own[0] if own else "")

            def dep(key: str, f=f, sv=sv) -> Any:
                return f.get(key) or sv.get(key) if is_dep else None
            findings.append({
                "id": fid,
                "title": _text(f.get("title")),
                "source": "dependency" if is_dep else "code",
                "category": typ.replace("_", " "),
                "severity": norm_severity(a.get("severity_adjusted") or f.get("severity")),
                "confidence": norm_confidence(a.get("confidence")),
                # a proof that ran but that the assessment judged short of the full attack
                # (the report then says "Potential") is only partly demonstrated
                "proof": ("partial" if _text(f.get("verdict")) == "confirmed"
                          and _text(a.get("evidence_supports_status")).lower() == "false" else _text(f.get("verdict"))),
                "possible_false_positive": bool(a.get("possible_false_positive")),
                "in_report": a.get("include_in_report", True) is not False,
                # an accepted risk of the repository (.vigilo/accepted-risks.yml): the
                # entry it matched; shown in its own section, never counted as an issue
                "accepted_risk": _text(f.get("accepted_risk")) if _text(f.get("status")) == "accepted" else "",
                "cwe": _text(f.get("cwe")),
                "location": _location(f),
                "description": _text(f.get("description") or sv.get("description") or f.get("notes")),
                "evidence": _text(f.get("evidence")),
                "legitimate_reason": _text(f.get("legitimate_explanation")),
                "combines": _ids(f.get("chain_components")),
                "attack_path": _items(f.get("attack_path")),
                "entry_point": _text(f.get("entry_point")),
                "data_flow": " → ".join(_text(x) for x in (f.get("source"), f.get("sink")) if x),
                "preconditions": _items(f.get("preconditions") or a.get("preconditions")),
                "proof_summary": _text(f.get("verdict_summary")),
                "proof_input": _text(f.get("witness")),
                "rationale": _text(a.get("rationale")),
                "note": _text(a.get("framing_correction")),
                "conditional_on": _items(a.get("conditional_on")),
                "reachability": _text(a.get("reachability")),
                "package": f"{_text(dep('package'))} {_text(dep('version'))}".strip(),
                "fixed_version": _text(dep("fixed_version")),
                "cves": ", ".join(_items(dep("cve_ids"))),
                "manifest": _text(dep("manifest")),
                "references": [r for r in _items(dep("references")) if r.startswith(("https://", "http://"))][:10],
                "fix_status": _text(br.get("verified")).lower() if br else "",
                "fix_method": _text(br.get("verify_method")).lower() if br else "",
                "has_fix": bool(br),
                "proof_script": proof,
                "patches": patches.get(fid, []),
            })
    def markdown(rel: str) -> str:
        raw = _read(data_dir, session_id, rel, max_bytes=MARKDOWN_MAX_BYTES)
        return "" if raw is None else raw.decode("utf-8", errors="replace")

    # one finding per id: repeated entries would each carry the same patches and
    # write-up (output size multiplied by the number of copies)
    seen: set[str] = set()
    findings = [f for f in findings if not (f["id"] in seen or seen.add(f["id"]))]
    report_md = report_parse.with_source_commit(markdown(REPORT_FILENAME), commit) if commit else markdown(REPORT_FILENAME)
    _align_with_report(findings, report_md)
    rank = {s: i for i, s in enumerate(SEV_ORDER)}
    findings.sort(key=lambda x: (x["source"] != "code", rank.get(x["severity"], 9), x["id"]))

    verification = {"pass": 0, "fail": 0, "not_tested": 0}
    for b in branches:
        k = _text(b.get("verified") or "not_tested").lower()
        verification[k if k in verification else "not_tested"] += 1

    summary = report_parse.executive_summary(report_md)
    return {
        "findings": findings,
        "fixes": {
            "patches": len(branches),
            "findings_covered": len({fid for b in branches for fid in _branch_ids(b)}),
            "verified": verification["pass"],
            "incomplete": verification["fail"],
            "not_verified": verification["not_tested"],
        },
        "proof_scripts": len(proofs),
        "report_markdown": report_md,
        "remediation_markdown": neutral_wording(markdown("remediation_report.md")),
        "summary": {k: [neutral_wording(p) for p in v] for k, v in summary.items()},
        "root_causes": report_parse.root_causes(report_md),
        "models": report_parse.models(report_md),
        "live_target": report_parse.live_target(report_md),
        # False when the run did not check its third-party libraries (supply-chain
        # analysis switched off, or it failed): "0 dependency issues" would read as a
        # clean result.
        "dependencies_checked": isinstance(sca_doc, dict) or bool(_list(index["by_type"].get("supply_chain"))),
        "accepted_risks": _accepted_risks(_json(data_dir, session_id, "accepted_risks_report.json")),
    }


def _accepted_risks(doc: Any) -> dict | None:
    """The repository's accepted risks and what they matched, or None without the file."""
    if not isinstance(doc, dict):
        return None
    entries = []
    for e in _list(doc.get("entries"))[:200]:
        if not isinstance(e, dict) or not _text(e.get("id")):
            continue
        scope = e.get("scope") if isinstance(e.get("scope"), dict) else {}
        entries.append({
            "id": _text(e.get("id")),
            "title": _text(e.get("title")),
            "routes": _items(scope.get("routes")),
            "components": _items(scope.get("components")),
            "files": _items(scope.get("files")),
            "exposure": _text(scope.get("exposure")),
            "rationale": _text(e.get("rationale")),
            "reference": _text(e.get("reference")),
            "accepted_by": _text(e.get("accepted_by")),
            "accepted_on": _text(e.get("accepted_on")),
            "review_by": _text(e.get("review_by")),
            "review_overdue": e.get("review_overdue") is True,
            "findings": [_text(m.get("id")) for m in _list(e.get("matched_findings")) if isinstance(m, dict) and m.get("id")],
        })
    return {
        "source": _text(doc.get("source")),
        "entries": entries,
        "problems": [_text(p) for p in _list(doc.get("problems"))[:100] if _text(p)],
    }


WRITEUP_PART_MAX_CHARS = 200_000


def _cap(text: str) -> str:
    """A write-up part, cut at a size anyone reads (rendering is linear but slow on
    megabytes of hostile markup); the full text stays in the raw report."""
    if len(text) <= WRITEUP_PART_MAX_CHARS:
        return text
    return text[:WRITEUP_PART_MAX_CHARS] + "\n\n*(Cut here: the complete text is in the full report.)*"


def _align_with_report(findings: list[dict], report_md: str) -> None:
    """Present the findings as the markdown report does: its findings table lists the
    reported issues (title and severity as reported, related findings grouped under a
    lead); the rest are hardening items. Each issue gets its write-up from its section.

    Odd tables stay safe: a finding with its own row is never absorbed into another
    group, a grouped finding belongs to the first group that lists it, and grouped
    findings whose lead is not in the index stay reported on their own."""
    table = report_parse.reported_table(report_md)
    byid: dict[str, list[dict]] = {}
    for f in findings:
        byid.setdefault(f["id"], []).append(f)
        f.update(hardening=(bool(table) or not f["in_report"]) and not f.get("accepted_risk"),
                 member_of="", members=[])
    leads = {row["id"] for row in table if row["id"] in byid}
    grouped: set[str] = set()
    for row in table:
        for m in byid.get(row["id"], []) + [x for mid in row["members"] for x in byid.get(mid, [])]:
            m["hardening"] = False                       # listed in the table: reported
        if any(f.get("accepted_risk") for f in byid.get(row["id"], [])):
            continue                                     # accepted: its own section, not a lead
        if row["id"] not in byid:
            continue
        for lead in byid[row["id"]]:
            lead.update(title=row["title"] or lead["title"], severity=row["severity"] or lead["severity"])
        lead = byid[row["id"]][0]
        for mid in dict.fromkeys(row["members"]):        # in order, without repeats
            if mid == row["id"] or mid in leads or mid in grouped or mid not in byid \
                    or byid[mid][0].get("accepted_risk"):
                continue
            grouped.add(mid)
            for m in byid[mid]:
                m["member_of"] = lead["id"]
            m = byid[mid][0]
            lead["members"].append({k: m[k] for k in ("id", "title", "location", "proof", "proof_script", "severity")})
    for f in findings:
        group = [f] + [byid[m["id"]][0] for m in f["members"]]
        f["demonstrated_by"] = [x["id"] for x in group if x["proof"] == "confirmed"]
        f["partial_by"] = [x["id"] for x in group if x["proof"] == "partial"]
    sections = report_parse.finding_sections(report_md)
    for f in findings:
        sec = sections.get(f["id"])
        parts = report_parse.writeup_parts(report_parse.clean_writeup(sec, bool(f["demonstrated_by"]))) if sec else {}
        f["writeup"] = {k: neutral_wording(_cap(v)) for k, v in parts.items() if v}
