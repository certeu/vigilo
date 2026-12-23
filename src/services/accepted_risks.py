"""Accepted risks: "by design" decisions a repository records in ``.vigilo/accepted-risks.yml``.

Some behaviour looks like a vulnerability but was decided on purpose (a role that may
read other units' data, say). The scanned repository can list such decisions in a
versioned file, reviewed in merge requests like the code it describes::

    version: 1
    accepted_risks:
      - id: team-lead-reports
        title: Team leads see the reports of other units
        scope:
          routes: ["GET /reports/{unit}"]
          files: ["app/reports/*.py"]
          exposure: Team leads read the monthly report of every unit, read only.
        rationale: They see the same figures in the HR system.
        reference: docs/security-audit.md#reports
        accepted_by: Security board      # optional
        accepted_on: 2026-03-01          # optional
        review_by: 2027-03-01            # optional

Three steps, two of them deterministic:

1. :func:`load_accepted_risks` reads and validates the file before the critic runs and
   writes ``deliverables/accepted_risks.json``. Invalid entries are left out and listed
   as problems; the run never fails over the file.
2. The critic marks a finding that lies fully inside an entry's scope with
   ``"accepted_risk": "<entry id>"`` in its annotation. Anything beyond the scope
   (other roles, other data, write where read was accepted) stays a normal finding.
3. :func:`apply_accepted_risks` checks each mark (the entry exists, the finding is
   reportable, its file is inside the entry's ``files`` when the entry names files),
   sets the finding's status in ``findings_index.json`` to ``accepted`` and writes
   ``deliverables/accepted_risks_report.json``: every entry with the findings it
   matched, entries that matched nothing, and the problems found on the way.

Counts and the remediation gate then read the status, not the model's annotation. The
report always shows the accepted risks section when the file exists, because the file
comes from the scanned repository: nothing it declares may leave the report silently.
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import logging
import os
import re
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger(__name__)

ACCEPTED_RISKS_PATHS = (".vigilo/accepted-risks.yml", ".vigilo/accepted-risks.yaml")
LOADED_FILE = "accepted_risks.json"
REPORT_FILE = "accepted_risks_report.json"
ACCEPTED_STATUS = "accepted"

MAX_FILE_BYTES = 256 * 1024
MAX_ENTRIES = 200
_MAX_TEXT = 4000
_MAX_LIST = 50
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_SCOPE_LISTS = ("routes", "components", "files")


def _text(value: Any) -> str | None:
    if isinstance(value, (str, int, float)) and not isinstance(value, bool):
        s = str(value).strip()
        return s[:_MAX_TEXT] if s else None
    return None


def _date(value: Any) -> str | None:
    """An ISO date (YAML turns ``2027-03-01`` into a date already)."""
    if isinstance(value, datetime):
        return value.date().isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, str):
        try:
            return date.fromisoformat(value.strip()).isoformat()
        except ValueError:
            return None
    return None


def _validate_entry(n: int, raw: Any, seen: set[str]) -> tuple[dict[str, Any] | None, list[str]]:
    where = f"accepted_risks[{n}]"
    if not isinstance(raw, dict):
        return None, [f"{where}: must be a mapping with id, title, scope, rationale and reference"]
    problems: list[str] = []
    rid = _text(raw.get("id"))
    if rid is None or not _ID_RE.match(rid):
        problems.append(f"{where}: id must be 1-64 letters, digits, '.', '_' or '-', starting with a letter or digit")
    elif rid in seen:
        problems.append(f"{where}: id {rid!r} is used twice")
    else:
        where = f"accepted risk {rid!r}"
    entry: dict[str, Any] = {"id": rid}
    for key in ("title", "rationale", "reference"):
        value = _text(raw.get(key))
        if value is None:
            problems.append(f"{where}: {key} is required")
        entry[key] = value

    scope_raw = raw.get("scope")
    scope: dict[str, Any] = {}
    if not isinstance(scope_raw, dict):
        problems.append(f"{where}: scope must be a mapping with routes, components and/or files (and the exposure)")
    else:
        for key in _SCOPE_LISTS:
            items = scope_raw.get(key)
            if items is None:
                continue
            if isinstance(items, str):
                items = [items]
            if not isinstance(items, list) or not all(_text(i) for i in items):
                problems.append(f"{where}: scope.{key} must be a list of strings")
                continue
            scope[key] = [_text(i) for i in items[:_MAX_LIST]]
        exposure = _text(scope_raw.get("exposure"))
        if exposure:
            scope["exposure"] = exposure
        if not any(scope.get(k) for k in _SCOPE_LISTS):
            problems.append(f"{where}: scope must name the routes, components or files it covers")
    entry["scope"] = scope

    for key in ("accepted_by",):
        value = _text(raw.get(key))
        if value:
            entry[key] = value
    for key in ("accepted_on", "review_by"):
        if raw.get(key) is None:
            continue
        value = _date(raw.get(key))
        if value is None:
            problems.append(f"{where}: {key} must be a date like 2027-03-01")
        else:
            entry[key] = value

    if problems:
        return None, problems
    seen.add(rid)  # type: ignore[arg-type]
    return entry, []


class _NoAliasLoader(yaml.SafeLoader):
    """A safe loader without anchors and aliases: the file needs none, and nested
    aliases expand exponentially once anything walks or prints the data."""

    def compose_node(self, parent: Any, index: Any) -> Any:  # noqa: ANN401 - PyYAML's own signature
        if self.check_event(yaml.AliasEvent):
            event = self.peek_event()
            raise yaml.composer.ComposerError(None, None, "aliases (*name) are not allowed", event.start_mark)
        return super().compose_node(parent, index)


def parse_accepted_risks(text: str, source: str) -> dict[str, Any]:
    """Validate the file's text into ``{"source", "entries", "problems"}``."""
    result: dict[str, Any] = {"source": source, "entries": [], "problems": []}
    try:
        data = yaml.load(text, Loader=_NoAliasLoader)  # noqa: S506 - a SafeLoader subclass
    except yaml.YAMLError as exc:
        result["problems"].append(f"{source} is not valid YAML: {exc}".splitlines()[0])
        return result
    if data is None:
        return result
    if not isinstance(data, dict) or not isinstance(data.get("accepted_risks", []), list):
        result["problems"].append(f"{source} must be a mapping with an accepted_risks list")
        return result
    version = data.get("version", 1)
    if version != 1:
        shown = _text(version) or type(version).__name__
        result["problems"].append(f"{source}: version {shown[:20]!r} is not supported (use 1)")
        return result
    raw_entries = data.get("accepted_risks") or []
    if len(raw_entries) > MAX_ENTRIES:
        result["problems"].append(f"{source}: only the first {MAX_ENTRIES} of {len(raw_entries)} entries are read")
        raw_entries = raw_entries[:MAX_ENTRIES]
    seen: set[str] = set()
    for n, raw in enumerate(raw_entries):
        entry, problems = _validate_entry(n, raw, seen)
        result["problems"].extend(problems)
        if entry is not None:
            result["entries"].append(entry)
    return result


def read_accepted_risks(repo_path: str | Path) -> dict[str, Any] | None:
    """The validated file, or None when the repository has none.

    The file comes from the scanned repository, so it is read only as a regular file
    inside the checkout: a symlink (which could point at a file of the host) is refused.
    """
    root = Path(repo_path)
    for rel in ACCEPTED_RISKS_PATHS:
        path = root / rel
        if not (path.is_symlink() or path.exists()):
            continue
        if (path.is_symlink() or path.parent.is_symlink() or not path.is_file()
                or not path.resolve().is_relative_to(root.resolve())):
            return {"source": rel, "entries": [],
                    "problems": [f"{rel} is not a regular file (symlinks are not followed); it was ignored"]}
        size = path.stat().st_size
        if size > MAX_FILE_BYTES:
            return {"source": rel, "entries": [],
                    "problems": [f"{rel} is larger than {MAX_FILE_BYTES // 1024} KiB; it was ignored"]}
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            return {"source": rel, "entries": [], "problems": [f"{rel} could not be read: {exc}"]}
        return parse_accepted_risks(text, rel)
    return None


def _write_json(deliverables: Path, name: str, data: dict[str, Any]) -> None:
    deliverables.mkdir(parents=True, exist_ok=True)
    tmp = deliverables / f"{name}.{os.getpid()}.tmp"
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(deliverables / name)


def _load_json(path: Path) -> Any | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _digest(data: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def load_accepted_risks(repo_path: str) -> dict[str, Any]:
    """Write ``deliverables/accepted_risks.json`` for the critic; returns a small summary.

    The summary's ``digest`` travels through the workflow to :func:`apply_accepted_risks`:
    agents can write to ``deliverables/``, so the file is trusted later only if it is
    still exactly what was read here. Without the repository file nothing is written
    (and an older one is removed), so the critic and the report see no accepted risks.
    """
    deliverables = Path(repo_path) / "deliverables"
    data = read_accepted_risks(repo_path)
    if data is None:
        for name in (LOADED_FILE, REPORT_FILE):
            (deliverables / name).unlink(missing_ok=True)
        return {"present": False, "entries": 0, "problems": 0, "digest": ""}
    for problem in data["problems"]:
        logger.warning("accepted risks: %s", problem)
    _write_json(deliverables, LOADED_FILE, data)
    logger.info("accepted risks: %d entries loaded from %s", len(data["entries"]), data["source"])
    return {"present": True, "entries": len(data["entries"]), "problems": len(data["problems"]),
            "digest": _digest(data)}


def _relpath(path: str) -> str:
    path = path.strip().replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return path.lstrip("/")


def _files_match(patterns: list[str], file: Any) -> bool:
    if not isinstance(file, str) or not file.strip():
        return False
    path = _relpath(file)
    for pattern in patterns:
        p = _relpath(pattern)
        if fnmatch.fnmatchcase(path, p) or path == p or path.startswith(p.rstrip("/") + "/"):
            return True
    return False


def _entries(index: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for items in (index.get("by_type") or {}).values():
        for e in items if isinstance(items, list) else []:
            if isinstance(e, dict) and str(e.get("ID") or e.get("id") or "").strip():
                out.append(e)
    return out


def decide(index: dict[str, Any], critique: dict[str, Any] | None, risks: dict[str, Any],
           today: date | None = None) -> dict[str, Any]:
    """Which marks of the critic hold, as the accepted risks report.

    Returns ``{"source", "problems", "accepted": {finding id: entry id}, "entries": [...]}``
    where each entry carries ``matched_findings`` and ``review_overdue``.
    """
    today = today or datetime.now(timezone.utc).date()
    by_id = {e["id"]: e for e in risks.get("entries") or []}
    annotations = (critique or {}).get("annotations")
    annotations = annotations if isinstance(annotations, dict) else {}
    problems = list(risks.get("problems") or [])
    accepted: dict[str, str] = {}
    matched: dict[str, list[dict[str, Any]]] = {rid: [] for rid in by_id}

    for finding in _entries(index):
        fid = str(finding.get("ID") or finding.get("id")).strip()
        ann = annotations.get(fid)
        if not isinstance(ann, dict) or not ann.get("accepted_risk"):
            continue
        rid = str(ann["accepted_risk"]).strip()
        entry = by_id.get(rid)
        if entry is None:
            problems.append(f"{fid}: the critic named accepted risk {rid!r}, which the file does not define; "
                            "the finding stays a normal finding")
            continue
        if finding.get("vulnerability_type") == "chain":
            problems.append(f"{fid}: a chain goes beyond any single accepted risk; it stays a normal finding")
            continue
        if ((finding.get("status") == "suppressed" and ann.get("include_in_report") is not True)
                or ann.get("include_in_report") is False):
            problems.append(f"{fid}: the critic matched it to accepted risk {rid!r}, but it is not reported "
                            "anyway (refuted or kept out of the report); it was not counted as a match")
            continue
        files = entry["scope"].get("files")
        if files and not _files_match(files, finding.get("file")):
            problems.append(f"{fid}: its file {finding.get('file') or '(none)'} is outside the files of "
                            f"accepted risk {rid!r}; it stays a normal finding")
            continue
        accepted[fid] = rid
        matched[rid].append({
            "id": fid,
            "title": finding.get("title", ""),
            "severity": str(ann.get("severity_adjusted") or finding.get("severity") or "").lower() or None,
            "status_before": finding.get("status_before_acceptance") or finding.get("status"),
            "file": finding.get("file"),
            "line": finding.get("line"),
            "rationale": _text(ann.get("accepted_risk_rationale")) or _text(ann.get("rationale")),
        })

    entries = []
    for rid, entry in by_id.items():
        review_by = entry.get("review_by")
        entries.append({
            **entry,
            "matched_findings": matched[rid],
            "review_overdue": bool(review_by and date.fromisoformat(review_by) < today),
        })
    return {"source": risks.get("source"), "problems": problems, "accepted": accepted, "entries": entries}


def mark_accepted(index: dict[str, Any], accepted: dict[str, str]) -> int:
    """Set ``status: accepted`` (keeping the previous status) on the accepted findings."""
    n = 0
    for finding in _entries(index):
        fid = str(finding.get("ID") or finding.get("id")).strip()
        rid = accepted.get(fid)
        if rid is None:
            if finding.get("status") == ACCEPTED_STATUS:  # a re-run: undo an earlier acceptance
                finding["status"] = finding.pop("status_before_acceptance", "unconfirmed")
                finding.pop("accepted_risk", None)
            continue
        if finding.get("status") != ACCEPTED_STATUS:
            finding["status_before_acceptance"] = finding.get("status")
        finding["status"] = ACCEPTED_STATUS
        finding["accepted_risk"] = rid
        n += 1
    return n


def apply_accepted_risks(repo_path: str, digest: str) -> dict[str, Any]:
    """Apply the critic's marks to ``findings_index.json`` and write the accepted risks report.

    ``digest`` is what :func:`load_accepted_risks` returned before any agent ran. Without
    it nothing is accepted; when ``accepted_risks.json`` no longer matches it, an agent
    changed the file during the run: nothing is accepted and the report says so.
    """
    deliverables = Path(repo_path) / "deliverables"
    risks = _load_json(deliverables / LOADED_FILE)
    if not digest:
        if risks is not None:
            logger.warning("accepted risks: %s appeared during the run without a repository file; ignored",
                           LOADED_FILE)
        (deliverables / REPORT_FILE).unlink(missing_ok=True)
        return {"present": False, "accepted": 0}
    if not isinstance(risks, dict) or _digest(risks) != digest:
        logger.warning("accepted risks: %s changed during the run; no finding is accepted", LOADED_FILE)
        risks = {"source": ACCEPTED_RISKS_PATHS[0], "entries": [], "problems": [
            "The accepted risks read at the start of the run were changed or removed during the run, "
            "so no finding was accepted. Every finding is reported as usual."]}
    index = _load_json(deliverables / "findings_index.json")
    index = index if isinstance(index, dict) else {"by_type": {}}
    critique = _load_json(deliverables / "findings_critique.json")
    report = decide(index, critique if isinstance(critique, dict) else None, risks)
    n = mark_accepted(index, report["accepted"])
    if (deliverables / "findings_index.json").exists():
        _write_json(deliverables, "findings_index.json", index)
    _write_json(deliverables, REPORT_FILE, report)
    for problem in report["problems"]:
        logger.warning("accepted risks: %s", problem)
    unmatched = sum(1 for e in report["entries"] if not e["matched_findings"])
    logger.info("accepted risks: %d findings accepted, %d of %d entries matched nothing",
                n, unmatched, len(report["entries"]))
    return {"present": True, "accepted": n, "unmatched_entries": unmatched}


def accepted_ids(deliverables: str | Path) -> set[str]:
    """The finding IDs the accepted risks report set aside (empty without one)."""
    report = _load_json(Path(deliverables) / REPORT_FILE)
    if not isinstance(report, dict) or not isinstance(report.get("accepted"), dict):
        return set()
    return {str(k) for k in report["accepted"]}
