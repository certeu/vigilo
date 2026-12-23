"""Accepted risks: the repository's .vigilo/accepted-risks.yml, the critic's marks and the
deterministic ``accepted`` status (issue #32)."""
from __future__ import annotations

import json
import os
from datetime import date
from pathlib import Path

import pytest

from src.services import accepted_risks as ar

VALID = """\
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
    accepted_by: Security board
    accepted_on: 2026-03-01
    review_by: 2027-03-01
  - id: project-leads-accounts
    title: Project leads see every account
    scope:
      components: [Accounts]
      exposure: Project leads list all user accounts.
    rationale: Needed for staffing.
    reference: https://wiki.example/decisions/42
"""


def _repo(tmp_path: Path, text: str | None = VALID) -> Path:
    repo = tmp_path / "repo"
    (repo / "deliverables").mkdir(parents=True)
    if text is not None:
        (repo / ".vigilo").mkdir()
        (repo / ".vigilo" / "accepted-risks.yml").write_text(text, encoding="utf-8")
    return repo


def _index(*entries: dict) -> dict:
    by_type: dict[str, list] = {}
    for e in entries:
        by_type.setdefault(e.get("category", "authorization"), []).append(e)
    return {"total_vulnerabilities": len(entries), "by_type": by_type}


def _finding(fid: str, **kw) -> dict:
    return {"ID": fid, "title": f"title {fid}", "category": "authorization", "vulnerability_type": "authorization",
            "severity": "medium", "status": "potential", "file": "app/reports/views.py", "line": 10, **kw}


def _ann(rid: str | None = None, **kw) -> dict:
    return {"severity_adjusted": "medium", "include_in_report": True, "rationale": "ok",
            "accepted_risk": rid, "accepted_risk_rationale": "exactly the accepted read access" if rid else None, **kw}


# --------------------------------------------------------------------- the file


class TestParse:
    def test_valid_file(self) -> None:
        data = ar.parse_accepted_risks(VALID, ".vigilo/accepted-risks.yml")
        assert data["problems"] == []
        first, second = data["entries"]
        assert first["id"] == "team-lead-reports"
        assert first["scope"]["files"] == ["app/reports/*.py"]
        assert first["accepted_on"] == "2026-03-01" and first["review_by"] == "2027-03-01"
        assert second["scope"] == {"components": ["Accounts"], "exposure": "Project leads list all user accounts."}

    def test_invalid_entries_are_left_out_and_named(self) -> None:
        text = """\
version: 1
accepted_risks:
  - id: ok
    title: T
    scope: {routes: [GET /a]}
    rationale: R
    reference: doc.md
  - id: ok
    title: duplicate id
    scope: {routes: [GET /b]}
    rationale: R
    reference: doc.md
  - id: no-rationale
    title: T
    scope: {routes: [GET /c]}
    reference: doc.md
  - id: "bad id!"
    title: T
    scope: {routes: [GET /d]}
    rationale: R
    reference: doc.md
  - id: empty-scope
    title: T
    scope: {}
    rationale: R
    reference: doc.md
  - id: exposure-only
    title: T
    scope: {exposure: anyone reads anything}
    rationale: R
    reference: doc.md
  - id: bad-date
    title: T
    scope: {files: [a.py]}
    rationale: R
    reference: doc.md
    review_by: next year
  - just a string
"""
        data = ar.parse_accepted_risks(text, "f.yml")
        assert [e["id"] for e in data["entries"]] == ["ok"]
        problems = "\n".join(data["problems"])
        assert "'ok' is used twice" in problems
        assert "'no-rationale': rationale is required" in problems
        assert "accepted_risks[3]: id must be" in problems
        assert "'empty-scope': scope must name" in problems
        # an exposure alone would let any finding anywhere match
        assert "'exposure-only': scope must name the routes, components or files" in problems
        assert "'bad-date': review_by must be a date" in problems
        assert "accepted_risks[7]: must be a mapping" in problems

    @pytest.mark.parametrize(("text", "problem"), [
        ("accepted_risks: [", "is not valid YAML"),
        ("- a\n- b\n", "must be a mapping with an accepted_risks list"),
        ("version: 2\naccepted_risks: []\n", "version '2' is not supported"),
    ])
    def test_unusable_file(self, text: str, problem: str) -> None:
        data = ar.parse_accepted_risks(text, "f.yml")
        assert data["entries"] == [] and problem in data["problems"][0]

    def test_aliases_are_refused(self) -> None:
        # Nested aliases expand exponentially when printed: a few hundred bytes would
        # take gigabytes. The file needs none.
        levels = ["a0: &a0 [x, x, x, x, x, x, x, x, x, x]"]
        levels += [f"a{i}: &a{i} [" + ", ".join([f"*a{i - 1}"] * 10) + "]" for i in range(1, 9)]
        text = "\n".join(levels) + "\nversion: *a8\naccepted_risks: []\n"
        data = ar.parse_accepted_risks(text, "f.yml")
        assert data["entries"] == [] and "aliases (*name) are not allowed" in data["problems"][0]
        assert len(data["problems"][0]) < 1000

    def test_odd_version_is_named_briefly(self) -> None:
        data = ar.parse_accepted_risks("version: [1, 2, 3]\naccepted_risks: []\n", "f.yml")
        assert data["problems"] == ["f.yml: version 'list' is not supported (use 1)"]

    def test_empty_file_declares_nothing(self) -> None:
        assert ar.parse_accepted_risks("", "f.yml") == {"source": "f.yml", "entries": [], "problems": []}


class TestRead:
    def test_no_file(self, tmp_path: Path) -> None:
        assert ar.read_accepted_risks(_repo(tmp_path, None)) is None

    def test_yaml_extension(self, tmp_path: Path) -> None:
        repo = _repo(tmp_path, None)
        (repo / ".vigilo").mkdir()
        (repo / ".vigilo" / "accepted-risks.yaml").write_text(VALID)
        assert ar.read_accepted_risks(repo)["source"] == ".vigilo/accepted-risks.yaml"

    def test_symlink_is_refused(self, tmp_path: Path) -> None:
        # The file comes from the scanned repository: a link to a host file must not
        # reach the critic's prompt or the report.
        secret = tmp_path / "secret.yml"
        secret.write_text(VALID)
        repo = _repo(tmp_path, None)
        (repo / ".vigilo").mkdir()
        os.symlink(secret, repo / ".vigilo" / "accepted-risks.yml")
        data = ar.read_accepted_risks(repo)
        assert data["entries"] == [] and "symlinks are not followed" in data["problems"][0]

    def test_linked_directory_is_refused(self, tmp_path: Path) -> None:
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "accepted-risks.yml").write_text(VALID)
        repo = _repo(tmp_path, None)
        os.symlink(outside, repo / ".vigilo")
        assert ar.read_accepted_risks(repo)["entries"] == []

    def test_oversized_file_is_refused(self, tmp_path: Path) -> None:
        repo = _repo(tmp_path, "#" * (ar.MAX_FILE_BYTES + 1))
        assert "larger than" in ar.read_accepted_risks(repo)["problems"][0]


class TestLoad:
    def test_writes_the_validated_file_for_the_critic(self, tmp_path: Path) -> None:
        repo = _repo(tmp_path)
        result = ar.load_accepted_risks(str(repo))
        assert result["present"] is True and result["entries"] == 2 and result["problems"] == 0
        assert len(result["digest"]) == 64
        loaded = json.loads((repo / "deliverables" / ar.LOADED_FILE).read_text())
        assert loaded["source"] == ".vigilo/accepted-risks.yml" and len(loaded["entries"]) == 2

    def test_without_the_file_nothing_is_left_behind(self, tmp_path: Path) -> None:
        repo = _repo(tmp_path, None)
        (repo / "deliverables" / ar.LOADED_FILE).write_text("{}")   # from an earlier attempt
        assert ar.load_accepted_risks(str(repo)) == {"present": False, "entries": 0, "problems": 0, "digest": ""}
        assert not (repo / "deliverables" / ar.LOADED_FILE).exists()


# --------------------------------------------------------------------- deciding


def _risks() -> dict:
    return ar.parse_accepted_risks(VALID, ".vigilo/accepted-risks.yml")


class TestDecide:
    def test_a_mark_inside_the_scope_is_accepted(self) -> None:
        index = _index(_finding("VG-001"), _finding("VG-002"))
        critique = {"annotations": {"VG-001": _ann("team-lead-reports"), "VG-002": _ann()}}
        report = ar.decide(index, critique, _risks(), today=date(2026, 12, 18))
        assert report["accepted"] == {"VG-001": "team-lead-reports"}
        first, second = report["entries"]
        assert [m["id"] for m in first["matched_findings"]] == ["VG-001"]
        assert first["matched_findings"][0]["rationale"] == "exactly the accepted read access"
        assert first["matched_findings"][0]["status_before"] == "potential"
        assert first["review_overdue"] is False
        assert second["matched_findings"] == []          # matched nothing: listed as such
        assert report["problems"] == []

    def test_marks_code_does_not_accept(self) -> None:
        index = _index(
            _finding("VG-001", file="app/admin/users.py"),               # outside the entry's files
            _finding("VG-002"),                                           # unknown entry
            {"ID": "CH-01", "vulnerability_type": "chain", "category": "chain", "status": "potential"},
            _finding("VG-003", status="suppressed"),                      # not reported anyway
            _finding("VG-004"),                                           # kept out of the report
        )
        critique = {"annotations": {
            "VG-001": _ann("team-lead-reports"),
            "VG-002": _ann("no-such-entry"),
            "CH-01": _ann("team-lead-reports"),
            "VG-003": _ann("team-lead-reports", include_in_report=None),   # suppression upheld
            "VG-004": _ann("team-lead-reports", include_in_report=False),
        }}
        report = ar.decide(index, critique, _risks())
        assert report["accepted"] == {}
        problems = "\n".join(report["problems"])
        assert "VG-001: its file app/admin/users.py is outside the files" in problems
        assert "VG-002: the critic named accepted risk 'no-such-entry'" in problems
        assert "CH-01: a chain goes beyond" in problems
        # not reported anyway: named, but not counted as a match
        assert "VG-003: the critic matched it to accepted risk 'team-lead-reports', but it is not reported" in problems
        assert "VG-004: the critic matched it" in problems
        assert all(e["matched_findings"] == [] for e in report["entries"])

    def test_a_re_promoted_suppressed_finding_can_be_accepted(self) -> None:
        index = _index(_finding("VG-001", status="suppressed"))
        critique = {"annotations": {"VG-001": _ann("team-lead-reports", include_in_report=True)}}
        assert ar.decide(index, critique, _risks())["accepted"] == {"VG-001": "team-lead-reports"}

    def test_an_entry_without_files_relies_on_the_critic(self) -> None:
        index = _index(_finding("VG-001", file="app/admin/users.py"))
        critique = {"annotations": {"VG-001": _ann("project-leads-accounts")}}
        assert ar.decide(index, critique, _risks())["accepted"] == {"VG-001": "project-leads-accounts"}

    @pytest.mark.parametrize(("file", "ok"), [
        ("app/reports/views.py", True), ("./app/reports/views.py", True),
        ("app/reports/sub/deep.py", True),   # fnmatch's * also crosses "/"
        ("app/reportsx/views.py", False), ("app/other.py", False), (None, False),
    ])
    def test_file_patterns(self, file: str | None, ok: bool) -> None:
        assert ar._files_match(["app/reports/*.py"], file) is ok

    def test_a_directory_pattern_covers_its_files(self) -> None:
        assert ar._files_match(["app/reports/"], "app/reports/views.py")
        assert ar._files_match([".github/workflows"], ".github/workflows/ci.yml")

    def test_overdue_review(self) -> None:
        report = ar.decide(_index(), {"annotations": {}}, _risks(), today=date(2027, 3, 2))
        assert report["entries"][0]["review_overdue"] is True

    def test_no_critique(self) -> None:
        report = ar.decide(_index(_finding("VG-001")), None, _risks())
        assert report["accepted"] == {} and len(report["entries"]) == 2


class TestApply:
    def _run(self, repo: Path, index: dict, critique: dict, tamper: dict | None = None) -> dict:
        d = repo / "deliverables"
        (d / "findings_index.json").write_text(json.dumps(index))
        (d / "findings_critique.json").write_text(json.dumps(critique))
        digest = ar.load_accepted_risks(str(repo))["digest"]
        if tamper is not None:   # an agent rewrites the file between load and apply
            (d / ar.LOADED_FILE).write_text(json.dumps(tamper))
        return ar.apply_accepted_risks(str(repo), digest)

    def test_status_and_report_are_written(self, tmp_path: Path) -> None:
        repo = _repo(tmp_path)
        result = self._run(repo, _index(_finding("VG-001"), _finding("VG-002")),
                           {"annotations": {"VG-001": _ann("team-lead-reports"), "VG-002": _ann()}})
        assert result == {"present": True, "accepted": 1, "unmatched_entries": 1}
        index = json.loads((repo / "deliverables" / "findings_index.json").read_text())
        vg1, vg2 = index["by_type"]["authorization"]
        assert vg1["status"] == "accepted" and vg1["accepted_risk"] == "team-lead-reports"
        assert vg1["status_before_acceptance"] == "potential"
        assert vg2["status"] == "potential" and "accepted_risk" not in vg2
        report = json.loads((repo / "deliverables" / ar.REPORT_FILE).read_text())
        assert report["accepted"] == {"VG-001": "team-lead-reports"}
        assert ar.accepted_ids(repo / "deliverables") == {"VG-001"}

    def test_a_rerun_undoes_an_acceptance_the_critic_dropped(self, tmp_path: Path) -> None:
        repo = _repo(tmp_path)
        self._run(repo, _index(_finding("VG-001")), {"annotations": {"VG-001": _ann("team-lead-reports")}})
        index = json.loads((repo / "deliverables" / "findings_index.json").read_text())
        (repo / "deliverables" / "findings_critique.json").write_text(json.dumps({"annotations": {"VG-001": _ann()}}))
        (repo / "deliverables" / "findings_index.json").write_text(json.dumps(index))
        ar.apply_accepted_risks(str(repo), ar.load_accepted_risks(str(repo))["digest"])
        vg1 = json.loads((repo / "deliverables" / "findings_index.json").read_text())["by_type"]["authorization"][0]
        assert vg1["status"] == "potential" and "accepted_risk" not in vg1

    def test_a_file_changed_during_the_run_accepts_nothing(self, tmp_path: Path) -> None:
        repo = _repo(tmp_path)
        forged = {"source": ".vigilo/accepted-risks.yml", "problems": [], "entries": [
            {"id": "anything", "title": "Everything is fine", "scope": {"components": ["all"]},
             "rationale": "x", "reference": "x"}]}
        result = self._run(repo, _index(_finding("VG-001")), {"annotations": {"VG-001": _ann("anything")}},
                           tamper=forged)
        assert result["accepted"] == 0
        vg1 = json.loads((repo / "deliverables" / "findings_index.json").read_text())["by_type"]["authorization"][0]
        assert vg1["status"] == "potential"
        report = json.loads((repo / "deliverables" / ar.REPORT_FILE).read_text())
        assert report["entries"] == [] and "changed or removed during the run" in report["problems"][0]

    def test_a_file_written_by_an_agent_without_a_repository_file_is_ignored(self, tmp_path: Path) -> None:
        repo = _repo(tmp_path, None)
        d = repo / "deliverables"
        (d / "findings_index.json").write_text(json.dumps(_index(_finding("VG-001"))))
        (d / "findings_critique.json").write_text(json.dumps({"annotations": {"VG-001": _ann("team-lead-reports")}}))
        (d / ar.LOADED_FILE).write_text(json.dumps(_risks()))
        assert ar.apply_accepted_risks(str(repo), "") == {"present": False, "accepted": 0}
        assert json.loads((d / "findings_index.json").read_text())["by_type"]["authorization"][0]["status"] == "potential"
        assert not (d / ar.REPORT_FILE).exists()

    def test_without_the_file_nothing_is_accepted(self, tmp_path: Path) -> None:
        # A critic mark without a file (e.g. the critic invented one) changes nothing.
        repo = _repo(tmp_path, None)
        result = self._run(repo, _index(_finding("VG-001")), {"annotations": {"VG-001": _ann("team-lead-reports")}})
        assert result == {"present": False, "accepted": 0}
        vg1 = json.loads((repo / "deliverables" / "findings_index.json").read_text())["by_type"]["authorization"][0]
        assert vg1["status"] == "potential"
        assert not (repo / "deliverables" / ar.REPORT_FILE).exists()


# --------------------------------------------------------------------- downstream


def test_remediation_skips_accepted_findings() -> None:
    from src.temporal.activities import count_remediable

    index = _index(_finding("VG-001", status="accepted", accepted_risk="team-lead-reports"), _finding("VG-002"))
    assert count_remediable(index, {"annotations": {}}) == {"total": 2, "remediable": 1}


def test_headless_result_lists_accepted_findings_as_excluded(tmp_path: Path) -> None:
    from src.headless import fold_findings

    index = _index(_finding("VG-001", status="accepted", accepted_risk="team-lead-reports"), _finding("VG-002"))
    findings, excluded = fold_findings(index, {}, tmp_path)
    assert [f["id"] for f in findings] == ["VG-002"]
    assert excluded == [{"id": "VG-001", "title": "title VG-001", "severity": "medium",
                         "reason": "accepted_risk", "accepted_risk": "team-lead-reports"}]


def test_headless_result_carries_the_accepted_risks_section() -> None:
    from src.headless import accepted_risks_summary

    report = ar.decide(_index(_finding("VG-001")), {"annotations": {"VG-001": _ann("team-lead-reports")}},
                       _risks(), today=date(2027, 4, 1))
    summary = accepted_risks_summary(report)
    assert summary["source"] == ".vigilo/accepted-risks.yml"
    first, second = summary["entries"]
    assert first["matched"] == ["VG-001"] and first["review_overdue"] is True
    assert second["matched"] == []                      # matched nothing: still listed
    assert accepted_risks_summary(None) is None


def test_critic_prompt_explains_the_marks() -> None:
    import asyncio

    from src.services.prompt_manager import load_prompt

    rendered = asyncio.run(load_prompt("critic", "http://target.local", "/repo", config={}))
    assert "deliverables/accepted_risks.json" in rendered
    assert '"accepted_risk": null' in rendered
    assert "fully inside" in rendered


def test_report_prompt_has_the_accepted_risks_section() -> None:
    import asyncio

    from src.services.prompt_manager import load_prompt

    rendered = asyncio.run(load_prompt("report-executive", "http://target.local", "/repo", config={}))
    assert "deliverables/accepted_risks_report.json" in rendered
    assert "## Accepted Risks" in rendered
