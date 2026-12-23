"""Accepted risks (issue #32) in the dashboard metrics, the in-app report view and the
HTML report: matched findings leave the counts and get their own section."""
from __future__ import annotations

import json
import os

from src.webapi import report_html
from src.webapi.metrics import extract_run_metrics
from src.webapi.report_view import build_report_view
from src.webapi.reports import deliverables_dir

SID = "s-acc"

INDEX = {"by_type": {"authorization": [
    {"ID": "VG-001", "title": "Team lead reads another unit's report", "severity": "medium",
     "status": "accepted", "accepted_risk": "team-lead-reports", "status_before_acceptance": "potential",
     "file": "app/reports/views.py", "line": 88},
    {"ID": "VG-002", "title": "Any user edits another unit's report", "severity": "high",
     "status": "potential", "file": "app/reports/views.py", "line": 120},
]}}
CRITIQUE = {"annotations": {
    "VG-001": {"severity_adjusted": "medium", "confidence": "confirmed", "include_in_report": True,
               "group_id": "a", "accepted_risk": "team-lead-reports"},
    "VG-002": {"severity_adjusted": "high", "confidence": "potential", "include_in_report": True, "group_id": "b"},
}}
REPORT = {
    "source": ".vigilo/accepted-risks.yml",
    "accepted": {"VG-001": "team-lead-reports"},
    "problems": ["VG-009: its file app/x.py is outside the files of accepted risk 'team-lead-reports'"],
    "entries": [
        {"id": "team-lead-reports", "title": "Team leads see the reports of other units",
         "scope": {"routes": ["GET /reports/{unit}"], "files": ["app/reports/*.py"], "exposure": "read only"},
         "rationale": "Same figures in HR.", "reference": "docs/security-audit.md", "review_by": "2026-01-01",
         "review_overdue": True, "matched_findings": [{"id": "VG-001", "title": "x"}]},
        {"id": "project-leads", "title": "Project leads see every account", "scope": {"exposure": "list"},
         "rationale": "Staffing.", "reference": "https://wiki.example/42", "review_overdue": False,
         "matched_findings": []},
    ],
}
REPORT_MD = """# Report

## Findings Overview

### All Findings

| # | ID | Category | Severity | Title | Status | Preconditions | Fix |
|---|-----|----------|----------|-------|--------|---------------|-----|
| 1 | VG-002 | Authorization | High | Any user edits another unit's report | Potential | Default config | — |
"""


def _write(tmp_path, *, report: dict | None = REPORT, md: str = REPORT_MD) -> str:
    d = deliverables_dir(str(tmp_path), SID)
    os.makedirs(d, exist_ok=True)
    docs = {"findings_index.json": INDEX, "findings_critique.json": CRITIQUE}
    if report is not None:
        docs["accepted_risks_report.json"] = report
    for name, doc in docs.items():
        with open(os.path.join(d, name), "w") as fh:
            json.dump(doc, fh)
    with open(os.path.join(d, "comprehensive_security_assessment_report.md"), "w") as fh:
        fh.write(md)
    return d


def test_metrics_leave_accepted_findings_out(tmp_path):
    _write(tmp_path)
    m = extract_run_metrics(str(tmp_path), SID)
    assert m["source"] == "critique"
    assert m["total_findings"] == 1 and m["severity_counts"]["high"] == 1 and m["severity_counts"]["medium"] == 0


def test_index_fallback_metrics_leave_accepted_findings_out(tmp_path):
    d = _write(tmp_path)
    os.remove(os.path.join(d, "findings_critique.json"))
    m = extract_run_metrics(str(tmp_path), SID)
    assert m["source"] == "findings_index" and m["total_findings"] == 1


def test_view_puts_accepted_findings_in_their_own_section(tmp_path):
    _write(tmp_path)
    view = build_report_view(str(tmp_path), SID)
    F = {f["id"]: f for f in view["findings"]}
    assert F["VG-001"]["accepted_risk"] == "team-lead-reports"
    assert F["VG-001"]["hardening"] is False      # not in the findings table, yet not hardening
    assert F["VG-002"]["accepted_risk"] == "" and F["VG-002"]["hardening"] is False
    risks = view["accepted_risks"]
    assert risks["source"] == ".vigilo/accepted-risks.yml"
    first, second = risks["entries"]
    assert first["findings"] == ["VG-001"] and first["review_overdue"] is True
    assert first["routes"] == ["GET /reports/{unit}"] and first["exposure"] == "read only"
    assert second["findings"] == []
    assert risks["problems"][0].startswith("VG-009")


def test_an_accepted_finding_listed_in_the_table_stays_accepted(tmp_path):
    # The reporter must leave accepted findings out of its table; if it does not, the
    # status still wins and the finding is no group lead or member.
    md = REPORT_MD + "| 2 | VG-001 (+VG-002) | Authorization | Medium | x | Potential | Default config | — |\n"
    _write(tmp_path, md=md)
    F = {f["id"]: f for f in build_report_view(str(tmp_path), SID)["findings"]}
    assert F["VG-001"]["members"] == [] and F["VG-002"]["member_of"] == ""


def test_without_the_file_there_is_no_section(tmp_path):
    _write(tmp_path, report=None)
    assert build_report_view(str(tmp_path), SID)["accepted_risks"] is None


def test_html_report_counts_and_lists_them(tmp_path):
    _write(tmp_path)
    data = report_html.page_data(build_report_view(str(tmp_path), SID), name="Bookshelf")
    assert data["accepted_risks"]["entries"][0]["id"] == "team-lead-reports"
    assert {f["id"]: f["accepted_risk"] for f in data["findings"]} == {"VG-001": "team-lead-reports", "VG-002": ""}
    page = report_html.render(data)
    assert "1 reported issue · white-box assessment by Vigilo" in page
    assert "Accepted risks" in page


def test_dashboard_packages_leave_accepted_dependencies_out(tmp_path):
    d = _write(tmp_path)
    index = {"by_type": {**INDEX["by_type"], "supply_chain": [
        {"ID": "SCA-VULN-001", "status": "accepted", "accepted_risk": "x"}, {"ID": "SCA-VULN-002"}]}}
    sca = {"vulnerabilities": [{"ID": "SCA-VULN-001", "package": "a", "severity": "high"},
                               {"ID": "SCA-VULN-002", "package": "b", "severity": "low"}]}
    for name, doc in (("findings_index.json", index), ("sca_findings.json", sca)):
        with open(os.path.join(d, name), "w") as fh:
            json.dump(doc, fh)
    assert [p["package"] for p in extract_run_metrics(str(tmp_path), SID)["supply_chain_packages"]] == ["b"]
