from __future__ import annotations

import io
import json
import os
import re
import zipfile

from src.webapi.report_view import build_report_view, neutral_wording
from src.webapi.reports import available_artifacts, build_proof_scripts_zip, deliverables_dir

SID = "sess-1"


def _deliverables(tmp_path, sid: str = SID) -> str:
    d = deliverables_dir(str(tmp_path), sid)
    os.makedirs(os.path.join(d, "patches"), exist_ok=True)
    os.makedirs(os.path.join(d, "harnesses", "lib"), exist_ok=True)
    index = {"by_type": {
        "injection": [{
            "ID": "VG-002", "title": "SQL injection in book search", "severity": "critical",
            "file": "app/search.py", "line": 42, "cwe": "CWE-89", "verdict": "confirmed",
            "attack_path": ["Send a crafted search term", "Read other users' data"], "preconditions": ["Search endpoint enabled"],
            "source": "search query parameter", "sink": "Database.execute",
        }],
        "supply_chain": [{
            "ID": "SCA-VULN-001", "title": "Template injection in an example library", "severity": "high",
            "package": "org.example:example-templates", "version": "1.2.0", "fixed_version": "1.4.0",
            "cve_ids": ["CVE-2026-1"], "manifest": "requirements.txt",
            "references": ["https://example.org/advisory", "javascript:alert(1)"],
        }],
    }}
    critique = {"annotations": {
        "VG-002": {"severity_adjusted": "High", "confidence": "conditional",
                   "rationale": "Needs the search endpoint.", "conditional_on": "SEARCH_ENABLED=true"},
        "SCA-VULN-001": {"severity_adjusted": "informational", "confidence": "potential",
                         "reachability": "never called"},
    }}
    manifest = {"branches": [
        {"branch": "fix/vg-002", "finding_ids": ["VG-002"], "verified": "not_tested",
         "verify_method": "harness_error", "pushed": False},
        {"branch": "fix/vg-009", "finding_ids": ["VG-009", "VG-010"], "verified": "pass"},
    ]}
    for name, doc in (("findings_index.json", index), ("findings_critique.json", critique),
                      ("remediation_manifest.json", manifest)):
        with open(os.path.join(d, name), "w") as fh:
            json.dump(doc, fh)
    with open(os.path.join(d, "patches", "VG-002.patch"), "w") as fh:
        fh.write("--- a/app/search.py\n+++ b/app/search.py\n")
    with open(os.path.join(d, "harnesses", "VG-002_harness.py"), "w") as fh:
        fh.write("print('VIGILO_RESULT: VULNERABLE')\n")
    with open(os.path.join(d, "harnesses", "lib", "helper.py"), "w") as fh:
        fh.write("x = 1\n")
    with open(os.path.join(d, "comprehensive_security_assessment_report.md"), "w") as fh:
        fh.write("# Report\n")
    with open(os.path.join(d, "remediation_report.md"), "w") as fh:
        fh.write("Critique says the critique stage ran.\n")
    return d


def test_view_joins_findings_assessment_and_fixes(tmp_path):
    _deliverables(tmp_path)
    view = build_report_view(str(tmp_path), SID)
    assert view is not None
    code, dep = view["findings"]
    assert code["id"] == "VG-002" and code["source"] == "code"
    # final rating from the assessment, not the first one
    assert code["severity"] == "high" and code["confidence"] == "conditional"
    assert code["attack_path"] == ["Send a crafted search term", "Read other users' data"]
    assert code["preconditions"] == ["Search endpoint enabled"]
    assert code["conditional_on"] == ["SEARCH_ENABLED=true"]
    assert code["location"] == "app/search.py:42"
    assert code["data_flow"] == "search query parameter → Database.execute"
    assert code["fix_status"] == "not_tested" and code["fix_method"] == "harness_error"
    assert code["proof_script"] == "VG-002_harness.py"
    assert code["patches"][0]["name"] == "VG-002.patch"

    assert dep["source"] == "dependency" and dep["severity"] == "info"
    assert dep["package"] == "org.example:example-templates 1.2.0" and dep["cves"] == "CVE-2026-1"
    assert dep["references"] == ["https://example.org/advisory"]  # non-http links dropped

    assert view["fixes"] == {"patches": 2, "findings_covered": 3, "verified": 1,
                             "incomplete": 0, "not_verified": 1}
    assert view["proof_scripts"] == 1
    assert view["report_markdown"] == "# Report\n"
    assert "critique" not in view["remediation_markdown"].lower()


def test_view_absent_without_findings_index(tmp_path):
    os.makedirs(deliverables_dir(str(tmp_path), SID))
    assert build_report_view(str(tmp_path), SID) is None


def test_view_tolerates_malformed_files(tmp_path):
    d = _deliverables(tmp_path)
    for name in ("findings_critique.json", "remediation_manifest.json"):
        with open(os.path.join(d, name), "w") as fh:
            fh.write("{not json")
    view = build_report_view(str(tmp_path), SID)
    assert view is not None and view["fixes"]["patches"] == 0
    assert view["findings"][0]["severity"] == "critical"  # falls back to the index rating


def test_view_does_not_follow_symlinks(tmp_path):
    d = _deliverables(tmp_path)
    secret = tmp_path / "secret.patch"
    secret.write_text("SECRET")
    os.symlink(secret, os.path.join(d, "patches", "VG-003.patch"))
    view = build_report_view(str(tmp_path), SID)
    assert all("SECRET" not in p["diff"] for f in view["findings"] for p in f["patches"])


def test_neutral_wording():
    assert neutral_wording("Critique of the critique") == "Assessment of the assessment"


def test_proof_scripts_zip(tmp_path):
    _deliverables(tmp_path)
    assert "proof_scripts" in available_artifacts(str(tmp_path), SID)
    buf = build_proof_scripts_zip(str(tmp_path), SID)
    names = zipfile.ZipFile(io.BytesIO(buf.read())).namelist()
    assert sorted(names) == ["proof-scripts/VG-002_harness.py", "proof-scripts/lib/helper.py"]


async def test_report_view_endpoint(client, user_token):
    from src.webapi.settings import get_settings
    from tests.webapi.test_reports import _repo_job_run

    run = await _repo_job_run(client, user_token)
    h = {"Authorization": f"Bearer {user_token}"}
    absent = await client.get(f"/runs/{run['id']}/report/view", headers=h)
    assert absent.status_code == 200 and absent.json() == {"exists": False}

    data_dir = os.path.join(get_settings().jobs_data_dir, run["id"])
    d = deliverables_dir(data_dir, run["session_id"])
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "findings_index.json"), "w") as fh:
        json.dump({"by_type": {"xss": [{"ID": "VG-001", "title": "XSS", "severity": "medium"}]}}, fh)
    present = (await client.get(f"/runs/{run['id']}/report/view", headers=h)).json()
    assert present["exists"] is True and present["findings"][0]["id"] == "VG-001"

    other = await client.get(f"/runs/{run['id']}/report/view")
    assert other.status_code == 401


# ---------------------------------------------------------------- report alignment / HTML export

from src.webapi import report_html, report_parse  # noqa: E402

REPORT_MD = """# Comprehensive Security Assessment Report

**Models:** example-provider/example-model
**Target:** Code-only analysis
**Branch:** master | **Commit:** 1a2b3c4

## Executive Summary

This assessment examined the bookshop API. It produced 4 canonical findings in total.

The report contains 3 unique findings: 0 Critical, 1 High and 2 Medium.

The main risk is unvalidated search input.

Prioritize parameterised queries.

## Findings Overview

### All Findings

| # | ID | Category | Severity | Title | Status | Notes | Fix |
|---|----|----------|----------|-------|--------|-------|-----|
| 1 | VG-002 (+VG-004) | Injection | High | Search input reaches SQL | Confirmed (harness) | | patch |

## Systemic Root Causes

Two patterns.

### Root Cause 1: User input is not validated

**Affected findings:** VG-002, VG-004 (2 findings)

Queries are built from strings.

**Remediation:** Use parameterised queries.

## Authentication Vulnerabilities

### VG-002: Search input reaches SQL

**Severity:** High
**Status:** Confirmed (harness)
**Preconditions:** Search endpoint enabled

**Description.** The search term is concatenated.

**Exploitation.** Send a search term with a quote.

#### How this was proven: VG-002

1. **Setup.** Checkout at commit 1a2b3c4, no live deployment.
2. **Steps.**
1. From the repository root, run:
```bash
python3 deliverables/harnesses/VG-002_harness.py
```
2. The harness sends a quoted term.
3. **Observed output.**
```text
VIGILO_RESULT: VULNERABLE
```
4. **Limitations.** A local database replaced the real one.

<details><summary>Harness: harnesses/VG-002_harness.py</summary>

```python
print("VIGILO_RESULT: VULNERABLE")
```

</details>

#### Remediation: VG-002

**Fix:** patch: patches/VG-002.patch — **Verification:** not verified
Bind the search term as a parameter.

## Coverage
"""


def test_reported_table_and_sections():
    rows = report_parse.reported_table(REPORT_MD)
    assert rows == [{"id": "VG-002", "members": ["VG-004"], "severity": "high",
                     "title": "Search input reaches SQL", "status": "Confirmed (harness)"}]
    assert list(report_parse.finding_sections(REPORT_MD)) == ["VG-002"]
    assert report_parse.models(REPORT_MD) == ["example-provider/example-model"]
    assert report_parse.live_target(REPORT_MD) == ""


def test_executive_summary_split_drops_counts():
    s = report_parse.executive_summary(REPORT_MD)
    assert s == {"scope": ["This assessment examined the bookshop API."], "risks": ["The main risk is unvalidated search input."],
                 "priorities": ["Prioritize parameterised queries."]}


def test_root_causes():
    assert report_parse.root_causes(REPORT_MD) == [{"title": "User input is not validated", "affected": ["VG-002", "VG-004"],
                                                    "description": "Queries are built from strings.",
                                                    "remediation": "Use parameterised queries."}]


def test_source_commit_replaces_the_workspace_commit_everywhere():
    out = report_parse.with_source_commit(REPORT_MD, "9e8d7c6b5a4f3e2d", "main")
    assert "1a2b3c4" not in out
    assert "**Branch:** `main` | **Commit:** `9e8d7c6b5a4f3e2d`" in out
    assert "Checkout at commit 9e8d7c6" in out
    assert "1a2b3c4" not in report_parse.with_source_commit(REPORT_MD, "", "").split("## Executive")[0]


def test_writeup_cleaning_and_parts():
    sec = report_parse.finding_sections(REPORT_MD)["VG-002"]
    clean = report_parse.clean_writeup(sec, demonstrated=True)
    assert "**Severity:**" not in clean and "**Status:**" not in clean and "**Fix:**" not in clean
    assert "<details>" not in clean and "<summary>" not in clean and "**Harness: harnesses/VG-002_harness.py**" in clean
    # labels are lead-ins: only the real steps stay numbered
    assert re.search(r"^\*\*Setup\.\*\*", clean, re.M) and not re.search(r"^\d+\. \*\*Setup", clean, re.M)
    assert re.search(r"^1\. From the repository root", clean, re.M)
    parts = report_parse.writeup_parts(clean)
    assert "Send a search term" in parts["exploit"] and "The search term is concatenated" not in parts["exploit"]
    assert "**Observed output.**" in parts["proof"] and "Bind the search term as a parameter." in parts["remediation"]
    assert "How this was checked" in report_parse.clean_writeup(sec, demonstrated=False)


def _deliverables_with_report(tmp_path, sid: str = SID):
    d = _deliverables(tmp_path, sid)
    with open(os.path.join(d, "findings_index.json")) as fh:
        index = json.load(fh)
    index["by_type"]["injection"].append({"ID": "VG-004", "title": "Search sort order not validated", "severity": "high",
                                               "verdict": "confirmed", "file": "app/search.py", "line": 50})
    with open(os.path.join(d, "findings_index.json"), "w") as fh:
        json.dump(index, fh)
    with open(os.path.join(d, "findings_critique.json")) as fh:
        crit = json.load(fh)
    # the proof of VG-004 ran but the assessment found it short of the full attack
    crit["annotations"]["VG-004"] = {"confidence": "potential", "evidence_supports_status": False}
    with open(os.path.join(d, "findings_critique.json"), "w") as fh:
        json.dump(crit, fh)
    with open(os.path.join(d, "comprehensive_security_assessment_report.md"), "w") as fh:
        fh.write(REPORT_MD)
    return d


def test_view_presents_findings_as_the_report_does(tmp_path):
    _deliverables_with_report(tmp_path)
    view = build_report_view(str(tmp_path), SID, commit="9e8d7c6b5a4f3e2d")
    F = {f["id"]: f for f in view["findings"]}
    lead, member, dep = F["VG-002"], F["VG-004"], F["SCA-VULN-001"]
    assert lead["title"] == "Search input reaches SQL" and lead["severity"] == "high" and not lead["hardening"]
    assert member["member_of"] == "VG-002" and [m["id"] for m in lead["members"]] == ["VG-004"]
    assert member["proof"] == "partial" and lead["partial_by"] == ["VG-004"]
    assert lead["demonstrated_by"] == ["VG-002"]
    assert dep["hardening"] is True                       # not in the report's findings table
    assert set(lead["writeup"]) == {"exploit", "proof", "remediation"}
    assert "1a2b3c4" not in view["report_markdown"] and "9e8d7c6" in lead["writeup"]["proof"]
    assert view["summary"]["risks"] == ["The main risk is unvalidated search input."]
    assert view["root_causes"][0]["affected"] == ["VG-002", "VG-004"]


def test_view_without_findings_table_keeps_everything_reported(tmp_path):
    _deliverables(tmp_path)   # report has no "All Findings" table
    view = build_report_view(str(tmp_path), SID)
    assert all(not f["hardening"] and not f["member_of"] for f in view["findings"])


def test_render_is_self_contained_and_escapes_agent_text(tmp_path):
    from datetime import datetime

    _deliverables_with_report(tmp_path)
    view = build_report_view(str(tmp_path), SID)
    view["findings"][0]["title"] = "</script><script>alert(1)</script>"
    view["findings"][0]["writeup"]["exploit"] = "<img src=x onerror=alert(1)>"
    data = report_html.page_data(view, name="Bookshelf", commit="abc123", finished_at=datetime(2026, 11, 26),
                                 scan_config={"description": "A demo bookshop API", "focus": "Search\nOrders"})
    assert data["date"] == "26 November 2026" and data["context"]["focus"] == ["Search", "Orders"]
    page = report_html.render(data)
    assert "default-src 'none'" in page
    assert "<script>alert(1)" not in page
    assert "<img src=x" not in page and "&lt;img src=x" in json.loads(
        page.split('id="data">')[1].split("</script>")[0])["findings"][0]["exploit_html"]
    assert not re.search(r"""(?:src|href)\s*=\s*["']?(?:https?:)?//""", page)  # nothing loaded from outside


def test_package_zip_layout(tmp_path):
    _deliverables_with_report(tmp_path)
    view = build_report_view(str(tmp_path), SID)
    data = report_html.page_data(view, name="Bookshelf")
    buf = report_html.package_zip(data, view, [("VG-002.patch", b"--- a\n+++ b\n")],
                                  [("VG-002_harness.py", b"print(1)\n"), ("lib/helper.py", b"x=1\n")], 10_000_000)
    zf = zipfile.ZipFile(buf)
    names = sorted(zf.namelist())
    top = "Bookshelf - security assessment/"
    assert names == sorted(top + n for n in ["security-assessment.html", "README.txt", "raw-vigilo-reports/assessment-report.md",
                                             "raw-vigilo-reports/remediation-report.md", "patches/VG-002.patch",
                                             "proof-scripts/VG-002_harness.py", "proof-scripts/lib/helper.py"])
    html_page = zf.read(top + "security-assessment.html").decode()
    embedded = json.loads(html_page.split('id="data">')[1].split("</script>")[0])
    assert embedded["standalone"] is False
    assert "deliverables/harnesses/" not in json.dumps(embedded) and "proof-scripts/VG-002_harness.py" in json.dumps(embedded)
    assert "deliverables/harnesses" not in zf.read(top + "raw-vigilo-reports/assessment-report.md").decode()


def test_package_respects_the_size_cap(tmp_path):
    _deliverables_with_report(tmp_path)
    view = build_report_view(str(tmp_path), SID)
    data = report_html.page_data(view, name="G")
    zf = zipfile.ZipFile(report_html.package_zip(data, view, [("big.patch", b"x" * 5_000_000)], [], 3_000_000))
    assert not any(n.endswith("big.patch") for n in zf.namelist())


async def test_report_view_html_and_package_endpoints(client, user_token):
    from src.webapi.settings import get_settings
    from tests.webapi.test_reports import _repo_job_run

    run = await _repo_job_run(client, user_token)
    h = {"Authorization": f"Bearer {user_token}"}
    for kind in ("report_html", "report_package"):
        assert (await client.get(f"/runs/{run['id']}/artifacts/{kind}", headers=h)).status_code == 404
    data_dir = os.path.join(get_settings().jobs_data_dir, run["id"])
    _deliverables_with_report(data_dir, run["session_id"])
    view = (await client.get(f"/runs/{run['id']}/report/view", headers=h)).json()
    assert view["exists"] is True and view["meta"]["name"] == "r" and view["meta"]["source"] == "Uploaded archive"
    arts = (await client.get(f"/runs/{run['id']}/artifacts", headers=h)).json()["artifacts"]
    assert {"report_html", "report_package"} <= set(arts)
    resp = await client.get(f"/runs/{run['id']}/artifacts/report_html", headers=h)
    assert resp.status_code == 200 and resp.headers["content-type"].startswith("text/html")
    assert resp.headers["content-disposition"] == 'attachment; filename="r-security-assessment.html"'
    pkg = await client.get(f"/runs/{run['id']}/artifacts/report_package", headers=h)
    assert pkg.status_code == 200 and pkg.headers["content-type"] == "application/zip"
    names = zipfile.ZipFile(io.BytesIO(pkg.content)).namelist()
    assert "r - security assessment/security-assessment.html" in names
    assert "r - security assessment/patches/VG-001.patch" not in names and any("/patches/" in n for n in names)
    assert (await client.get(f"/runs/{run['id']}/report/view")).status_code == 401


# ---------------------------------------------------------------- source commit, proof scripts

def test_archive_commit_from_zip_and_tar(tmp_path):
    import tarfile

    from src.webapi.ingestion import archive_commit
    sha = "0123456789abcdef0123456789abcdef01234567"
    z = tmp_path / "a.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("repo/README.md", "x")
        zf.comment = sha.encode()
    assert archive_commit(str(z)) == sha
    t = tmp_path / "a.tar.gz"   # git archive writes the commit in the pax global header
    with tarfile.open(t, "w:gz", format=tarfile.PAX_FORMAT, pax_headers={"comment": sha}) as tf:
        info = tarfile.TarInfo("repo/README.md")
        info.size = 1
        tf.addfile(info, io.BytesIO(b"x"))
    assert archive_commit(str(t)) == sha
    plain = tmp_path / "b.zip"
    with zipfile.ZipFile(plain, "w") as zf:
        zf.writestr("f", "x")
        zf.comment = b"made by hand"            # not a commit id
    assert archive_commit(str(plain)) == ""
    assert archive_commit(str(tmp_path / "missing.zip")) == ""


def test_upload_run_records_the_archive_commit(tmp_path, monkeypatch):
    import types

    from src.webapi.engine.common import capture_source_info
    from src.webapi.ingestion import upload_archive_path
    from src.webapi.settings import get_settings
    monkeypatch.setattr(get_settings(), "uploads_dir", str(tmp_path))
    repo = types.SimpleNamespace(id="r1", source_type="upload")
    with zipfile.ZipFile(upload_archive_path(str(tmp_path), "r1"), "w") as zf:
        zf.writestr("repo/README.md", "x")
        zf.comment = b"fedcba9876543210fedcba9876543210fedcba98"
    run = types.SimpleNamespace(id="run1", commit_sha=None)
    capture_source_info(run, repo, str(tmp_path / "checkout"))
    assert run.commit_sha == "fedcba9876543210fedcba9876543210fedcba98"


def test_shell_proof_scripts_are_linked_and_caches_left_out(tmp_path):
    d = _deliverables(tmp_path)
    h = os.path.join(d, "harnesses")
    os.remove(os.path.join(h, "VG-002_harness.py"))
    with open(os.path.join(h, "VG-002_harness.sh"), "w") as fh:
        fh.write("echo VIGILO_RESULT: VULNERABLE\n")
    os.makedirs(os.path.join(h, "__pycache__"))
    with open(os.path.join(h, "__pycache__", "VG-002_harness.cpython-313.pyc"), "wb") as fh:
        fh.write(b"\0")
    view = build_report_view(str(tmp_path), SID)
    assert view["findings"][0]["proof_script"] == "VG-002_harness.sh"
    names = zipfile.ZipFile(io.BytesIO(build_proof_scripts_zip(str(tmp_path), SID).read())).namelist()
    assert not any("__pycache__" in n or n.endswith(".pyc") for n in names)
    assert "proof-scripts/VG-002_harness.sh" in names
    # Python is preferred when a finding has both
    with open(os.path.join(h, "VG-002_harness.py"), "w") as fh:
        fh.write("print(1)\n")
    assert build_report_view(str(tmp_path), SID)["findings"][0]["proof_script"] == "VG-002_harness.py"


# ---------------------------------------------------------------- review fixes

def test_patch_cut_by_the_overall_budget_is_marked_truncated(tmp_path, monkeypatch):
    from src.webapi import report_view
    d = _deliverables(tmp_path)
    with open(os.path.join(d, "patches", "VG-002.patch"), "w") as fh:
        fh.write("+" * 5000)
    monkeypatch.setattr(report_view, "PATCHES_TOTAL_MAX_BYTES", 1000)   # budget smaller than the patch
    p = build_report_view(str(tmp_path), SID)["findings"][0]["patches"][0]
    assert len(p["diff"]) == 1000 and p["truncated"] is True


def test_patches_of_chain_findings_are_attached(tmp_path):
    d = _deliverables(tmp_path)
    with open(os.path.join(d, "findings_index.json")) as fh:
        index = json.load(fh)
    index["by_type"]["chain"] = [{"ID": "CH-01", "title": "Chain", "severity": "high"}]
    with open(os.path.join(d, "findings_index.json"), "w") as fh:
        json.dump(index, fh)
    with open(os.path.join(d, "patches", "CH-01.patch"), "w") as fh:
        fh.write("--- a\n+++ b\n")
    view = build_report_view(str(tmp_path), SID)
    chain = next(f for f in view["findings"] if f["id"] == "CH-01")
    assert [p["name"] for p in chain["patches"]] == ["CH-01.patch"]


def test_blank_severity_cell_keeps_the_assessed_severity(tmp_path):
    d = _deliverables_with_report(tmp_path)
    md = REPORT_MD.replace("| 1 | VG-002 (+VG-004) | Injection | High |", "| 1 | VG-002 (+VG-004) | Injection |  |")
    assert "| Injection |  |" in md
    with open(os.path.join(d, "comprehensive_security_assessment_report.md"), "w") as fh:
        fh.write(md)
    assert report_parse.reported_table(md)[0]["severity"] == ""
    lead = next(f for f in build_report_view(str(tmp_path), SID)["findings"] if f["id"] == "VG-002")
    assert lead["severity"] == "high"          # from the assessment, not "info"


def test_unknown_branch_is_left_out_of_the_header():
    out = report_parse.with_source_commit(REPORT_MD, "9e8d7c6b5a4f3e2d")
    assert "**Commit:** `9e8d7c6b5a4f3e2d`" in out and "**Branch:**" not in out and "n/a" not in out
    assert "**Branch:** `main` | **Commit:**" in report_parse.with_source_commit(REPORT_MD, "9e8d7c6b5a4f3e2d", "main")


def test_subtitle_counts_reported_issues(tmp_path):
    _deliverables_with_report(tmp_path)
    data = report_html.page_data(build_report_view(str(tmp_path), SID), name="Bookshelf")
    assert len(data["findings"]) == 3          # one reported issue, one grouped member, one hardening item
    assert "1 reported issue · white-box assessment by Vigilo" in report_html.render(data)


def test_report_downloads_offered_only_for_a_readable_index(tmp_path):
    d = _deliverables(tmp_path)
    assert {"report_html", "report_package"} <= set(available_artifacts(str(tmp_path), SID))
    for broken in ("{not json", json.dumps({"total": 3}), json.dumps({"by_type": []})):
        with open(os.path.join(d, "findings_index.json"), "w") as fh:
            fh.write(broken)
        arts = available_artifacts(str(tmp_path), SID)
        assert "report_html" not in arts and "report_package" not in arts


def test_package_folder_cannot_escape(tmp_path):
    _deliverables_with_report(tmp_path)
    view = build_report_view(str(tmp_path), SID)
    for name in ("../../x/y", "group/sub", "..\\evil", "...", ".hidden"):
        data = report_html.page_data(view, name=name)
        names = zipfile.ZipFile(report_html.package_zip(data, view, [], [], 10_000_000)).namelist()
        tops = {n.split("/")[0] for n in names}
        assert len(tops) == 1, (name, tops)
        top = tops.pop()
        assert not top.startswith(".") and "\\" not in top and ".." not in top.split(" - ")[0].split("-"), (name, top)


def test_package_reads_files_lazily_and_lists_what_did_not_fit(tmp_path):
    _deliverables_with_report(tmp_path)
    view = build_report_view(str(tmp_path), SID)
    data = report_html.page_data(view, name="Bookshelf")
    reads: list[int] = []

    class Tracked(io.BytesIO):
        def read(self, n=-1):
            reads.append(n)
            return super().read(n)

    opened: list[str] = []

    def src(name, size):
        def open_():
            opened.append(name)
            return Tracked(b"x" * size)
        return open_

    patches = [("a.patch", src("a", 400)), ("big.patch", src("big", 5000)), ("c.patch", src("c", 10))]
    buf = report_html.package_zip(data, view, patches, [("VG-002_harness.py", src("s", 10))], 1000)
    zf = zipfile.ZipFile(buf)
    top = "Bookshelf - security assessment/"
    names = set(zf.namelist())
    assert top + "patches/a.patch" in names and top + "security-assessment.html" in names
    assert top + "patches/big.patch" not in names
    # past the cap nothing else is opened; the rest is listed, and the README says so
    assert opened == ["a", "big"]
    assert zf.read(top + "MISSING-FILES.txt").decode().split() == ["patches/big.patch", "patches/c.patch", "proof-scripts/VG-002_harness.py"]
    assert "MISSING-FILES.txt" in zf.read(top + "README.txt").decode()
    assert max(reads) <= 1000 + 1                # never more than the room left
    assert hasattr(buf, "rollover")              # a spooled file, not an in-memory copy


def test_package_endpoint_streams_the_zip(tmp_path):
    import asyncio
    import types

    from src.webapi.routers import reports as routes
    _deliverables_with_report(tmp_path)
    run = types.SimpleNamespace(data_dir=str(tmp_path), session_id=SID, commit_sha="", finished_at=None, id="r", job_id="j")

    async def page(run_, session_):
        view = build_report_view(str(tmp_path), SID)
        return report_html.page_data(view, name="Bookshelf"), view, "bookshelf"

    async def main():
        orig = routes._report_page
        routes._report_page = page
        try:
            resp = await routes._report_package(run, None)
        finally:
            routes._report_page = orig
        chunks = [c for c in resp.body_iterator] if not hasattr(resp.body_iterator, "__aiter__") else [c async for c in resp.body_iterator]
        return resp, b"".join(chunks)

    resp, body = asyncio.run(main())
    assert resp.media_type == "application/zip"
    names = zipfile.ZipFile(io.BytesIO(body)).namelist()
    assert "Bookshelf - security assessment/patches/VG-002.patch" in names
    assert "Bookshelf - security assessment/proof-scripts/VG-002_harness.py" in names


# ---------------------------------------------------------------- second review: hostile and odd inputs

def test_parser_is_linear_on_hostile_text():
    import time
    hostile = ["## Executive Summary\n\nRisk 1" + " " * 300_000 + "x.\n",
               "## Executive Summary\n\n" + ("1" + " " * 2000 + "x ") * 200,
               "### VG-001: a\n" + "<summary>" * 300_000]
    for md in hostile:
        t = time.monotonic()
        report_parse.executive_summary(md)
        report_parse.clean_writeup(report_parse.finding_sections(md).get("VG-001", md), True)
        assert time.monotonic() - t < 2, md[:40]


def test_headings_inside_code_blocks_do_not_cut_sections():
    md = "### VG-001: a\n```bash\n## not a heading\n### VG-002: nor this\n```\nrest of the write-up\n### VG-003: b\nx\n"
    sections = report_parse.finding_sections(md)
    assert set(sections) == {"VG-001", "VG-003"}
    assert sections["VG-001"].endswith("rest of the write-up")


def test_table_cells_with_pipes_and_bold_ids():
    md = ("### All Findings\n\n| # | ID | Category | Severity | Title | Status |\n|---|---|---|---|---|---|\n"
          "| 1 | **VG-001** | Auth | High | `x || y` bypass | Potential |\n| 2 | VG-002 | Auth | Low | a \\| b | Potential |\n")
    rows = report_parse.reported_table(md)
    assert [(r["id"], r["title"], r["status"]) for r in rows] == [
        ("VG-001", "`x || y` bypass", "Potential"), ("VG-002", "a | b", "Potential")]


def test_malformed_agent_json_never_breaks_the_report(tmp_path):
    d = _deliverables_with_report(tmp_path)
    cases = {"sca_findings.json": [{"vulnerabilities": 5}, {"vulnerabilities": [{"ID": ["x"]}]}],
             "remediation_manifest.json": [{"branches": 5}, {"branches": [{"finding_ids": 3}]}],
             "findings_critique.json": [{"annotations": "x"}, {"annotations": [{"id": ["VG-001"]}]}]}
    for name, docs in cases.items():
        original = open(os.path.join(d, name)).read() if os.path.exists(os.path.join(d, name)) else None
        for doc in docs:
            with open(os.path.join(d, name), "w") as fh:
                json.dump(doc, fh)
            view = build_report_view(str(tmp_path), SID)
            assert view is not None and view["findings"], (name, doc)
            report_html.render(report_html.page_data(view, name="Bookshelf"))
        if original is not None:
            with open(os.path.join(d, name), "w") as fh:
                fh.write(original)
    with open(os.path.join(d, "remediation_manifest.json"), "w") as fh:
        json.dump({"branches": [{"finding_ids": "VG-002", "verified": "pass"}]}, fh)
    assert build_report_view(str(tmp_path), SID)["fixes"]["findings_covered"] == 1   # not one per character


def test_deeply_nested_index_does_not_break_the_artifact_list(tmp_path):
    d = _deliverables(tmp_path)
    with open(os.path.join(d, "findings_index.json"), "w") as fh:
        fh.write("[" * 100_000 + "]" * 100_000)
    arts = available_artifacts(str(tmp_path), SID)
    assert "patches" in arts and "report_html" not in arts
    assert build_report_view(str(tmp_path), SID) is None


def test_odd_grouping_never_drops_a_reported_issue(tmp_path):
    d = _deliverables_with_report(tmp_path)
    with open(os.path.join(d, "findings_index.json")) as fh:
        index = json.load(fh)
    index["by_type"]["injection"].append({"ID": "VG-005", "title": "Third", "severity": "low"})
    with open(os.path.join(d, "findings_index.json"), "w") as fh:
        json.dump(index, fh)
    head = "### All Findings\n\n| # | ID | C | Severity | Title | Status |\n|---|---|---|---|---|---|\n"
    for rows, expect_reported in [
        ("| 1 | VG-002 (+VG-004) | c | High | A | P |\n| 2 | VG-004 (+VG-005) | c | Low | B | P |\n", {"VG-002", "VG-004"}),
        ("| 1 | VG-002 (+VG-004) | c | High | A | P |\n| 2 | VG-004 (+VG-002) | c | Low | B | P |\n", {"VG-002", "VG-004"}),
        ("| 1 | VG-009 (+VG-004) | c | High | A | P |\n", {"VG-004"}),          # lead missing from the index
        ("| 1 | VG-002 (+VG-004, VG-004) | c | High | A | P |\n| 2 | VG-002 (+VG-004) | c | High | A | P |\n", {"VG-002"}),
    ]:
        with open(os.path.join(d, "comprehensive_security_assessment_report.md"), "w") as fh:
            fh.write(head + rows)
        F = build_report_view(str(tmp_path), SID)["findings"]
        reported = {f["id"] for f in F if not f["member_of"] and not f["hardening"]}
        assert reported == expect_reported, rows
        for f in F:
            assert len(f["members"]) == len({m["id"] for m in f["members"]})   # never listed twice


def test_zip_entries_have_no_backslashes(tmp_path):
    _deliverables_with_report(tmp_path)
    view = build_report_view(str(tmp_path), SID)
    data = report_html.page_data(view, name="Bookshelf")
    names = zipfile.ZipFile(report_html.package_zip(
        data, view, [], [("..\\..\\AppData\\x.bat", b"x")], 10_000_000)).namelist()
    assert not any("\\" in n for n in names)


async def test_downloads_work_for_non_ascii_repository_names(client, user_token):
    from src.webapi.settings import get_settings
    h = {"Authorization": f"Bearer {user_token}"}
    repo = (await client.post("/repositories", headers=h, json={"name": "Účetní systém", "source_type": "upload"})).json()
    job = (await client.post("/jobs", headers=h, json={"repository_id": repo["id"], "name": "j", "stage_preset": "vuln"})).json()
    run = (await client.post(f"/jobs/{job['id']}/run", headers=h)).json()
    _deliverables_with_report(os.path.join(get_settings().jobs_data_dir, run["id"]), run["session_id"])
    for kind in ("report_html", "report_package"):
        resp = await client.get(f"/runs/{run['id']}/artifacts/{kind}", headers=h)
        assert resp.status_code == 200, kind
        resp.headers["content-disposition"].encode("latin-1")


# ---------------------------------------------------------------- verification round

def test_deeply_nested_text_fields_do_not_break_the_report(tmp_path):
    d = _deliverables(tmp_path)
    with open(os.path.join(d, "findings_index.json")) as fh:
        index = json.load(fh)
    deep = "x"
    for _ in range(600):
        deep = [deep]
    index["by_type"]["injection"][0]["title"] = deep
    with open(os.path.join(d, "findings_index.json"), "w") as fh:
        json.dump(index, fh)
    view = build_report_view(str(tmp_path), SID)
    assert view is not None
    report_html.render(report_html.page_data(view, name="Bookshelf"))


def test_unmatched_backticks_keep_the_row():
    md = ("### All Findings\n\n| # | ID | C | Severity | Title | Status |\n|---|---|---|---|---|---|\n"
          "| 1 | VG-001 | x | High | Use of `eval | open |\n| 2 | VG-002 | x | **Low** | ``a ` b`` c | open |\n")
    rows = report_parse.reported_table(md)
    assert [(r["id"], r["severity"], r["title"]) for r in rows] == [
        ("VG-001", "high", "Use of `eval"), ("VG-002", "low", "``a ` b`` c")]


def test_inline_triple_backticks_are_not_a_fence():
    md = "### VG-001: a\n```bash``` inline\ntext\n### VG-002: b\ny\n## Coverage\n"
    assert list(report_parse.finding_sections(md)) == ["VG-001", "VG-002"]


def test_header_values_are_linear_and_clean():
    import time
    t = time.monotonic()
    report_parse.models("**Models:** a" + " " * 300_000 + "b\n")
    report_parse.live_target("**Target:** a" + " " * 300_000 + "b\n")
    assert time.monotonic() - t < 1
    assert report_parse.models("**Models:** `m1`, m2  \n") == ["m1", "m2"]


# ---------------------------------------------------------------- final round

def test_table_cell_split_is_linear_on_hostile_lines():
    import time
    m = 1500
    line = "|" + "a".join("`" * k for k in range(1, m + 1)) + "a" + "`" * 1000 + "|"   # ~1 MB of backtick runs
    md = "### All Findings\n\n| # | ID | C | S | T | St |\n|---|---|---|---|---|---|\n" + line + "\n"
    t = time.monotonic()
    report_parse.reported_table(md)
    assert time.monotonic() - t < 1


def test_repeated_findings_and_rows_do_not_multiply_the_output(tmp_path):
    d = _deliverables_with_report(tmp_path)
    with open(os.path.join(d, "findings_index.json")) as fh:
        index = json.load(fh)
    index["by_type"]["injection"] = index["by_type"]["injection"] * 200      # the same ids, 200 times
    with open(os.path.join(d, "findings_index.json"), "w") as fh:
        json.dump(index, fh)
    md = REPORT_MD.replace("| 1 | VG-002 (+VG-004) |", "| 1 | VG-002 (+VG-004) | Injection | High | Search input reaches SQL | Confirmed (harness) | | patch |\n| 1 | VG-002 (+VG-004) |")
    with open(os.path.join(d, "comprehensive_security_assessment_report.md"), "w") as fh:
        fh.write(md)
    view = build_report_view(str(tmp_path), SID)
    ids = [f["id"] for f in view["findings"]]
    assert sorted(ids) == sorted(set(ids)) == ["SCA-VULN-001", "VG-002", "VG-004"]
    assert len(report_parse.reported_table(md)) == 1


def test_very_long_writeups_are_cut_with_a_note(tmp_path):
    from src.webapi import report_view
    d = _deliverables_with_report(tmp_path)
    md = REPORT_MD.replace("**Exploitation.** Send a search term with a quote.", "**Exploitation.** " + "[" * 300_000)
    with open(os.path.join(d, "comprehensive_security_assessment_report.md"), "w") as fh:
        fh.write(md)
    lead = next(f for f in build_report_view(str(tmp_path), SID)["findings"] if f["id"] == "VG-002")
    exploit = lead["writeup"]["exploit"]
    assert len(exploit) < report_view.WRITEUP_PART_MAX_CHARS + 200 and "complete text is in the full report" in exploit


def test_a_run_without_supply_chain_analysis_says_its_libraries_were_not_checked(tmp_path):
    """No sca_findings.json and no dependency findings: "0 dependency issues" would
    read as a clean result, so the view says the libraries were not checked."""
    from src.webapi import report_html
    d = _deliverables(tmp_path)
    with open(os.path.join(d, "findings_index.json")) as fh:
        index = json.load(fh)
    del index["by_type"]["supply_chain"]
    with open(os.path.join(d, "findings_index.json"), "w") as fh:
        json.dump(index, fh)
    view = build_report_view(str(tmp_path), SID)
    assert view["dependencies_checked"] is False
    assert report_html.page_data(view, name="x")["dependencies_checked"] is False

    # supply-chain analysis ran and found nothing: checked, zero issues
    with open(os.path.join(d, "sca_findings.json"), "w") as fh:
        json.dump({"manifests_scanned": 1, "packages_scanned": 3, "vulnerabilities": []}, fh)
    assert build_report_view(str(tmp_path), SID)["dependencies_checked"] is True


def test_dependency_findings_count_as_checked(tmp_path):
    _deliverables(tmp_path)   # supply-chain findings in the index, no sca_findings.json
    assert build_report_view(str(tmp_path), SID)["dependencies_checked"] is True
