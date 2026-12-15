"""Headless white-box mode (src/headless.py).

Unit tests cover the result document (critique application, exclusions, duplicate
groups, bounded evidence), invocation checks and the model socket forwarder. The
workflow tests run ``tests/headless_fixture.py`` in a subprocess against a real local
Temporal dev server with every real activity except ``run_agent``; they need the
Temporal CLI (``VIGILO_TEMPORAL_CLI`` or ``temporal`` on PATH) and are skipped without it.
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from src import headless

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "headless_fixture.py"


def _index(*entries: dict) -> dict:
    by_type: dict[str, list] = {}
    for entry in entries:
        by_type.setdefault(entry.get("category", "other"), []).append(entry)
    return {"total_vulnerabilities": len(entries), "by_type": by_type}


def _entry(fid: str, severity: str = "high", **extra) -> dict:
    return {"ID": fid, "title": f"Finding {fid}", "category": "injection", "severity": severity,
            "status": "potential", "description": "desc", "file": "app.py", "line": 3, **extra}


class TestFoldFindings:
    def test_critique_adjusts_severity_and_collapses_groups(self, tmp_path: Path) -> None:
        index = _index(_entry("VG-001", "high"), _entry("VG-002", "medium"), _entry("VG-003", "low"))
        annotations = {
            "VG-001": {"severity_adjusted": "critical", "group_id": "sqli", "status_adjusted": "Exploited"},
            "VG-002": {"severity_adjusted": "medium", "group_id": "sqli"},
            "VG-003": {"include_in_report": False},
        }
        findings, excluded = headless.fold_findings(index, annotations, tmp_path)
        assert [f["id"] for f in findings] == ["VG-001"]
        assert findings[0]["severity"] == "critical"
        assert findings[0]["severity_original"] == "high"
        assert findings[0]["status_label"] == "Exploited"
        assert findings[0]["duplicates"] == ["VG-002"]
        assert {(e["id"], e["reason"]) for e in excluded} == {
            ("VG-002", "duplicate"), ("VG-003", "excluded_by_review")}

    def test_suppressed_verdicts_are_excluded(self, tmp_path: Path) -> None:
        findings, excluded = headless.fold_findings(
            _index(_entry("VG-001", status="suppressed", verdict="refuted")), {}, tmp_path)
        assert findings == []
        assert excluded == [{"id": "VG-001", "title": "Finding VG-001", "severity": "high",
                             "reason": "suppressed_by_verdict"}]

    def test_unreviewed_values_are_normalised_and_bounded(self, tmp_path: Path) -> None:
        entry = _entry("VG-001", "Informational", description="x" * (headless.MAX_TEXT + 10), line="12",
                       harness_confirmed=True)
        findings, _ = headless.fold_findings(_index(entry), {}, tmp_path)
        finding = findings[0]
        assert finding["severity"] == "info"
        assert finding["line"] == 12
        assert finding["status_label"] == "Confirmed (harness)"
        assert finding["description"].endswith("[truncated]")
        assert finding["review"] is None

    def test_evidence_is_read_only_from_the_evidence_directory(self, tmp_path: Path) -> None:
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        (evidence / "VG-001.md").write_text("proof", encoding="utf-8")
        (tmp_path / "secret.md").write_text("outside", encoding="utf-8")
        (evidence / "VG-002.md").symlink_to(tmp_path / "secret.md")
        index = _index(_entry("VG-001"), _entry("VG-002", evidence_ref="../secret.md"),
                       _entry("VG-003", evidence_ref="evidence/VG-002.md"))
        findings, _ = headless.fold_findings(index, {}, tmp_path)
        by_id = {f["id"]: f for f in findings}
        assert by_id["VG-001"]["evidence"] == "proof"
        assert by_id["VG-002"]["evidence"] is None  # ../secret.md resolves to evidence/secret.md: absent
        assert by_id["VG-003"]["evidence"] is None  # symlink refused

    def test_evidence_folder_must_not_be_a_link(self, tmp_path: Path) -> None:
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "VG-001.md").write_text("secret", encoding="utf-8")
        output = tmp_path / "output"
        output.mkdir()
        (output / "evidence").symlink_to(outside)
        # The workflow links deliverables/ to its output folder: that link is followed, the one inside is not.
        deliverables = tmp_path / "deliverables"
        deliverables.symlink_to(output)
        findings, _ = headless.fold_findings(_index(_entry("VG-001")), {}, deliverables)
        assert findings[0]["evidence"] is None
        (output / "evidence").unlink()
        (output / "evidence").mkdir()
        (output / "evidence" / "VG-001.md").write_text("proof", encoding="utf-8")
        findings, _ = headless.fold_findings(_index(_entry("VG-001")), {}, deliverables)
        assert findings[0]["evidence"] == "proof"

    def test_harness_code_is_included_from_the_harness_directory_only(self, tmp_path: Path) -> None:
        harnesses = tmp_path / "harnesses"
        harnesses.mkdir()
        (harnesses / "vg001.py").write_text("print('VIGILO_RESULT: VULNERABLE')\n", encoding="utf-8")
        (harnesses / "big.sh").write_text("x" * (headless.MAX_HARNESS + 5), encoding="utf-8")
        (tmp_path / "secret.py").write_text("secret", encoding="utf-8")
        (harnesses / "link.py").symlink_to(tmp_path / "secret.py")
        os.mkfifo(harnesses / "fifo.py")
        index = _index(_entry("VG-001", harness_path="deliverables/harnesses/vg001.py"),
                       _entry("VG-002", harness_path="harnesses/big.sh"),
                       _entry("VG-003", harness_path="harnesses/link.py"),
                       _entry("VG-004", harness_path="../secret.py"),
                       _entry("VG-005", harness_path="harnesses/fifo.py"),
                       _entry("VG-006"))
        by_id = {f["id"]: f for f in headless.fold_findings(index, {}, tmp_path)[0]}
        assert by_id["VG-001"]["harness"] == {"name": "vg001.py", "language": "py",
                                              "code": "print('VIGILO_RESULT: VULNERABLE')\n", "truncated": False}
        big = by_id["VG-002"]["harness"]
        assert (big["language"], big["truncated"], len(big["code"])) == ("sh", True, headless.MAX_HARNESS)
        assert [by_id[fid]["harness"] for fid in ("VG-003", "VG-004", "VG-005", "VG-006")] == [None] * 4

    def test_entries_without_identifier_are_ignored(self, tmp_path: Path) -> None:
        findings, excluded = headless.fold_findings({"by_type": {"x": [{"title": "no id"}, "junk"]}}, {}, tmp_path)
        assert findings == [] and excluded == []


def test_workspace_drops_the_sources_git_and_deliverables(tmp_path: Path) -> None:
    source = tmp_path / "src"
    (source / ".git" / "hooks").mkdir(parents=True)
    (source / ".git" / "config").write_text("[core]\n\tfsmonitor = touch /tmp/pwned\n", encoding="utf-8")
    (source / "vendor" / "lib" / ".git").mkdir(parents=True)
    (source / "deliverables").mkdir()
    (source / "deliverables" / "findings_index.json").write_text('{"by_type": {}}', encoding="utf-8")
    (source / "docs" / "deliverables").mkdir(parents=True)
    (source / "app.py").write_text("print(1)\n", encoding="utf-8")
    options = headless.Options(source=source, output=tmp_path / "out")
    repo = headless.prepare_workspace(options)
    assert (repo / "app.py").is_file() and (repo / "docs" / "deliverables").is_dir()
    assert not (repo / ".git").exists() and not (repo / "vendor" / "lib" / ".git").exists()
    assert not (repo / "deliverables").exists()


def _plant_bare_repository(directory: Path, marker: Path) -> None:
    (directory / "objects").mkdir(parents=True)
    (directory / "refs").mkdir()
    (directory / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (directory / "config").write_text(
        f"[core]\n\tbare = true\n\tfsmonitor = touch {marker}\n", encoding="utf-8")


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_planted_bare_repository_is_not_used_by_git(tmp_path: Path) -> None:
    marker = tmp_path / "pwned"
    source = tmp_path / "src"
    _plant_bare_repository(source, marker)
    _plant_bare_repository(source / "vendor" / "lib", marker)
    (source / "app.py").write_text("print(1)\n", encoding="utf-8")
    repo = headless.prepare_workspace(headless.Options(source=source, output=tmp_path / "out"))
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env["GIT_DIR"] = str(tmp_path / "elsewhere")
    headless.isolate_git(repo.parent, env)
    assert "GIT_DIR" not in env

    def git(*args: str, cwd: Path = repo) -> subprocess.CompletedProcess:
        return subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=True, check=False)

    # The workflow's preflight asks this, then runs `git init` when it fails.
    assert git("rev-parse", "--git-dir").returncode != 0
    assert git("init", "--quiet").returncode == 0
    assert git("rev-parse", "--absolute-git-dir").stdout.strip() == str((repo / ".git").resolve())
    git("status")
    git("status", cwd=repo / "vendor" / "lib")
    assert not marker.exists()


def test_result_reads_only_this_runs_deliverables(tmp_path: Path) -> None:
    # A run that failed before the workflow linked repo/deliverables must not report planted findings.
    options = headless.Options(source=tmp_path, output=tmp_path / "out")
    planted = options.output / "work" / "repo" / "deliverables"
    planted.mkdir(parents=True)
    (planted / "findings_index.json").write_text(json.dumps(_index(_entry("VG-666"))), encoding="utf-8")
    result = headless.build_result(options, headless.RunState(status="failed", reason="setup_failed"))
    assert result["findings"] == []
    run = headless.run_deliverables(options)
    run.mkdir(parents=True)
    (run / "findings_index.json").write_text(json.dumps(_index(_entry("VG-001"))), encoding="utf-8")
    result = headless.build_result(options, headless.RunState(status="completed"))
    assert [finding["id"] for finding in result["findings"]] == ["VG-001"]


def test_usage_sums_agent_metrics() -> None:
    usage = headless.usage_from({"completed_agents": ["a", "b"], "agent_metrics": {
        "a": {"num_turns": 2, "input_tokens": 10, "output_tokens": 3, "cost_usd": 0.5},
        "b": {"num_turns": True, "input_tokens": -1, "cost_usd": None},
    }})
    assert usage == {"agent_runs": 2, "turns": 2, "input_tokens": 10, "output_tokens": 3,
                     "reported_cost_usd": 0.5}


def test_progress_document_keeps_only_identifiers_and_counters() -> None:
    document = headless.progress_document({"current_phase": "investigate", "current_agent": "Investigator 1",
                                           "error": "provider text", "elapsed_ms": 5})
    assert document["phase"] == "investigate"
    assert document["agent"] is None
    assert "error" not in json.dumps(document)


class TestOptions:
    def test_rejects_nested_output(self, tmp_path: Path) -> None:
        with pytest.raises(headless.UsageError):
            headless.parse_options(["--source", str(tmp_path), "--output", str(tmp_path / "out")])

    def test_rejects_past_deadline_and_bad_config(self, tmp_path: Path) -> None:
        source = tmp_path / "src"
        source.mkdir()
        common = ["--source", str(source), "--output", str(tmp_path / "out"), "--temporal-cli", "/bin/true"]
        with pytest.raises(headless.UsageError):
            headless.parse_options(common + ["--deadline", str(time.time() + 10)])
        with pytest.raises(headless.UsageError):
            headless.parse_options(common + ["--pipeline-config", "[1]"])
        with pytest.raises(headless.UsageError):
            headless.parse_options(common + ["--run-id", "../x"])
        with pytest.raises(headless.UsageError):
            headless.parse_options(common + ["--model-socket", str(source)])

    def test_cli_exits_2_on_invalid_invocation(self, tmp_path: Path) -> None:
        completed = subprocess.run(
            [sys.executable, "-m", "src.headless", "--source", str(tmp_path / "missing"),
             "--output", str(tmp_path / "out")], cwd=ROOT, capture_output=True, text=True, timeout=60)
        assert completed.returncode == 2
        assert "--source must be a directory" in completed.stderr


def test_socket_forwarder_carries_bytes_both_ways() -> None:
    async def scenario(socket_path: Path) -> bytes:
        async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            data = await reader.read(100)
            writer.write(b"echo:" + data)
            await writer.drain()
            writer.close()

        server = await asyncio.start_unix_server(echo, path=str(socket_path))
        forwarder = headless.SocketForwarder(socket_path)
        port = await forwarder.start()
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(b"ping")
            await writer.drain()
            reply = await asyncio.wait_for(reader.read(100), timeout=5)
            writer.close()
            return reply
        finally:
            await forwarder.close()
            server.close()
            await server.wait_closed()

    # AF_UNIX paths are short; pytest's tmp_path can exceed the limit.
    with tempfile.TemporaryDirectory(dir="/tmp") as directory:
        assert asyncio.run(scenario(Path(directory) / "m.sock")) == b"echo:ping"


# ---------------------------------------------------------------------------
# Real workflow on a local Temporal dev server (subprocess)
# ---------------------------------------------------------------------------


def _temporal_cli() -> str:
    path = os.environ.get("VIGILO_TEMPORAL_CLI") or shutil.which("temporal")
    if not path:
        pytest.skip("needs the Temporal CLI (VIGILO_TEMPORAL_CLI or temporal on PATH)")
    return path


def _run_fixture(tmp_path: Path, mode: str, *extra: str) -> tuple[int, dict, str]:
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_text("def search(db, q):\n    return db.execute(\n        f'SELECT * FROM t WHERE x={q}')\n",
                                   encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_codex = bin_dir / "codex"  # preflight runs the CLI once; nothing else calls it here
    fake_codex.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_codex.chmod(0o755)
    output = tmp_path / "out"
    env = {
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}", "HOME": str(tmp_path),
        "HEADLESS_FAKE": mode, "VIGILO_EXECUTOR": "codex", "PYTHONDONTWRITEBYTECODE": "1",
        "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }
    completed = subprocess.run(
        [sys.executable, str(FIXTURE), "--source", str(source), "--output", str(output),
         "--temporal-cli", _temporal_cli(), "--run-id", f"test-{mode}", *extra],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=300)
    result_path = output / headless.RESULT_FILE
    result = json.loads(result_path.read_text(encoding="utf-8")) if result_path.exists() else {}
    if result_path.exists():
        assert result_path.stat().st_mode & 0o077 == 0
    return completed.returncode, result, completed.stderr


def test_workflow_completes_with_reviewed_findings(tmp_path: Path) -> None:
    code, result, stderr = _run_fixture(tmp_path, "complete")
    assert code == 0, stderr[-3000:]
    assert result["schema"] == headless.RESULT_SCHEMA
    assert result["status"] == "completed" and result["reviewed"] is True
    assert [f["id"] for f in result["findings"]] == ["VG-001"]
    top = result["findings"][0]
    assert top["severity"] == "critical" and top["severity_original"] == "high"
    assert top["status_label"] == "Confirmed (harness)"
    assert top["file"] == "app.py" and top["line"] == 3 and top["cwe"] == "CWE-89"
    assert top["duplicates"] == ["VG-002"]
    assert "harness returned every row" in top["evidence"]
    assert top["harness"] == {"name": "VG-001_harness.py", "language": "py",
                              "code": "print('VIGILO_RESULT: VULNERABLE')\n", "truncated": False}
    assert {(e["id"], e["reason"]) for e in result["excluded"]} == {
        ("VG-002", "duplicate"), ("VG-003", "suppressed_by_verdict")}
    assert result["coverage"]["leads_total"] == 1
    assert result["usage"]["agent_runs"] >= 5 and result["usage"]["input_tokens"] >= 500
    # The source is only read: the working copy holds the run's files.
    assert sorted(p.name for p in (tmp_path / "source").iterdir()) == ["app.py"]


def test_deadline_stops_the_run_and_reports_the_ledger(tmp_path: Path) -> None:
    started = time.time()
    code, result, stderr = _run_fixture(tmp_path, "hang", "--deadline", str(time.time() + 40),
                                        "--stop-margin", "15")
    assert code == 0, stderr[-3000:]
    assert time.time() - started < 120
    assert result["status"] == "partial" and result["reason"] == "time_limit"
    assert result["reviewed"] is False
    assert {f["id"] for f in result["findings"]} == {"VG-001", "VG-002", "VG-003"}
    assert "did not run" in result["summary"]


def test_non_retryable_agent_failure_is_reported(tmp_path: Path) -> None:
    code, result, stderr = _run_fixture(tmp_path, "refuse")
    assert code == 1, stderr[-3000:]
    assert result["status"] == "failed" and result["reason"] == "workflow_failed"
    assert result["error"]["type"] == "ModelRefusalError"
    assert result["findings"] == []


def test_socket_availability_is_checked(tmp_path: Path) -> None:
    sock = socket.socket(socket.AF_UNIX)
    with tempfile.TemporaryDirectory(dir="/tmp") as directory:
        path = Path(directory) / "s.sock"
        sock.bind(str(path))
        try:
            source = tmp_path / "s"
            source.mkdir()
            options = headless.parse_options(["--source", str(source), "--output", str(tmp_path / "o"),
                                              "--temporal-cli", "/bin/true", "--model-socket", str(path)])
            assert options.model_socket == path
        finally:
            sock.close()
