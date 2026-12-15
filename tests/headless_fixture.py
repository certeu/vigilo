"""Run ``src.headless`` with a deterministic ``run_agent`` (no agent CLI, no model).

Used by tests/test_headless.py in a subprocess, because some grey-box test modules
replace ``temporalio`` in ``sys.modules`` at import time. Every other activity is the
real one, so the ledger, findings index, evidence rendering and report assembly run as
in production. ``HEADLESS_FAKE`` selects the scenario:

* ``complete``: planner → investigator → prover → reviewer → reporter, with a critique
  that adjusts a severity, collapses a duplicate and leaves a refuted finding out.
* ``hang``: the investigator records a finding, then works until it is cancelled.
* ``refuse``: the surveyor fails with a non-retryable ModelRefusalError.

    python tests/headless_fixture.py <src.headless arguments>
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from temporalio import activity  # noqa: E402
from temporalio.exceptions import ApplicationError  # noqa: E402

from src import headless  # noqa: E402
from src.pipeline.ledger import Ledger  # noqa: E402
from src.pipeline.stages import base_actor  # noqa: E402
from src.temporal.activities import ActivityInput  # noqa: E402
from src.temporal.worker import ALL_ACTIVITIES  # noqa: E402

MODE = os.environ.get("HEADLESS_FAKE", "complete")


def _finding(title: str, path: str, line: int, severity: str, category: str) -> dict:
    return {
        "title": title, "description": f"{title} in {path}.", "severity": severity, "confidence": "high",
        "category": category, "cwe": "CWE-89" if category == "injection" else "CWE-22",
        "location": {"file": path, "line": line}, "entry_point": "GET /search",
        "attack_path": ["request parameter", "query string concatenation"],
    }


@activity.defn(name="run_agent")
async def run_agent(agent_name: str, input: ActivityInput) -> dict:
    actor = base_actor(agent_name)
    deliverables = Path(input.repo_path) / "deliverables"
    ledger = Ledger(deliverables)
    if MODE == "refuse" and actor == "surveyor":
        raise ApplicationError("model refused", type="ModelRefusalError", non_retryable=True)
    if actor == "planner":
        ledger.record("lead", {"title": "Search query construction", "hypothesis": "SQL built from input",
                               "files": ["app.py"], "priority": 1}, actor=agent_name)
    elif actor == "investigator":
        recorded = ledger.record_many("finding", [
            _finding("SQL injection in search", "app.py", 3, "high", "injection"),
            _finding("SQL injection in export", "export.py", 8, "medium", "injection") | {"distinct_from": ["item 1"]},
            _finding("Path traversal in download", "files.py", 12, "medium", "file-handling"),
        ], actor=agent_name)
        ledger.save_evidence(recorded[0]["id"], "## Evidence\nThe harness returned every row.\n")
        ledger.record("lead-done", {"lead_id": "L-001", "outcome": "finding",
                                    "finding_ids": [r["id"] for r in recorded]}, actor=agent_name)
        if MODE == "hang":
            while True:  # cancelled at the deadline through the heartbeat
                activity.heartbeat("working")
                await asyncio.sleep(0.5)
    elif actor == "prover":
        (deliverables / "harnesses").mkdir(exist_ok=True)
        (deliverables / "harnesses" / "VG-001_harness.py").write_text(
            "print('VIGILO_RESULT: VULNERABLE')\n", encoding="utf-8")
        ledger.record("verdict", {"finding_id": "VG-001", "verdict": "confirmed", "summary": "Harness confirmed.",
                                  "harness_path": "deliverables/harnesses/VG-001_harness.py"}, actor=agent_name)
        ledger.record("verdict", {"finding_id": "VG-003", "verdict": "refuted",
                                  "summary": "The path is normalised."}, actor=agent_name)
    elif actor == "reviewer":
        (deliverables / "findings_critique.json").write_text(json.dumps({"version": 1, "annotations": {
            "VG-001": {"severity_adjusted": "critical", "include_in_report": True, "group_id": "sqli",
                       "confidence": "confirmed", "rationale": "Reachable without authentication."},
            "VG-002": {"severity_adjusted": "medium", "include_in_report": True, "group_id": "sqli"},
            "VG-003": {"severity_adjusted": "low", "include_in_report": False},
        }}), encoding="utf-8")
    elif actor == "reporter":
        (deliverables / "comprehensive_security_assessment_report.md").write_text("# Report\n", encoding="utf-8")
    return {"duration_ms": 5, "num_turns": 2, "input_tokens": 100, "output_tokens": 10, "cost_usd": 0.01}


ACTIVITIES = [run_agent if getattr(a, "__name__", "") == "run_agent" else a for a in ALL_ACTIVITIES]


def main() -> int:
    try:
        options = headless.parse_options(sys.argv[1:])
        result = asyncio.run(headless.run(options, activities=ACTIVITIES))
    except headless.UsageError as exc:
        print(exc, file=sys.stderr)
        return 2
    return 1 if result["status"] == "failed" else 0


if __name__ == "__main__":
    sys.exit(main())
