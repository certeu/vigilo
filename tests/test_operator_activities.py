"""Operator (analyst) directions: ledger lead, events and outcome activities."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

from src.audit.events import RunEvent
from src.pipeline.ledger import Ledger
from src.temporal.activities import (
    ActivityInput,
    log_operator_event,
    read_operator_outcome,
    record_operator_lead,
)
from src.webapi.logs import entry_for


def _ai(repo: Path) -> ActivityInput:
    return ActivityInput(repo_path=str(repo), workflow_id="wf-1", session_id="web-abc")


DIRECTION = {
    "id": "OP-1", "kind": "investigate", "title": "Password reset flow",
    "hypothesis": "Reset tokens may be guessable or reusable.",
    "files": ["app/auth/reset.py"], "entry_points": ["POST /reset"],
    "guidance": "please test the password reset flow",
}


def test_record_operator_lead_assigns_priority_1_and_source(tmp_path: Path) -> None:
    ledger = Ledger.for_repo(tmp_path)
    ledger.record("lead", {"title": "SQLi in search", "hypothesis": "order by", "priority": 3})

    out = asyncio.run(record_operator_lead(_ai(tmp_path), DIRECTION))

    assert out == {"lead_id": "L-002"}
    lead = ledger.leads()["L-002"]
    assert lead["priority"] == 1
    assert lead["source"] == "operator"
    assert lead["operator_direction"] == "OP-1"
    assert lead["recorded_by"] == "operator"
    assert lead["title"] == "Password reset flow"
    assert lead["files"] == ["app/auth/reset.py"]


def test_record_operator_lead_bypasses_duplicate_guard(tmp_path: Path) -> None:
    ledger = Ledger.for_repo(tmp_path)
    ledger.record("lead", {
        "title": "Password reset", "hypothesis": "reset token reuse",
        "files": ["app/auth/reset.py"], "entry_points": ["POST /reset"],
    })

    out = asyncio.run(record_operator_lead(_ai(tmp_path), DIRECTION))

    assert out["lead_id"] == "L-002"
    assert ledger.leads()["L-002"]["distinct_from"] == ["L-001"]


def test_record_operator_lead_uses_guidance_when_no_hypothesis(tmp_path: Path) -> None:
    d = {**DIRECTION, "hypothesis": "", "files": [], "entry_points": []}
    out = asyncio.run(record_operator_lead(_ai(tmp_path), d))
    lead = Ledger.for_repo(tmp_path).leads()[out["lead_id"]]
    assert lead["hypothesis"] == "please test the password reset flow"


def test_log_operator_event_writes_jsonl(tmp_path: Path) -> None:
    asyncio.run(log_operator_event(
        _ai(tmp_path), "operator.received", "OP-1", "investigating L-002", {"lead_id": "L-002"},
    ))
    events = tmp_path / ".vigilo" / "web-abc" / "events.jsonl"
    rows = [json.loads(x) for x in events.read_text().splitlines()]
    op = [r for r in rows if r["kind"] == "operator.received"]
    assert len(op) == 1
    assert op[0]["actor"] == "operator"
    assert op[0]["data"] == {"direction_id": "OP-1", "lead_id": "L-002"}
    assert op[0]["msg"] == "investigating L-002"


def test_log_operator_event_keeps_agent_actor_in_data(tmp_path: Path) -> None:
    asyncio.run(log_operator_event(
        _ai(tmp_path), "operator.started", "OP-1", "investigator-7 is investigating L-002",
        {"lead_id": "L-002", "actor": "investigator-7"},
    ))
    rows = [json.loads(x) for x in (tmp_path / ".vigilo" / "web-abc" / "events.jsonl").read_text().splitlines()]
    ev = [r for r in rows if r["kind"] == "operator.started"][0]
    assert ev["actor"] == "operator"
    assert ev["data"]["actor"] == "investigator-7"


def test_entry_for_includes_operator_data() -> None:
    ev = RunEvent(kind="operator.finished", msg="done", actor="operator",
                  data={"direction_id": "OP-1", "outcome": "finding", "finding_ids": ["VG-003"]})
    entry = entry_for(ev)
    assert entry["data"]["direction_id"] == "OP-1"
    assert entry["data"]["finding_ids"] == ["VG-003"]


def test_entry_for_keeps_other_data_out() -> None:
    ev = RunEvent(kind="agent.finished", msg="done", actor="surveyor", data={"cost_usd": 1})
    assert "data" not in entry_for(ev)


def test_read_operator_outcome(tmp_path: Path) -> None:
    ledger = Ledger.for_repo(tmp_path)
    ledger.record("lead", {"title": "x", "hypothesis": "y"})
    f1 = ledger.record("finding", {
        "title": "Token reuse", "description": "d", "severity": "high", "confidence": "high",
        "category": "authentication", "location": {"file": "a.py", "line": 3}, "lead_id": "L-001",
    })
    ledger.record("lead-done", {"lead_id": "L-001", "outcome": "finding", "finding_ids": [f1["id"]]})

    out = asyncio.run(read_operator_outcome(_ai(tmp_path), "L-001"))
    assert out == {"outcome": "finding", "finding_ids": [f1["id"]], "unproven": [f1["id"]]}

    open_out = asyncio.run(read_operator_outcome(_ai(tmp_path), "L-999"))
    assert open_out == {"outcome": None, "finding_ids": [], "unproven": []}
