"""ExecutionEngine.send_direction: how a chat direction reaches a run."""
from __future__ import annotations

import json
import uuid
from pathlib import Path

import pytest

from src.webapi.engine.base import DirectionUnsupported
from src.webapi.models import Run

DIRECTION = {"id": "OP-1", "kind": "investigate", "title": "Reset flow", "hypothesis": "",
             "files": [], "entry_points": [], "guidance": "test the reset flow"}


def _run(tmp_path: Path, workflow_id: str | None = "web-abc") -> Run:
    return Run(id=uuid.uuid4(), job_id=uuid.uuid4(), session_id="web-abc", workflow_id=workflow_id,
               data_dir=str(tmp_path), status="running")


async def test_fake_engine_records_and_writes_received_event(tmp_path: Path) -> None:
    from src.webapi.engine.fake import FakeEngine

    eng = FakeEngine()
    run = _run(tmp_path)
    await eng.send_direction(run, DIRECTION)
    assert eng.directions == [(str(run.id), DIRECTION)]
    events = tmp_path / "repo" / ".vigilo" / "web-abc" / "events.jsonl"
    rows = [json.loads(x) for x in events.read_text().splitlines()]
    assert rows[-1]["kind"] == "operator.received"
    assert rows[-1]["data"]["direction_id"] == "OP-1"


async def test_mock_engine_does_not_support_directions(tmp_path: Path) -> None:
    from src.webapi.engine.mock import MockEngine

    with pytest.raises(DirectionUnsupported):
        await MockEngine().send_direction(_run(tmp_path), DIRECTION)


class _Handle:
    def __init__(self, sink: list) -> None:
        self.sink = sink

    async def signal(self, name: str, arg: object) -> None:
        self.sink.append((name, arg))


class _Client:
    def __init__(self) -> None:
        self.signals: list = []
        self.ids: list[str] = []

    def get_workflow_handle(self, wid: str) -> _Handle:
        self.ids.append(wid)
        return _Handle(self.signals)


async def test_temporal_engine_signals_workflow(tmp_path: Path, monkeypatch) -> None:
    from src.webapi.engine.temporal import TemporalEngine

    client = _Client()
    eng = TemporalEngine()

    async def _fake_client() -> _Client:
        return client
    monkeypatch.setattr(eng, "_client", _fake_client)
    await eng.send_direction(_run(tmp_path), DIRECTION)
    assert client.ids == ["web-abc"]
    assert client.signals == [("operator_direction", DIRECTION)]


async def test_temporal_engine_needs_workflow_id(tmp_path: Path) -> None:
    from src.webapi.engine.temporal import TemporalEngine

    with pytest.raises(DirectionUnsupported):
        await TemporalEngine().send_direction(_run(tmp_path, workflow_id=None), DIRECTION)


async def test_docker_engine_signals_workflow(tmp_path: Path, monkeypatch) -> None:
    import src.webapi.engine.docker_temporal as dt

    client = _Client()

    async def _connect() -> _Client:
        return client
    monkeypatch.setattr(dt, "_temporal_client", _connect)
    await dt.DockerTemporalEngine().send_direction(_run(tmp_path), DIRECTION)
    assert client.signals == [("operator_direction", DIRECTION)]


async def test_fake_engine_logs_guidance_for_guide_directions(tmp_path: Path) -> None:
    from src.webapi.engine.fake import FakeEngine

    await FakeEngine().send_direction(_run(tmp_path), {**DIRECTION, "id": "OP-2", "kind": "guide"})
    events = tmp_path / "repo" / ".vigilo" / "web-abc" / "events.jsonl"
    last = json.loads(events.read_text().splitlines()[-1])
    assert last["kind"] == "operator.guidance"
    assert "lead_id" not in last["data"]
