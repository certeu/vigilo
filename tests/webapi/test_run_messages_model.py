"""Run chat storage: the run_messages table and its schemas."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

import pytest
import sqlalchemy as sa
from pydantic import ValidationError


def test_migration_creates_run_messages(tmp_path) -> None:
    from alembic import command
    from scripts.run_migrations import build_config

    url = f"sqlite:///{tmp_path}/mig.db"
    command.upgrade(build_config(url), "head")
    insp = sa.inspect(sa.create_engine(url))
    assert "run_messages" in insp.get_table_names()
    cols = {c["name"] for c in insp.get_columns("run_messages")}
    assert {
        "id", "run_id", "text", "created_by", "created_by_name", "created_at", "status",
        "reply", "replied_at", "reply_model", "error", "direction", "direction_state",
        "direction_note",
    } <= cols
    assert any(ix["column_names"] == ["run_id", "created_at"] for ix in insp.get_indexes("run_messages"))


def test_run_message_create_limits() -> None:
    from src.webapi.schemas import RunMessageCreate

    assert RunMessageCreate(text=" hi ").text == "hi"
    with pytest.raises(ValidationError):
        RunMessageCreate(text="")
    with pytest.raises(ValidationError):
        RunMessageCreate(text="   ")
    with pytest.raises(ValidationError):
        RunMessageCreate(text="x" * 2001)
    with pytest.raises(ValidationError):
        RunMessageCreate(text="hi", extra="nope")


def test_run_message_read_round_trip() -> None:
    from src.webapi.models import RunMessage
    from src.webapi.schemas import DirectionProgress, RunMessageRead

    m = RunMessage(
        id=uuid.uuid4(), run_id=uuid.uuid4(), text="test the reset flow",
        created_by=uuid.uuid4(), created_by_name="a@example.com",
        created_at=datetime.now(timezone.utc), status="replied", reply="On it.",
        direction={"id": "OP-1", "kind": "investigate", "title": "Reset flow"},
        direction_state="sent",
    )
    read = RunMessageRead.from_model(m, DirectionProgress(state="received", lead_id="L-004"))
    assert read.direction == {"id": "OP-1", "kind": "investigate", "title": "Reset flow"}
    assert read.progress is not None and read.progress.state == "received"
    assert read.progress.lead_id == "L-004"
    assert RunMessageRead.from_model(m, None).progress is None
