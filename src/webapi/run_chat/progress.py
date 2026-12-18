"""A direction's live progress, from the run's ``operator.*`` events.

The workflow's operator lane logs every step of a direction in ``events.jsonl``
(see src/temporal/whitebox_workflow.py, "Operator lane"); the chat never stores
that progress itself, so the event log stays the one source of truth.
"""
from __future__ import annotations

from typing import Any

from src.webapi.models import RUN_TERMINAL
from src.webapi.run_chat.context import read_events
from src.webapi.schemas import DirectionProgress

_STATE_BY_KIND = {
    "operator.received": "received",
    "operator.started": "investigating",
    "operator.finished": "done",
    "operator.failed": "failed",
    "operator.rejected": "rejected",
    "operator.guidance": "guidance",
}
NEVER_PICKED_UP = "the run finished before the engine picked this up"


def _from_events(events: list[dict]) -> dict[str, DirectionProgress]:
    out: dict[str, DirectionProgress] = {}
    for e in events:
        state = _STATE_BY_KIND.get(str(e.get("kind")))
        data = e.get("data") if isinstance(e.get("data"), dict) else {}
        did = str(data.get("direction_id") or "")
        if not state or not did:
            continue
        prev = out.get(did)
        out[did] = DirectionProgress(
            state=state,
            lead_id=data.get("lead_id") or (prev.lead_id if prev else None),
            actor=data.get("actor") or (prev.actor if prev else None),
            outcome=data.get("outcome"),
            finding_ids=[str(f) for f in data.get("finding_ids") or []],
            note=(str(e.get("msg") or "")[:300] if state in ("failed", "rejected") else None),
        )
    return out


def direction_progress(run: Any, messages: list[Any]) -> dict[str, DirectionProgress]:
    """Progress per message id (only messages that carry a direction)."""
    with_dir = [m for m in messages if m.direction]
    if not with_dir:
        return {}
    by_direction = _from_events(read_events(run, frozenset(_STATE_BY_KIND)))
    out: dict[str, DirectionProgress] = {}
    for m in with_dir:
        did = str((m.direction or {}).get("id") or "")
        if m.direction_state == "not_applied":
            out[str(m.id)] = DirectionProgress(state="not_applied", note=m.direction_note)
        elif did in by_direction:
            out[str(m.id)] = by_direction[did]
        elif run.status in RUN_TERMINAL:
            out[str(m.id)] = DirectionProgress(state="not_applied", note=NEVER_PICKED_UP)
        else:
            out[str(m.id)] = DirectionProgress(state="sent")
    return out
