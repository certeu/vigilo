"""A direction's live progress, from the run's ``operator.*`` events.

The workflow's operator lane logs every step of a direction in ``events.jsonl``
(see src/temporal/whitebox_workflow.py, "Operator lane"); the chat never stores
that progress itself, so the event log stays the one source of truth.
"""
from __future__ import annotations

import re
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
RUN_ENDED = "the run ended before this investigation finished"
_IN_FLIGHT = frozenset({"received", "investigating"})


# events.jsonl is agent-writable: only events the engine logs (actor "operator") count,
# and every field must have its expected shape — a malformed or forged event is
# skipped, never allowed to break the chat. (An agent that can write events can also
# write the findings and the report; this only keeps the chat working and tidy.)
_LEAD = re.compile(r"L-\d{1,6}")
_FINDING = re.compile(r"VG-\d{1,6}")
_ACTOR = re.compile(r"[a-z][a-z_]{0,30}(-\d{1,4})?")
_OUTCOME = re.compile(r"[a-z][a-z_]{0,31}")
MAX_FINDING_IDS = 50


def _match(value: Any, pattern: re.Pattern) -> str | None:
    return value if isinstance(value, str) and pattern.fullmatch(value) else None


def _from_events(events: list[dict]) -> dict[str, DirectionProgress]:
    out: dict[str, DirectionProgress] = {}
    for e in events:
        state = _STATE_BY_KIND.get(str(e.get("kind")))
        data = e.get("data") if isinstance(e.get("data"), dict) else {}
        did = data.get("direction_id")
        if not state or not isinstance(did, str) or not did or e.get("actor") != "operator":
            continue
        raw_ids = data.get("finding_ids")
        finding_ids = [f for f in raw_ids if _match(f, _FINDING)][:MAX_FINDING_IDS] \
            if isinstance(raw_ids, list) else []
        prev = out.get(did)
        out[did] = DirectionProgress(
            state=state,
            lead_id=_match(data.get("lead_id"), _LEAD) or (prev.lead_id if prev else None),
            actor=_match(data.get("actor"), _ACTOR) or (prev.actor if prev else None),
            outcome=_match(data.get("outcome"), _OUTCOME),
            finding_ids=finding_ids,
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
            p = by_direction[did]
            if run.status in RUN_TERMINAL and p.state in _IN_FLIGHT:
                # Cancelled or failed mid-investigation: no further event will come.
                p = p.model_copy(update={"state": "failed", "note": RUN_ENDED})
            out[str(m.id)] = p
        elif run.status in RUN_TERMINAL:
            out[str(m.id)] = DirectionProgress(state="not_applied", note=NEVER_PICKED_UP)
        else:
            out[str(m.id)] = DirectionProgress(state="sent")
    return out
