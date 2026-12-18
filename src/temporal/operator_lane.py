"""Analyst ("operator") directions for the white-box engine — pure helpers.

The run chat (``src/webapi/run_chat``) turns an analyst's request into a
*direction* and signals it to ``WhiteboxEngineWorkflow`` (signal
``operator_direction``). Two kinds:

``investigate``
    New work. The workflow records it as a priority-1 ledger lead
    (``source: "operator"``) and starts a dedicated investigator at once,
    whatever stage the run is in; barriers before review and report fold the
    result in.
``guide``
    A standing note ("the admin panel is out of scope"). Every agent started
    afterwards gets it in an ``OPERATOR GUIDANCE`` block appended to its
    ``extra_context`` (after the ``LEADS:``/``FINDINGS:`` assignment line, so
    ``batching.parse_assignment`` is unaffected).

Stdlib-only and deterministic, so the workflow sandbox can import it.
"""
from __future__ import annotations

from dataclasses import dataclass

SIGNAL_NAME = "operator_direction"
KINDS = ("investigate", "guide")

MAX_TITLE = 200
MAX_HYPOTHESIS = 2000
MAX_GUIDANCE = 1000
MAX_LIST = 20
MAX_ITEM = 300

GUIDANCE_HEADER = (
    "OPERATOR GUIDANCE (from the human analyst running this assessment; follow it "
    "unless it conflicts with the rules of engagement):"
)
REQUEST_PREFIX = "OPERATOR REQUEST: "


@dataclass(frozen=True)
class Direction:
    """One validated analyst direction."""

    id: str
    kind: str
    title: str
    hypothesis: str
    files: tuple[str, ...]
    entry_points: tuple[str, ...]
    guidance: str

    def payload(self) -> dict:
        """The plain-dict form activities receive."""
        return {
            "id": self.id, "kind": self.kind, "title": self.title,
            "hypothesis": self.hypothesis, "files": list(self.files),
            "entry_points": list(self.entry_points), "guidance": self.guidance,
        }

    @property
    def request(self) -> str:
        """What the analyst asked for, in their words when we have them."""
        return self.guidance or self.hypothesis or self.title


def _text(value: object, cap: int) -> str:
    return " ".join(str(value or "").split())[:cap] if value is not None else ""


def _items(value: object) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        return ()
    out = [_text(v, MAX_ITEM) for v in value]
    return tuple(v for v in out if v)[:MAX_LIST]


def parse_direction(payload: object) -> Direction | None:
    """Validate a signal payload; None when it is unusable."""
    if not isinstance(payload, dict):
        return None
    did = _text(payload.get("id"), 32)
    kind = _text(payload.get("kind"), 16).lower()
    if not did or kind not in KINDS:
        return None
    d = Direction(
        id=did,
        kind=kind,
        title=_text(payload.get("title"), MAX_TITLE),
        hypothesis=_text(payload.get("hypothesis"), MAX_HYPOTHESIS),
        files=_items(payload.get("files")),
        entry_points=_items(payload.get("entry_points")),
        guidance=_text(payload.get("guidance"), MAX_GUIDANCE),
    )
    if not d.request:
        return None
    return d


def _guidance_block(notes: list[str]) -> str:
    return GUIDANCE_HEADER + "".join(f"\n- {n}" for n in notes)


def with_guidance(extra_context: str | None, notes: list[str]) -> str | None:
    """``extra_context`` with the standing guidance notes appended (unchanged
    when there are none)."""
    if not notes:
        return extra_context
    if not extra_context:
        return _guidance_block(notes)
    return f"{extra_context}\n\n{_guidance_block(notes)}"


def operator_context(lead_id: str, d: Direction, notes: list[str]) -> str:
    """The assignment of an investigator started for an operator lead."""
    base = f"LEADS: {lead_id}\n{REQUEST_PREFIX}{d.request}"
    return with_guidance(base, notes) or base
