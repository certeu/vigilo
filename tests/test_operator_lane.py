"""Pure helpers of the white-box operator lane."""
from __future__ import annotations

from src.temporal.batching import LEADS_PREFIX, parse_assignment
from src.temporal.operator_lane import (
    GUIDANCE_HEADER,
    Direction,
    operator_context,
    parse_direction,
    with_guidance,
)

PAYLOAD = {
    "id": "OP-2", "kind": "investigate", "title": "  Password reset  ",
    "hypothesis": "tokens reusable", "files": ["a.py", 3, ""], "entry_points": ["POST /reset"],
    "guidance": "please test the password reset flow",
}


def test_parse_direction_normalises() -> None:
    d = parse_direction(PAYLOAD)
    assert d == Direction(
        id="OP-2", kind="investigate", title="Password reset", hypothesis="tokens reusable",
        files=("a.py", "3"), entry_points=("POST /reset",),
        guidance="please test the password reset flow",
    )


def test_parse_direction_rejects_bad_payloads() -> None:
    assert parse_direction(None) is None
    assert parse_direction("OP-1") is None
    assert parse_direction({**PAYLOAD, "id": ""}) is None
    assert parse_direction({**PAYLOAD, "kind": "delete-everything"}) is None
    assert parse_direction({**PAYLOAD, "guidance": "", "title": "", "hypothesis": ""}) is None


def test_parse_direction_caps_sizes() -> None:
    d = parse_direction({
        **PAYLOAD, "title": "t" * 500, "hypothesis": "h" * 5000, "guidance": "g" * 5000,
        "files": [f"f{i}" * 200 for i in range(40)],
    })
    assert d is not None
    assert len(d.title) == 200
    assert len(d.hypothesis) == 2000
    assert len(d.guidance) == 1000
    assert len(d.files) == 20
    assert all(len(f) <= 300 for f in d.files)


def test_with_guidance_passthrough_without_notes() -> None:
    assert with_guidance("LEADS: L-001", []) == "LEADS: L-001"
    assert with_guidance(None, []) is None


def test_with_guidance_appends_block_after_assignment() -> None:
    out = with_guidance("LEADS: L-001,L-002", ["ignore the admin panel", "focus on uploads"])
    assert out == (
        "LEADS: L-001,L-002\n\n" + GUIDANCE_HEADER
        + "\n- ignore the admin panel\n- focus on uploads"
    )
    assert parse_assignment(out, LEADS_PREFIX) == ["L-001", "L-002"]
    assert with_guidance("", ["x"]) == GUIDANCE_HEADER + "\n- x"


def test_operator_context_keeps_assignment_parseable() -> None:
    d = parse_direction(PAYLOAD)
    assert d is not None
    ctx = operator_context("L-007", d, ["ignore the admin panel"])
    assert parse_assignment(ctx, LEADS_PREFIX) == ["L-007"]
    assert "OPERATOR REQUEST: please test the password reset flow" in ctx
    assert ctx.endswith("- ignore the admin panel")


def test_operator_context_falls_back_to_hypothesis() -> None:
    d = parse_direction({**PAYLOAD, "guidance": ""})
    assert d is not None
    assert "OPERATOR REQUEST: tokens reusable" in operator_context("L-001", d, [])
