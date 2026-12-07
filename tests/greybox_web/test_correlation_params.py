"""A malformed ``finding.*`` request from the model is a rejected decision, not a
crash that drops the whole planning cycle."""
import pytest

from src.greybox_web import correlation


def test_missing_fields_are_a_correlation_error():
    with pytest.raises(correlation.CorrelationError, match="missing rationale"):
        correlation._checked_params(correlation.correlate_findings,
                                    {"finding_ids": ["x"], "evidence_refs": [],
                                     "idempotency_key": "k"})


def test_extra_fields_are_dropped():
    out = correlation._checked_params(
        correlation.correlate_findings,
        {"finding_ids": ["x"], "rationale": "r", "evidence_refs": ["finding:x"],
         "idempotency_key": "k", "note": "ignored"})
    assert "note" not in out and out["rationale"] == "r"


@pytest.mark.asyncio
async def test_apply_agent_action_rejects_instead_of_crashing():
    with pytest.raises(correlation.CorrelationError):
        await correlation.apply_agent_action(None, None, "finding.correlate",
                                             {"finding_ids": ["x"]})
