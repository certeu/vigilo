"""WhiteboxEngineWorkflow: analyst directions (the operator lane).

Mocked activities over a small in-memory ledger, on the Temporal time-skipping
test server (see tests/test_whitebox_engine.py for the base harness). A
direction is signalled when a chosen agent starts, so each test pins the stage
the analyst spoke in.
"""
from __future__ import annotations

import asyncio
from typing import Any

import pytest
import temporalio.testing
from temporalio import activity
from temporalio.client import WorkflowFailureError
from temporalio.worker import Worker

from src.temporal.activities import ActivityInput
from src.temporal.batching import FINDINGS_PREFIX, LEADS_PREFIX, parse_assignment
from src.temporal.operator_lane import GUIDANCE_HEADER, REQUEST_PREFIX, SIGNAL_NAME
from src.temporal.patch_workflow import PatchWorkflow
from src.temporal.whitebox_workflow import WhiteboxEngineWorkflow
from tests.test_whitebox_engine import _real_temporal_modules  # noqa: F401  (autouse fixture)


def _direction(did: str, kind: str = "investigate", text: str = "please test the password reset flow") -> dict:
    return {"id": did, "kind": kind, "title": text[:40], "hypothesis": "", "files": [],
            "entry_points": [], "guidance": text}


class LedgerRun:
    """Fake activities over an in-memory ledger.

    * The planner opens ``leads``; each investigator closes the leads on its
      ``LEADS:`` line and records one finding per lead in ``finding_leads``.
    * Provers give a verdict to every finding on their ``FINDINGS:`` line.
    * ``triggers`` maps an agent name to direction payloads signalled when that
      agent starts.
    """

    def __init__(self, *, leads: list[str], finding_leads: set[str] | None = None,
                 triggers: dict[str, list[dict]] | None = None,
                 op_finds: bool = True) -> None:
        self.leads = list(leads)
        self.finding_leads = set(finding_leads or ())
        self.triggers = triggers or {}
        self.op_finds = op_finds
        self.open: dict[str, int] = {}
        self.closed: dict[str, list[str]] = {}
        self.findings: list[str] = []
        self.verdicts: set[str] = set()
        self.agents: list[tuple[str, str | None]] = []
        self.stages: list[tuple[str, str]] = []
        self.op_events: list[tuple[str, str, dict]] = []
        self.calls: list[str] = []
        self.handle: Any = None
        self.op_leads: dict[str, str] = {}

    # -- ledger model ---------------------------------------------------------

    def _close(self, lead: str) -> None:
        if lead in self.closed:
            return
        found: list[str] = []
        is_op = lead in self.op_leads.values()
        if lead in self.finding_leads or (is_op and self.op_finds):
            fid = f"VG-{len(self.findings) + 1:03d}"
            self.findings.append(fid)
            found.append(fid)
        self.closed[lead] = found
        self.open.pop(lead, None)

    def activities(self) -> list[Any]:
        run = self

        @activity.defn(name="run_agent")
        async def run_agent(agent_name: str, input: ActivityInput) -> dict:
            run.agents.append((agent_name, input.extra_context))
            for payload in run.triggers.pop(agent_name, []):
                await run.handle.signal(SIGNAL_NAME, payload)
            await asyncio.sleep(0.05)
            if agent_name == "planner":
                for i, lead in enumerate(run.leads):
                    run.open[lead] = 3 if i else 2
            for lead in parse_assignment(input.extra_context, LEADS_PREFIX):
                run._close(lead)
            for fid in parse_assignment(input.extra_context, FINDINGS_PREFIX):
                run.verdicts.add(fid)
            return {"duration_ms": 1, "cost_usd": 0.25, "num_turns": 1}

        @activity.defn(name="log_phase_transition")
        async def log_phase_transition(input: ActivityInput, phase: str, event: str,
                                       reason: str | None = None) -> None:
            run.stages.append((phase, event))

        @activity.defn(name="read_ledger_work")
        async def read_ledger_work(input: ActivityInput) -> dict:
            return {
                "open_leads": [{"id": k, "priority": p} for k, p in sorted(run.open.items())],
                "unproven_findings": [
                    {"id": f, "severity": "high"} for f in run.findings if f not in run.verdicts
                ],
                "coverage": {"leads_total": len(run.open) + len(run.closed),
                             "findings_total": len(run.findings)},
            }

        @activity.defn(name="record_operator_lead")
        async def record_operator_lead(input: ActivityInput, direction: dict) -> dict:
            lead = f"L-9{len(run.op_leads) + 1:02d}"
            run.op_leads[direction["id"]] = lead
            run.open[lead] = 1
            return {"lead_id": lead}

        @activity.defn(name="log_operator_event")
        async def log_operator_event(input: ActivityInput, kind: str, direction_id: str,
                                     msg: str, data: dict | None) -> None:
            run.op_events.append((kind, direction_id, dict(data or {})))

        @activity.defn(name="read_operator_outcome")
        async def read_operator_outcome(input: ActivityInput, lead_id: str) -> dict:
            found = run.closed.get(lead_id)
            if found is None:
                return {"outcome": None, "finding_ids": [], "unproven": []}
            return {"outcome": "finding" if found else "clean", "finding_ids": found,
                    "unproven": [f for f in found if f not in run.verdicts]}

        @activity.defn(name="log_workflow_complete")
        async def log_workflow_complete(input: ActivityInput, summary: dict) -> None:
            run.calls.append("log_workflow_complete")

        def simple(name: str, result: Any = None) -> Any:
            @activity.defn(name=name)
            async def _act(input: ActivityInput) -> Any:
                run.calls.append(name)
                return result
            return _act

        @activity.defn(name="apply_accepted_risks")
        async def apply_accepted_risks(input: ActivityInput, digest: str) -> dict:
            run.calls.append("apply_accepted_risks")
            return {}

        return [
            run_agent, log_phase_transition, read_ledger_work, record_operator_lead,
            log_operator_event, read_operator_outcome, log_workflow_complete,
            simple("preflight_validation"), simple("aggregate_findings"),
            simple("materialize_ledger_evidence", {}), simple("audit_critique", {}),
            simple("assemble_report"), simple("inject_report_metadata"),
            simple("redact_deliverables", {}),
            simple("count_remediable_findings", {"total": 0, "remediable": 0}),
            simple("load_accepted_risks", {"digest": ""}), apply_accepted_risks,
        ]

    # -- views ----------------------------------------------------------------

    def names(self) -> list[str]:
        return [a for a, _ in self.agents]

    def ctx(self, name: str) -> str | None:
        return dict(self.agents)[name]

    def kinds(self, did: str) -> list[str]:
        return [k for k, d, _ in self.op_events if d == did]


async def _run(fake: LedgerRun, *, before: list[dict] | None = None) -> tuple[Any, Any]:
    try:
        env = await temporalio.testing.WorkflowEnvironment.start_time_skipping()
    except Exception as exc:  # pragma: no cover - offline without a cached test server
        pytest.skip(f"Temporal test server unavailable: {exc}")
    async with env:
        async with Worker(env.client, task_queue="op-test",
                          workflows=[WhiteboxEngineWorkflow, PatchWorkflow],
                          activities=fake.activities()):
            handle = await env.client.start_workflow(
                WhiteboxEngineWorkflow.run,
                {"web_url": "http://target", "repo_path": "/repo", "workflow_id": "run-1",
                 "session_id": "run-1", "stages": "vuln",
                 "pipeline_config": {"leads_per_investigator": 1, "investigation_followup_rounds": 1}},
                id="wf-operator", task_queue="op-test",
            )
            fake.handle = handle
            for payload in before or []:
                await handle.signal(SIGNAL_NAME, payload)
            try:
                return await handle.result(), None
            except WorkflowFailureError as err:
                return None, err


def run(fake: LedgerRun, **kw: Any) -> Any:
    result, err = asyncio.run(_run(fake, **kw))
    assert err is None, err
    assert result["status"] == "completed"
    return result


BASE_ORDER = ["surveyor", "planner", "investigator-1", "investigator-2", "prover-1",
              "reviewer", "reporter"]


class TestOperatorLane:
    def test_no_direction_identical_sequence(self) -> None:
        fake = LedgerRun(leads=["L-001", "L-002"], finding_leads={"L-001"})
        run(fake)
        names = fake.names()
        # investigators run in parallel: their recording order varies.
        assert names[:2] + sorted(names[2:4]) + names[4:] == BASE_ORDER
        assert fake.op_events == []
        assert fake.ctx("reviewer") is None
        assert [s for s in fake.stages if s[0] == "prove"] == [("prove", "start"), ("prove", "complete")]

    def test_direction_during_investigate_spawns_investigator(self) -> None:
        fake = LedgerRun(leads=["L-001", "L-002"], finding_leads={"L-001"},
                         triggers={"investigator-1": [_direction("OP-1")]})
        run(fake)

        lead = fake.op_leads["OP-1"]
        op_agents = [a for a, c in fake.agents if c and parse_assignment(c, LEADS_PREFIX) == [lead]]
        assert len(op_agents) == 1, fake.agents
        ctx = fake.ctx(op_agents[0])
        assert REQUEST_PREFIX + "please test the password reset flow" in ctx
        assert fake.kinds("OP-1") == ["operator.received", "operator.started", "operator.finished"]
        finished = [d for k, did, d in fake.op_events if k == "operator.finished"][0]
        assert finished["outcome"] == "finding" and finished["lead_id"] == lead
        # The operator's finding was proved and the review/report ran once.
        assert all(f in fake.verdicts for f in fake.findings)
        assert fake.names().count("reviewer") == 1
        assert fake.names().count("reporter") == 1

    def test_operator_lead_not_given_to_normal_rounds(self) -> None:
        fake = LedgerRun(leads=["L-001"], triggers={"investigator-1": [_direction("OP-1")]})
        run(fake)
        lead = fake.op_leads["OP-1"]
        holders = [a for a, c in fake.agents if c and lead in parse_assignment(c, LEADS_PREFIX)]
        assert len(holders) == 1, fake.agents

    def test_direction_before_survey_waits_for_survey(self) -> None:
        fake = LedgerRun(leads=["L-001"])
        run(fake, before=[_direction("OP-1")])
        names = fake.names()
        lead = fake.op_leads["OP-1"]
        op_actor = next(a for a, c in fake.agents if c and parse_assignment(c, LEADS_PREFIX) == [lead])
        assert names.index("surveyor") < names.index(op_actor)
        assert fake.kinds("OP-1")[-1] == "operator.finished"

    def test_guide_note_reaches_later_agents(self) -> None:
        note = "the admin panel is out of scope"
        fake = LedgerRun(leads=["L-001", "L-002"], finding_leads={"L-001"},
                         triggers={"investigator-1": [_direction("OP-1", "guide", note)]})
        run(fake)
        assert fake.kinds("OP-1") == ["operator.guidance"]
        for name in ("reviewer", "reporter"):
            ctx = fake.ctx(name) or ""
            assert GUIDANCE_HEADER in ctx and f"- {note}" in ctx, name
        assert parse_assignment(fake.ctx("prover-1"), FINDINGS_PREFIX)  # assignment intact
        assert GUIDANCE_HEADER in fake.ctx("prover-1")
        assert fake.ctx("surveyor") is None  # started before the note

    def test_direction_during_review_reruns_review_before_report(self) -> None:
        fake = LedgerRun(leads=["L-001"], triggers={"reviewer": [_direction("OP-1")]})
        run(fake)
        names = fake.names()
        assert names.count("reviewer") == 2
        assert names.count("reporter") == 1
        # Every review applies the accepted risks; they are read once, after preflight.
        assert fake.calls.count("apply_accepted_risks") == 2
        assert fake.calls.count("load_accepted_risks") == 1
        lead = fake.op_leads["OP-1"]
        op_actor = next(a for a, c in fake.agents if c and parse_assignment(c, LEADS_PREFIX) == [lead])
        catch_up_prover = [a for a, c in fake.agents if a.startswith("prover-")][-1]
        assert names.index(op_actor) < names.index(catch_up_prover) < len(names) - 1 - names[::-1].index("reviewer")
        assert all(f in fake.verdicts for f in fake.findings)

    def test_direction_during_report_reruns_review_and_report(self) -> None:
        fake = LedgerRun(leads=["L-001"], triggers={"reporter": [_direction("OP-1")]})
        run(fake)
        names = fake.names()
        assert names.count("reviewer") == 2
        assert names.count("reporter") == 2
        assert names[-2:] == ["reviewer", "reporter"]
        assert fake.calls.count("apply_accepted_risks") == 2

    def test_clean_operator_outcome_does_not_rerun_report(self) -> None:
        fake = LedgerRun(leads=["L-001"], op_finds=False,
                         triggers={"reporter": [_direction("OP-1")]})
        run(fake)
        assert fake.names().count("reporter") == 1
        finished = [d for k, did, d in fake.op_events if k == "operator.finished"][0]
        assert finished["outcome"] == "clean"

    def test_extra_passes_capped(self) -> None:
        # Every report start brings a new direction: two extra passes, then the
        # third direction is rejected because the run is finishing.
        fake = LedgerRun(leads=["L-001"])
        fake.triggers = _AlwaysOnReporter()
        run(fake)
        assert fake.names().count("reporter") == 3
        rejected = [d for k, d, _ in fake.op_events if k == "operator.rejected"]
        assert rejected == ["OP-3"]

    def test_bad_payload_ignored(self) -> None:
        fake = LedgerRun(leads=["L-001"], triggers={"investigator-1": [{"id": "", "kind": "x"}]})
        run(fake)
        assert fake.op_events == []
        assert fake.names() == ["surveyor", "planner", "investigator-1", "reviewer", "reporter"]


class _AlwaysOnReporter(dict):
    """Triggers mapping that signals a new direction every time the reporter starts."""

    def __init__(self) -> None:
        super().__init__()
        self.n = 0

    def pop(self, key: str, default: Any = None) -> Any:  # type: ignore[override]
        if key != "reporter":
            return default
        self.n += 1
        return [_direction(f"OP-{self.n}")]


class TestOperatorBarriers:
    def test_finding_during_the_report_barrier_is_proven(self) -> None:
        """A direction worked while the pre-report catch-up runs still gets its finding
        proven and reviewed (the barrier's counter is read before the catch-up)."""
        fake = LedgerRun(leads=["L-001", "L-002"], finding_leads={"L-001"},
                         triggers={"reviewer": [_direction("d1")], "prover-2": [_direction("d2")]})
        run(fake)
        assert set(fake.findings) <= fake.verdicts

    def test_finding_during_the_review_barrier_is_proven(self) -> None:
        fake = LedgerRun(leads=["L-001", "L-002"], finding_leads={"L-001"},
                         triggers={"prover-1": [_direction("d1")], "prover-2": [_direction("d2")]})
        run(fake)
        assert set(fake.findings) <= fake.verdicts


async def _cancel_while_draining() -> list[str]:
    fake = LedgerRun(leads=["L-001"], finding_leads={"L-001"},
                     triggers={"prover-1": [_direction("d1")]})
    acts = fake.activities()
    orig = acts[0]
    blocked = asyncio.Event()

    @activity.defn(name="run_agent")
    async def run_agent(agent_name: str, input: ActivityInput) -> dict:
        if agent_name == "investigator-2":  # the operator investigator
            fake.agents.append((agent_name, input.extra_context))
            blocked.set()
            try:
                while True:
                    activity.heartbeat()
                    await asyncio.sleep(0.05)
            except asyncio.CancelledError:
                fake.calls.append("CANCELLED investigator-2")
                raise
        return await orig(agent_name, input)
    acts[0] = run_agent
    try:
        tenv = await temporalio.testing.WorkflowEnvironment.start_time_skipping()
    except Exception as exc:  # pragma: no cover - offline without a cached test server
        pytest.skip(f"Temporal test server unavailable: {exc}")
    async with tenv:
        async with Worker(tenv.client, task_queue="op-cancel",
                          workflows=[WhiteboxEngineWorkflow, PatchWorkflow], activities=acts):
            h = await tenv.client.start_workflow(
                WhiteboxEngineWorkflow.run,
                {"web_url": "http://t", "repo_path": "/repo", "workflow_id": "r",
                 "session_id": "r", "stages": "vuln",
                 "pipeline_config": {"leads_per_investigator": 1}},
                id="wf-cancel", task_queue="op-cancel")
            fake.handle = h
            await asyncio.wait_for(blocked.wait(), 30)
            await asyncio.sleep(1.0)  # the main path reaches the drain after prove
            await h.cancel()
            with pytest.raises(WorkflowFailureError):
                await h.result()
            for _ in range(100):
                if "CANCELLED investigator-2" in fake.calls:
                    break
                await asyncio.sleep(0.05)
            return fake.calls


def test_cancel_while_waiting_for_operator_work_stops_it() -> None:
    """Cancelling the run while it waits on an operator investigator cancels that
    agent and still logs the run's completion."""
    calls = asyncio.run(_cancel_while_draining())
    assert "CANCELLED investigator-2" in calls
    assert "log_workflow_complete" in calls
