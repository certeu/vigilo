"""Execution engine interface + shared run preparation helpers.

An engine is responsible for taking a queued Run and (a) launching the Vigilo
pipeline for it, (b) reporting status, and (c) cancelling it. The API layer talks
only to this Protocol, so the Docker+Temporal engine and the in-memory fake used by
tests are fully interchangeable.
"""
from __future__ import annotations

import uuid
from typing import Protocol, runtime_checkable

from src.types.stages import stages_for_preset
from src.webapi.models import Job, Repository, Run


class DirectionUnsupported(RuntimeError):
    """The engine cannot deliver an analyst direction to this run."""


OPERATOR_SIGNAL = "operator_direction"  # see src/temporal/operator_lane.py


@runtime_checkable
class ExecutionEngine(Protocol):
    """Launch/observe/cancel a pipeline run. Implementations MUTATE the passed
    Run (setting workflow_id/task_queue/container_id/status/current_phase); the
    caller is responsible for committing the change."""

    async def start(self, run: Run, job: Job, repo: Repository) -> None: ...

    async def cancel(self, run: Run) -> None: ...

    async def refresh(self, run: Run) -> None: ...

    # Optional (the run chat checks with getattr): deliver an analyst direction
    # (src/temporal/operator_lane.py payload) to the running workflow. Raises
    # DirectionUnsupported when this engine/run cannot take one.
    # async def send_direction(self, run: Run, direction: dict) -> None: ...


def new_run_identity() -> tuple[uuid.UUID, str, str]:
    """Return (run_id, session_id, task_queue) for a fresh run."""
    run_id = uuid.uuid4()
    short = run_id.hex[:12]
    return run_id, f"web-{short}", f"vigilo-{short}"


class _JobAsOfRun:
    """A job seen through one of its runs: the scan settings the run was created
    with, everything else (owner, repository, overrides) from the job."""

    def __init__(self, job: Job, run: Run) -> None:
        self._job, self._run = job, run

    @property
    def stage_preset(self) -> str:
        return self._run.stage_preset

    @property
    def target_url(self) -> str | None:
        return self._run.target_url

    @property
    def target_credential_id(self) -> uuid.UUID | None:
        return self._run.target_credential_id

    def __getattr__(self, name: str):
        return getattr(self._job, name)


def job_as_of_run(run: Run, job: Job):
    """The job as the run must see it: with the target URL, stages and session cookie
    stored on the run when it was created, so editing the job after triggering changes
    neither what a queued run scans nor how an earlier run is shown. A run without
    its own copy (no ``stage_preset``) sees the job as it is."""
    if getattr(run, "stage_preset", None) is None:
        return job
    return _JobAsOfRun(job, run)


def build_stages_payload(job: Job) -> dict:
    """Materialize the job's preset into the flag-dict passed as PipelineInput.stages.

    Only the optional stages are selectable: supply-chain analysis (``run_sca``),
    integrity analysis (``run_integrity``) and remediation (``run_remediation``);
    preflight, survey, plan, investigate, prove, review and report always run. Goes
    through stages_for_preset so the API never sends a raw preset the workflow would
    have to trust blindly.
    """
    sel = stages_for_preset(job.stage_preset)
    return {
        "run_sca": sel.run_sca,
        "run_integrity": sel.run_integrity,
        "run_remediation": sel.run_remediation,
    }
