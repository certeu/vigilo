"""Jobs: saved run configurations. Team-visible; delete restricted to owner/admin."""
from __future__ import annotations

import uuid
from dataclasses import asdict, replace
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from src.webapi.acl import accessible_repo_ids, require_repo_access
from src.webapi.auth.deps import current_active_user
from src.webapi.db import get_async_session
from src.webapi.engine.base import ExecutionEngine
from src.webapi.engine.provider import get_engine
from src.types.stages import StageSelection, stages_for_preset
from src.webapi.models import ROLE_ADMIN, RUN_QUEUED, Credential, Job, Repository, Run, User
from src.webapi.routers.runs import run_to_read
from src.webapi.runsvc import create_and_maybe_start
from src.webapi.schemas import JobCreate, JobRead, JobUpdate, RunRead, Stages, StagesRead

router = APIRouter(tags=["jobs"])


def _to_read(j: Job) -> JobRead:
    return JobRead(
        id=j.id, created_by=j.created_by, repository_id=j.repository_id, name=j.name,
        stage_preset=j.stage_preset, stages=StagesRead(**asdict(j.stages)),
        target_url=j.target_url,
        target_credential_id=j.target_credential_id,
        notify_email=j.notify_email, pipeline_overrides=j.pipeline_overrides,
        created_at=j.created_at,
    )


async def _check_target_credential(
    session: AsyncSession, owner_id: uuid.UUID, credential_id: uuid.UUID | None,
    target_url: str | None,
) -> None:
    """A job's cookie credential must be one of the job owner's cookie_header
    credentials, and is only meaningful with a live target URL. Violations are 422
    (an unknown or foreign id is reported the same way, so ids cannot be probed)."""
    if credential_id is None:
        return
    cred = await session.get(Credential, credential_id)
    if cred is None or cred.owner_id != owner_id or cred.kind != "cookie_header":
        raise HTTPException(
            status_code=422,
            detail="target_credential_id must be one of your cookie_header credentials",
        )
    if not (target_url or "").strip():
        raise HTTPException(
            status_code=422,
            detail="A cookie credential needs a target URL: cookies only apply to a live app",
        )


def _stage_selection(base: StageSelection, preset: str | None,
                     stages: Stages | None) -> StageSelection:
    """``base``, replaced by ``preset`` if given, then adjusted by the switches given."""
    sel = stages_for_preset(preset) if preset is not None else base
    if stages is not None:
        sel = replace(sel, **stages.model_dump(exclude_none=True))
    return sel


def _origin(url: str | None) -> tuple[str, str, int] | None:
    """Scheme, host and port of a target URL (default port filled in); None for a
    source-only job. A URL without a host (only stored before targets were
    validated) gets a value of its own, so it never matches another URL."""
    if not url:
        return None
    try:
        parts = urlsplit(url.strip())
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").rstrip(".")
        port = parts.port
        if port is None:
            port = {"http": 80, "https": 443}.get(scheme, 0)
    except ValueError:
        host = ""
    if not host:
        return ("", url, 0)
    return scheme, host, port


@router.post("/jobs", response_model=JobRead, status_code=status.HTTP_201_CREATED)
async def create_job(
    payload: JobCreate,
    user: User = Depends(current_active_user),
    session: AsyncSession = Depends(get_async_session),
) -> JobRead:
    await require_repo_access(session, user, payload.repository_id)
    repo = await session.get(Repository, payload.repository_id)
    if repo is None:
        raise HTTPException(status_code=400, detail="Unknown repository")
    await _check_target_credential(
        session, user.id, payload.target_credential_id, payload.target_url)
    job = Job(
        created_by=user.id, repository_id=payload.repository_id, name=payload.name,
        target_url=payload.target_url,
        target_credential_id=payload.target_credential_id,
        notify_email=payload.notify_email,
        pipeline_overrides=payload.pipeline_overrides or {},
    )
    job.stages = _stage_selection(
        StageSelection(run_sca=False, run_integrity=False, run_remediation=False),
        payload.stage_preset, payload.stages)
    session.add(job)
    await session.commit()
    await session.refresh(job)
    return _to_read(job)


@router.get("/jobs", response_model=list[JobRead])
async def list_jobs(
    user: User = Depends(current_active_user),
    session: AsyncSession = Depends(get_async_session),
) -> list[JobRead]:
    allowed = await accessible_repo_ids(session, user)
    rows = (await session.scalars(select(Job))).all()
    return [_to_read(j) for j in rows if allowed is None or j.repository_id in allowed]


@router.get("/jobs/{job_id}", response_model=JobRead)
async def get_job(
    job_id: uuid.UUID,
    user: User = Depends(current_active_user),
    session: AsyncSession = Depends(get_async_session),
) -> JobRead:
    job = await session.get(Job, job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Job not found")
    await require_repo_access(session, user, job.repository_id)
    return _to_read(job)


@router.patch("/jobs/{job_id}", response_model=JobRead)
async def update_job(
    job_id: uuid.UUID,
    payload: JobUpdate,
    user: User = Depends(current_active_user),
    session: AsyncSession = Depends(get_async_session),
) -> JobRead:
    """Update a job's settings (name, stages, target URL, cookie credential,
    report-email opt-in, pipeline overrides). The repository stays fixed: earlier
    runs and reports belong to it. Owner/admin only."""
    job = await session.get(Job, job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Job not found")
    await require_repo_access(session, user, job.repository_id)  # 404 if repo not visible
    if job.created_by != user.id and user.role != ROLE_ADMIN:
        raise HTTPException(status_code=403, detail="Not your job")
    data = payload.model_dump(exclude_unset=True)
    old_cookie = job.target_credential_id
    if (data.get("target_credential_id") is not None and user.id != job.created_by
            and data["target_credential_id"] != job.target_credential_id):
        # Only the owner picks the session cookie: whoever else edits the job can
        # keep or drop the current one, never attach one (it would follow whatever
        # target they set, in this request or the next).
        raise HTTPException(
            status_code=422,
            detail="Only the job's owner can select its session cookie",
        )
    if data.get("name") is not None:
        job.name = data["name"]
    if payload.stage_preset is not None or payload.stages is not None:
        job.stages = _stage_selection(job.stages, payload.stage_preset, payload.stages)
    if "target_url" in data:
        new_origin = _origin(data["target_url"])
        if new_origin != _origin(job.target_url):
            # The cookie was chosen for the old target: it never follows the job to
            # another origin. Only the owner may pick one for the new target, so an
            # admin's edit cannot send the owner's session somewhere the owner did
            # not choose.
            if data.get("target_credential_id") is not None and user.id != job.created_by:
                raise HTTPException(
                    status_code=422,
                    detail="Only the job's owner can select a session cookie for a new "
                           "target host",
                )
            if "target_credential_id" not in data:
                job.target_credential_id = None
        job.target_url = data["target_url"]
    if "target_credential_id" in data:
        # The job owner's credentials only, even when an admin edits the job.
        await _check_target_credential(
            session, job.created_by, data["target_credential_id"], job.target_url)
        job.target_credential_id = data["target_credential_id"]
    if old_cookie is not None and job.target_credential_id != old_cookie:
        # Queued runs keep a copy of the job's settings, but a cookie taken off the job
        # is taken off them too: dropping it must stop its use. (A newly selected one
        # is not passed on: those runs keep the target they were triggered for.)
        await session.execute(
            update(Run).where(Run.job_id == job.id, Run.status == RUN_QUEUED,
                              Run.target_credential_id == old_cookie)
            .values(target_credential_id=None))
    if "notify_email" in data:
        job.notify_email = bool(data["notify_email"])
    if data.get("pipeline_overrides") is not None:
        job.pipeline_overrides = data["pipeline_overrides"]
    await session.commit()
    await session.refresh(job)
    return _to_read(job)


@router.delete("/jobs/{job_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_job(
    job_id: uuid.UUID,
    user: User = Depends(current_active_user),
    session: AsyncSession = Depends(get_async_session),
    engine: ExecutionEngine = Depends(get_engine),
) -> None:
    job = await session.get(Job, job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Job not found")
    await require_repo_access(session, user, job.repository_id)  # 404 if repo not visible
    if job.created_by != user.id and user.role != ROLE_ADMIN:
        raise HTTPException(status_code=403, detail="Not your job")
    # Cascade: delete the job's runs (+metrics+workspaces) and schedules first, else
    # the FK would block. Running runs are cancelled inside delete_run.
    from src.webapi.deletion import delete_job as _delete_job
    await _delete_job(session, engine, job)
    await session.commit()


@router.post("/jobs/{job_id}/run", response_model=RunRead,
             status_code=status.HTTP_201_CREATED)
async def run_job(
    job_id: uuid.UUID,
    user: User = Depends(current_active_user),
    session: AsyncSession = Depends(get_async_session),
    engine: ExecutionEngine = Depends(get_engine),
) -> RunRead:
    job = await session.get(Job, job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Job not found")
    await require_repo_access(session, user, job.repository_id)
    run = await create_and_maybe_start(
        session, engine, job, triggered_by=user.id, trigger_type="manual"
    )
    return run_to_read(run)
