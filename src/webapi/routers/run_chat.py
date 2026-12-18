"""White-box run chat: analyst messages, fast answers, directions to the workflow.

``POST /runs/{id}/messages`` stores the message and answers in a background task
(the chat agent in ``src/webapi/run_chat/responder.py``); the client polls
``GET``. When the answer carries a direction and the analyst may control the
run, it is signalled to the running workflow (``engine.send_direction``). Reading
and asking need run access; redirecting a run needs the same right as cancelling
it (run owner, job owner, admin).
"""
from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import JSONResponse
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from src.audit.redact import redact
from src.webapi.acl import require_run_access
from src.webapi.auth.deps import current_active_user
from src.webapi.db import _session_maker, get_async_session
from src.webapi.engine.base import DirectionUnsupported, ExecutionEngine
from src.webapi.engine.provider import get_engine
from src.webapi.models import RUN_TERMINAL, Job, Run, RunMessage, User
from src.webapi.routers.runs import _may_control
from src.webapi.run_chat import responder
from src.webapi.run_chat.context import build_context
from src.webapi.run_chat.progress import direction_progress
from src.webapi.schemas import RunMessageCreate, RunMessageRead

router = APIRouter(tags=["run-chat"])
logger = logging.getLogger(__name__)

MESSAGES_PER_MINUTE = 10  # per analyst per run
HISTORY_WINDOW = 200
NOT_PERMITTED = "only the run owner, job owner or an admin can redirect a run"
RUN_FINISHED = "the run has finished; directions can only be applied to a running run"

# An answer gets ANSWER_DEADLINE_S in total (API call, structured-output retry, CLI
# fallback); a message pending well past it lost its background task (API restart)
# and is shown failed, so it can be sent again.
ANSWER_DEADLINE_S = 4 * responder.TIMEOUT_S
STALE_PENDING = timedelta(seconds=ANSWER_DEADLINE_S + 60)
LOST_ANSWER = "The answer was lost (the API restarted); ask again or send it to the agents"

# Background answers in flight (tests await them; shutdown can cancel them).
PENDING_TASKS: set[asyncio.Task] = set()


def get_chat_session_factory():
    """Session factory for the background answer (its request session is gone)."""
    return _session_maker()


async def _run_or_404(session: AsyncSession, user: User, run_id: uuid.UUID) -> Run:
    run = await session.get(Run, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Run not found")
    await require_run_access(session, user, run)
    return run


async def _messages(session: AsyncSession, run_id: uuid.UUID) -> list[RunMessage]:
    return list((await session.scalars(
        select(RunMessage).where(RunMessage.run_id == run_id)
        .order_by(RunMessage.created_at, RunMessage.id)
    )).all())


def _suggest_send(m: RunMessage, status: str, viewer: uuid.UUID | None) -> bool:
    # Only the author may forward their own words to the agents.
    if m.direction or m.created_by != viewer:
        return False
    return status == "failed" or (status == "replied" and responder.looks_like_request(m.text))


def _lost(m: RunMessage, now: datetime) -> bool:
    created = m.created_at
    if created is None:
        return False
    if created.tzinfo is None:  # SQLite returns naive UTC
        created = created.replace(tzinfo=timezone.utc)
    return m.status == "pending" and now - created > STALE_PENDING


def _read(run: Run, msgs: list[RunMessage], viewer: uuid.UUID | None) -> list[RunMessageRead]:
    """Messages with their direction progress (blocking: reads events.jsonl)."""
    progress = direction_progress(run, msgs)
    now = datetime.now(timezone.utc)
    out = []
    for m in msgs:
        lost = _lost(m, now)
        status = "failed" if lost else m.status
        read = RunMessageRead.from_model(m, progress.get(str(m.id)),
                                       _suggest_send(m, status, viewer))
        out.append(read.model_copy(update={"status": "failed", "error": LOST_ANSWER})
                   if lost else read)
    return out


@router.get("/runs/{run_id}/messages", response_model=list[RunMessageRead])
async def list_messages(
    run_id: uuid.UUID,
    user: User = Depends(current_active_user),
    session: AsyncSession = Depends(get_async_session),
) -> list[RunMessageRead]:
    run = await _run_or_404(session, user, run_id)
    msgs = await _messages(session, run_id)
    return await asyncio.to_thread(_read, run, msgs, user.id)


@router.post("/runs/{run_id}/messages", response_model=RunMessageRead,
             status_code=status.HTTP_202_ACCEPTED)
async def post_message(
    run_id: uuid.UUID,
    body: RunMessageCreate,
    user: User = Depends(current_active_user),
    session: AsyncSession = Depends(get_async_session),
    engine: ExecutionEngine = Depends(get_engine),
    factory: Any = Depends(get_chat_session_factory),
) -> Any:
    run = await _run_or_404(session, user, run_id)
    since = datetime.now(timezone.utc) - timedelta(minutes=1)
    recent = await session.scalar(
        select(func.count()).select_from(RunMessage)
        .where(RunMessage.run_id == run_id, RunMessage.created_by == user.id,
               RunMessage.created_at >= since)
    )
    if (recent or 0) >= MESSAGES_PER_MINUTE:
        return JSONResponse(
            status_code=429, headers={"Retry-After": "60"},
            content={"detail": f"At most {MESSAGES_PER_MINUTE} messages per minute"},
        )
    may_control = await _may_control(run, user, session)
    msg = RunMessage(
        run_id=run_id, text=redact(body.text), created_by=user.id,
        created_by_name=user.email, status="pending",
    )
    session.add(msg)
    await session.commit()
    await session.refresh(msg)
    task = asyncio.create_task(_respond(factory, engine, msg.id, may_control))
    PENDING_TASKS.add(task)
    task.add_done_callback(PENDING_TASKS.discard)
    return RunMessageRead.from_model(msg, None)


@router.post("/runs/{run_id}/messages/{message_id}/direction", response_model=RunMessageRead)
async def send_anyway(
    run_id: uuid.UUID,
    message_id: uuid.UUID,
    user: User = Depends(current_active_user),
    session: AsyncSession = Depends(get_async_session),
    engine: ExecutionEngine = Depends(get_engine),
) -> RunMessageRead:
    """Send a message to the agents as a direction, whatever the chat agent made of it."""
    run = await _run_or_404(session, user, run_id)
    msg = await session.get(RunMessage, message_id)
    if msg is None or msg.run_id != run_id:
        raise HTTPException(status_code=404, detail="Message not found")
    if not await _may_control(run, user, session):
        raise HTTPException(status_code=403, detail=NOT_PERMITTED[0].upper() + NOT_PERMITTED[1:])
    if msg.created_by != user.id:
        raise HTTPException(status_code=403, detail="Only the author of a message can send it to the agents")
    if msg.direction:
        raise HTTPException(status_code=409, detail="This message was already sent to the agents")
    if msg.status == "pending" and not _lost(msg, datetime.now(timezone.utc)):
        raise HTTPException(status_code=409, detail="The chat agent is still answering this message")
    await _apply_direction(session, engine, run, msg, responder.direction_from_text(msg.text), True)
    await session.commit()
    return (await asyncio.to_thread(_read, run, [msg], user.id))[0]


def direction_id(msg: RunMessage) -> str:
    """A direction's id, derived from its message: unique without a read-then-write
    counter that concurrent answers (or API processes) could race on."""
    return f"OP-{msg.id.hex[:8]}"


async def _apply_direction(session: AsyncSession, engine: ExecutionEngine, run: Run,
                           msg: RunMessage, direction: dict, may_control: bool) -> None:
    """Store the direction on the message and deliver it if allowed — exactly once.

    The direction is claimed with a conditional update committed *before* the signal:
    a late answer, a retry or a concurrent "send anyway" finds it claimed and sends
    nothing, and a failed write never leaves a signal behind."""
    payload = {"id": direction_id(msg), **direction}
    note: str | None = None
    send = getattr(engine, "send_direction", None)
    if not may_control:
        note = NOT_PERMITTED
    elif run.status in RUN_TERMINAL:
        note = RUN_FINISHED
    elif send is None:
        note = "this execution engine cannot take directions"
    claimed = await session.execute(
        update(RunMessage)
        .where(RunMessage.id == msg.id, RunMessage.direction_state.is_(None))
        .values(direction=payload, direction_state="not_applied" if note else "sent",
                direction_note=note[:300] if note else None)
        .execution_options(synchronize_session=False)
    )
    await session.commit()
    await session.refresh(msg)
    if claimed.rowcount != 1 or note:
        return
    try:
        await send(run, payload)
        return
    except DirectionUnsupported as exc:
        logger.info("direction %s for run %s unsupported: %s", payload["id"], run.id, exc)
        note = "this run cannot take directions"
    except Exception as exc:  # the workflow may have just closed
        logger.warning("direction %s for run %s not delivered: %s", payload["id"], run.id, exc)
        note = "could not reach the running workflow (see the API log)"
    msg.direction_state = "not_applied"
    msg.direction_note = note


async def _model_choice(session: AsyncSession, job: Job | None) -> responder.ModelChoice | None:
    """The run's executor and small model, as its agents get them (admin settings,
    overridden by the repository); None when nothing is configured."""
    from src.webapi.engine.common import build_model_overrides
    from src.webapi.models import AdminConfig, Repository

    try:
        admin = await session.get(AdminConfig, 1)
        repo = await session.get(Repository, job.repository_id) if job is not None else None
    except Exception:  # pragma: no cover - the chat still answers with the defaults
        logger.warning("run chat: could not load the model settings", exc_info=True)
        return None
    overrides = build_model_overrides(admin, repo)
    executor = overrides.get("executor", "")
    return responder.ModelChoice(executor, overrides.get("model_small", "")) if executor else None


async def _respond(factory: Any, engine: ExecutionEngine, message_id: uuid.UUID,
                   may_control: bool) -> None:
    """Answer one message (background task). No DB session is held during the model
    call: read what the answer needs, release the session, answer, write back."""
    try:
        async with factory() as session:
            msg = await session.get(RunMessage, message_id)
            if msg is None:
                return
            run = await session.get(Run, msg.run_id)
            if run is None:
                return
            job = await session.get(Job, run.job_id)
            # build_context picks the requester's own last messages and other
            # analysts' messages (untrusted) from this window.
            history = [m for m in await _messages(session, run.id)
                       if m.id != msg.id and m.created_at <= msg.created_at][-HISTORY_WINDOW:]
            choice = await _model_choice(session, job)
            question, requester = msg.text, msg.created_by
            session.expunge_all()  # read-only snapshots for build_context
        context = await asyncio.to_thread(build_context, run, job, history, requester)
        try:
            ans = await asyncio.wait_for(responder.answer(question, context, model=choice),
                                         ANSWER_DEADLINE_S)
            failure = None
        except responder.ChatUnavailable as exc:
            ans, failure = None, redact(str(exc))[:500]
        except asyncio.TimeoutError:
            ans, failure = None, f"The chat agent did not answer within {int(ANSWER_DEADLINE_S)}s"
        async with factory() as session:
            msg = await session.get(RunMessage, message_id)
            if msg is None:
                return
            if ans is None:
                msg.status = "failed"
                msg.error = failure
                await session.commit()
                return
            msg.reply = redact(ans.reply)
            msg.reply_model = ans.model[:200] if ans.model else None
            msg.replied_at = datetime.now(timezone.utc)
            msg.status = "replied"
            await session.commit()
            if ans.direction:
                run = await session.get(Run, msg.run_id)  # the run may have ended meanwhile
                if run is not None:
                    await _apply_direction(session, engine, run, msg, ans.direction, may_control)
                    await session.commit()
    except Exception:  # never leave a message pending forever
        logger.exception("run chat: answering message %s failed", message_id)
        try:
            async with factory() as session:
                msg = await session.get(RunMessage, message_id)
                if msg is not None and msg.status == "pending":
                    msg.status = "failed"
                    msg.error = "The chat agent hit an internal error"
                    await session.commit()
        except Exception:  # pragma: no cover - defensive
            pass
