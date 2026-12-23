"""White-box run chat: analyst messages, fast answers, directions to the workflow.

``POST /runs/{id}/messages`` stores the message and answers in a background task
(the chat agent in ``src/webapi/run_chat/responder.py``); the client polls
``GET``. When the answer carries a direction and the analyst may control the
run, it is signalled to the running workflow (``engine.send_direction``). Reading
and asking need run access; redirecting a run needs the same right as cancelling
it (run owner, job owner, admin).

Images: ``POST /runs/{id}/attachments`` stores one PNG/JPEG/WebP/GIF (type sniffed
from the bytes, never the client's word) under ``{uploads_dir}/run-chat/{run_id}/``
— outside the agent-writable run workspace — and a message binds up to four of the
analyst's own unused uploads in the same transaction as its insert. The chat model
gets the current message's images; the agents do not (v1).
"""
from __future__ import annotations

import asyncio
import logging
import os
import tempfile
import unicodedata
import uuid
import weakref
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse, Response
from starlette.datastructures import UploadFile
from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from src.audit.redact import redact
from src.webapi.acl import require_run_access
from src.webapi.auth.deps import current_active_user
from src.webapi.db import _session_maker, get_async_session
from src.webapi.engine.base import DirectionUnsupported, ExecutionEngine, job_as_of_run
from src.webapi.engine.provider import get_engine
from src.webapi.models import RUN_TERMINAL, Job, Run, RunMessage, RunMessageAttachment, User
from src.webapi.routers.runs import _may_control
from src.webapi.run_chat import responder
from src.webapi.run_chat.context import build_context
from src.webapi.run_chat.progress import direction_progress
from src.webapi.schemas import RunAttachmentRead, RunMessageCreate, RunMessageRead
from src.webapi.settings import get_settings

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

# Anthropic refuses an image whose base64 form exceeds 5 MiB: 3.75 MB raw is 5.0 MB
# encoded, under that limit for every backend.
MAX_ATTACHMENT_BYTES = 3_750_000
UPLOADS_PER_WINDOW = 20  # per analyst per run
UPLOAD_WINDOW = timedelta(minutes=10)
# Uploaded but not (yet) sent with a message: bounded per analyst and run, and swept
# after a while, so uploads cannot fill the disk.
MAX_UNSENT_UPLOADS = 8
UNSENT_UPLOAD_TTL = timedelta(hours=1)
TOO_MANY_UNSENT = "Send or remove the images already attached first"
NEEDS_TEXT = "Add a few words: the agents only read text, not images"
MAX_FILENAME = 120
BAD_IMAGE_TYPE = "Only PNG, JPEG, WebP or GIF images can be attached"
BAD_ATTACHMENT = "Unknown or already used attachment"
TOO_LARGE = "Images are limited to 3.75 MB"
ONE_FILE = "Send one image in the multipart field 'file'"
# Multipart framing around one file part: a declared body larger than the image
# limit plus this is refused before it is parsed.
_MULTIPART_SLACK = 64 * 1024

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


# -- attachments -----------------------------------------------------------------------


def sniff_image(data: bytes) -> str | None:
    """The image type from the magic bytes. Only plain bitmaps: SVG can carry script."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


def display_filename(name: str | None) -> str:
    """Display-only name: the basename (either separator), control and format
    characters (incl. bidi overrides) removed, at most MAX_FILENAME characters."""
    base = (name or "").replace("\\", "/").rsplit("/", 1)[-1]
    clean = "".join(c for c in base if not unicodedata.category(c).startswith("C"))
    return clean.strip()[:MAX_FILENAME]


def _header_filename(name: str) -> str:
    """The filename as a quoted-string header value: printable ASCII only."""
    safe = "".join(c if 0x20 <= ord(c) < 0x7F and c not in '"\\;' else "_" for c in name)
    return safe or "image"


def _attachment_dir(run_id: uuid.UUID) -> str:
    return os.path.join(get_settings().uploads_dir, "run-chat", str(run_id))


def _attachment_path(run_id: uuid.UUID, attachment_id: uuid.UUID) -> str:
    return os.path.join(_attachment_dir(run_id), str(attachment_id))


def _store_attachment(run_id: uuid.UUID, attachment_id: uuid.UUID, data: bytes) -> None:
    """Write the bytes 0600 via a temp file + rename (a half-written image is never
    served); the per-run directory is 0700."""
    d = _attachment_dir(run_id)
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".upload-")  # created 0600
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, _attachment_path(run_id, attachment_id))
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _load_attachment(run_id: uuid.UUID, attachment_id: uuid.UUID) -> bytes | None:
    """The stored bytes, or None when missing (never follows a symlink)."""
    try:
        fd = os.open(_attachment_path(run_id, attachment_id),
                     os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    with os.fdopen(fd, "rb") as fh:
        return fh.read(MAX_ATTACHMENT_BYTES + 1)


def _remove_attachment(run_id: uuid.UUID, attachment_id: uuid.UUID) -> None:
    try:
        os.unlink(_attachment_path(run_id, attachment_id))
    except OSError:
        pass


async def _attachments_by_message(session: AsyncSession, run_id: uuid.UUID,
                                  message_ids: list[uuid.UUID] | None = None,
                                  ) -> dict[uuid.UUID, list[RunMessageAttachment]]:
    """Bound attachments of a run, per message, in upload order."""
    q = (select(RunMessageAttachment)
         .where(RunMessageAttachment.run_id == run_id,
                RunMessageAttachment.message_id.is_not(None))
         .order_by(RunMessageAttachment.created_at, RunMessageAttachment.id))
    if message_ids is not None:
        q = q.where(RunMessageAttachment.message_id.in_(message_ids))
    out: dict[uuid.UUID, list[RunMessageAttachment]] = {}
    for a in (await session.scalars(q)).all():
        out.setdefault(a.message_id, []).append(a)
    return out


async def _bind_attachments(session: AsyncSession, run_id: uuid.UUID, user: User,
                            msg: RunMessage, ids: list[uuid.UUID]) -> bool:
    """Bind the analyst's own unused uploads of this run to ``msg``, in the caller's
    transaction. One conditional update: a concurrent message racing for the same
    upload binds fewer rows, and the caller rolls back."""
    if not ids:
        return True
    res = await session.execute(
        update(RunMessageAttachment)
        .where(RunMessageAttachment.id.in_(ids), RunMessageAttachment.run_id == run_id,
               RunMessageAttachment.created_by == user.id,
               RunMessageAttachment.message_id.is_(None))
        .values(message_id=msg.id)
        .execution_options(synchronize_session=False)
    )
    return res.rowcount == len(ids)


def _load_images(atts: list[RunMessageAttachment]) -> tuple[responder.ChatImage, ...]:
    """A message's images for the chat model (a file missing on disk is skipped)."""
    out = []
    for a in atts:
        data = _load_attachment(a.run_id, a.id)
        if data is None:
            logger.warning("run chat: attachment %s of run %s is missing on disk", a.id, a.run_id)
            continue
        out.append(responder.ChatImage(a.content_type, data))
    return tuple(out)


_UPLOAD_LOCKS: "weakref.WeakValueDictionary[tuple[uuid.UUID, uuid.UUID], asyncio.Lock]" = (
    weakref.WeakValueDictionary())


def _upload_lock(user_id: uuid.UUID, run_id: uuid.UUID) -> asyncio.Lock:
    """One lock per analyst and run, dropped once no upload holds or awaits it."""
    lock = _UPLOAD_LOCKS.get((user_id, run_id))
    if lock is None:
        lock = _UPLOAD_LOCKS[(user_id, run_id)] = asyncio.Lock()
    return lock


async def _upload_refusal(session: AsyncSession, run_id: uuid.UUID,
                          user_id: uuid.UUID) -> JSONResponse | None:
    """Sweep this analyst's stale unsent uploads, then apply the upload limits."""
    now = datetime.now(timezone.utc)
    mine_unsent = (RunMessageAttachment.run_id == run_id,
                   RunMessageAttachment.created_by == user_id,
                   RunMessageAttachment.message_id.is_(None))
    stale = list(await session.scalars(
        select(RunMessageAttachment.id).where(
            *mine_unsent, RunMessageAttachment.created_at < now - UNSENT_UPLOAD_TTL)))
    if stale:
        await session.execute(delete(RunMessageAttachment).where(
            RunMessageAttachment.id.in_(stale), RunMessageAttachment.message_id.is_(None)))
        await session.commit()
        for att_id in stale:
            await asyncio.to_thread(_remove_attachment, run_id, att_id)
    recent = await session.scalar(
        select(func.count()).select_from(RunMessageAttachment)
        .where(RunMessageAttachment.run_id == run_id,
               RunMessageAttachment.created_by == user_id,
               RunMessageAttachment.created_at >= now - UPLOAD_WINDOW))
    if (recent or 0) >= UPLOADS_PER_WINDOW:
        return JSONResponse(
            status_code=429, headers={"Retry-After": "600"},
            content={"detail": f"At most {UPLOADS_PER_WINDOW} images per 10 minutes"})
    unsent = await session.scalar(
        select(func.count()).select_from(RunMessageAttachment).where(*mine_unsent))
    if (unsent or 0) >= MAX_UNSENT_UPLOADS:
        return JSONResponse(status_code=429, content={"detail": TOO_MANY_UNSENT})
    return None


@router.post("/runs/{run_id}/attachments", response_model=RunAttachmentRead,
             status_code=status.HTTP_201_CREATED)
async def upload_attachment(
    run_id: uuid.UUID,
    request: Request,
    user: User = Depends(current_active_user),
    session: AsyncSession = Depends(get_async_session),
) -> Any:
    """Store one image for a later message (multipart field ``file``). The body is
    parsed here, after the access and size checks, not before them by FastAPI."""
    await _run_or_404(session, user, run_id)
    # The declared size is the only bound before the multipart parser spools the body:
    # a chunked upload (no Content-Length) is refused, not parsed. Browsers always
    # declare the length of a FormData upload.
    declared = request.headers.get("content-length", "")
    if not declared.isdigit():
        raise HTTPException(status_code=411, detail="The upload must declare its length")
    if int(declared) > MAX_ATTACHMENT_BYTES + _MULTIPART_SLACK:
        raise HTTPException(status_code=413, detail=TOO_LARGE)
    # Checks, body read and insert run under one lock per analyst and run: the limits
    # count stored rows, so uploads racing through them would all see the old count.
    # (Per API process; with several processes the bound is per process.)
    uid = user.id  # the rollback below expires the ORM objects of this session
    async with _upload_lock(uid, run_id):
        refusal = await _upload_refusal(session, run_id, uid)
        # No connection is held while a (possibly slow) client sends the body.
        await session.rollback()
        if refusal is not None:
            return refusal
        try:
            form = await request.form(max_files=1, max_fields=1)
        except Exception:  # malformed multipart, or more than one part
            raise HTTPException(status_code=422, detail=ONE_FILE) from None
        try:
            upload = form.get("file")
            if not isinstance(upload, UploadFile):
                raise HTTPException(status_code=422, detail=ONE_FILE)
            data = await upload.read(MAX_ATTACHMENT_BYTES + 1)  # never more than the cap + 1
            filename = display_filename(upload.filename)
        finally:
            await form.close()
        if not data:
            raise HTTPException(status_code=422, detail="The image is empty")
        if len(data) > MAX_ATTACHMENT_BYTES:
            raise HTTPException(status_code=413, detail=TOO_LARGE)
        content_type = sniff_image(data)
        if content_type is None:
            raise HTTPException(status_code=415, detail=BAD_IMAGE_TYPE)
        att = RunMessageAttachment(id=uuid.uuid4(), run_id=run_id, created_by=uid,
                                   filename=filename, content_type=content_type, size=len(data))
        await asyncio.to_thread(_store_attachment, run_id, att.id, data)
        try:
            session.add(att)
            await session.commit()
        except BaseException:
            await asyncio.to_thread(_remove_attachment, run_id, att.id)
            raise
    await session.refresh(att)
    return RunAttachmentRead.from_model(att)


@router.get("/runs/{run_id}/attachments/{attachment_id}")
async def read_attachment(
    run_id: uuid.UUID,
    attachment_id: uuid.UUID,
    user: User = Depends(current_active_user),
    session: AsyncSession = Depends(get_async_session),
) -> Response:
    await _run_or_404(session, user, run_id)
    att = await session.get(RunMessageAttachment, attachment_id)
    if att is None or att.run_id != run_id:
        raise HTTPException(status_code=404, detail="Attachment not found")
    data = await asyncio.to_thread(_load_attachment, run_id, attachment_id)
    if data is None:
        raise HTTPException(status_code=404, detail="Attachment not found")
    return Response(content=data, media_type=att.content_type, headers={
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; sandbox",
        "Content-Disposition": f'inline; filename="{_header_filename(att.filename)}"',
        "Cache-Control": "private, max-age=3600",
    })


def _suggest_send(m: RunMessage, status: str, viewer: uuid.UUID | None) -> bool:
    """Offer "Send to the agents" on the viewer's own messages that sent nothing: the
    model decides what is a request, the analyst can always overrule it. Only the
    author may forward their words; the agents read text only."""
    if m.direction or m.created_by != viewer or not m.text.strip():
        return False
    return status in ("replied", "failed")


def _lost(m: RunMessage, now: datetime) -> bool:
    created = m.created_at
    if created is None:
        return False
    if created.tzinfo is None:  # SQLite returns naive UTC
        created = created.replace(tzinfo=timezone.utc)
    return m.status == "pending" and now - created > STALE_PENDING


def _read(run: Run, msgs: list[RunMessage], viewer: uuid.UUID | None,
          attachments: dict[uuid.UUID, list[RunMessageAttachment]] | None = None,
          ) -> list[RunMessageRead]:
    """Messages with their direction progress (blocking: reads events.jsonl)."""
    attachments = attachments or {}
    progress = direction_progress(run, msgs)
    now = datetime.now(timezone.utc)
    out = []
    for m in msgs:
        lost = _lost(m, now)
        status = "failed" if lost else m.status
        read = RunMessageRead.from_model(m, progress.get(str(m.id)),
                                       _suggest_send(m, status, viewer),
                                       attachments.get(m.id, ()))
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
    atts = await _attachments_by_message(session, run_id)
    return await asyncio.to_thread(_read, run, msgs, user.id, atts)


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
    await session.flush()
    if not await _bind_attachments(session, run_id, user, msg, body.attachment_ids):
        # One answer for unknown, foreign and already used ids: no oracle.
        await session.rollback()
        raise HTTPException(status_code=422, detail=BAD_ATTACHMENT)
    await session.commit()
    await session.refresh(msg)
    atts = (await _attachments_by_message(session, run_id, [msg.id])).get(msg.id, [])
    task = asyncio.create_task(_respond(factory, engine, msg.id, may_control))
    PENDING_TASKS.add(task)
    task.add_done_callback(PENDING_TASKS.discard)
    return RunMessageRead.from_model(msg, None, attachments=atts)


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
    if not msg.text.strip():
        raise HTTPException(status_code=422, detail=NEEDS_TEXT)
    if msg.status == "pending" and not _lost(msg, datetime.now(timezone.utc)):
        raise HTTPException(status_code=409, detail="The chat agent is still answering this message")
    await _apply_direction(session, engine, run, msg, responder.direction_from_text(msg.text), True)
    await session.commit()
    atts = await _attachments_by_message(session, run_id, [msg.id])
    return (await asyncio.to_thread(_read, run, [msg], user.id, atts))[0]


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
            # The stages the run was created with, not the job's current ones.
            job = job_as_of_run(run, job) if job is not None else None
            # build_context picks the requester's own last messages and other
            # analysts' messages (untrusted) from this window.
            history = [m for m in await _messages(session, run.id)
                       if m.id != msg.id and m.created_at <= msg.created_at][-HISTORY_WINDOW:]
            choice = await _model_choice(session, job)
            question, requester = msg.text, msg.created_by
            atts = (await _attachments_by_message(session, run.id, [msg.id])).get(msg.id, [])
            images = await asyncio.to_thread(_load_images, atts)
            session.expunge_all()  # read-only snapshots for build_context
        context = await asyncio.to_thread(build_context, run, job, history, requester)
        try:
            ans = await asyncio.wait_for(
                responder.answer(question, context, model=choice, images=images),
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
