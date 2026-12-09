"""Report + artifact access for a run."""
from __future__ import annotations

import asyncio
import uuid

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse, StreamingResponse
from sqlalchemy.ext.asyncio import AsyncSession

from src.webapi.acl import require_run_access
from src.webapi.auth.deps import current_active_user
from src.webapi.db import get_async_session
from src.webapi.models import Job, Repository, Run, User
from src.webapi import report_html
from src.webapi.report_view import build_report_view
from src.webapi.reports import (
    BUNDLE_KIND,
    PATCHES_KIND,
    PATCHES_ZIP_NAME,
    PROOF_SCRIPTS_KIND,
    PROOF_SCRIPTS_ZIP_NAME,
    REPORT_HTML_KIND,
    REPORT_PACKAGE_KIND,
    BUNDLE_MAX_BYTES,
    open_deliverable,
    patch_names,
    proof_script_entries,
    open_artifact,
    available_artifacts,
    build_bundle_zip,
    build_patches_zip,
    build_proof_scripts_zip,
    read_report,
)

router = APIRouter(tags=["reports"])


async def _run_or_404(run_id: uuid.UUID, session: AsyncSession, user: User) -> Run:
    run = await session.get(Run, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Run not found")
    await require_run_access(session, user, run)
    return run


@router.get("/runs/{run_id}/report")
async def get_report(
    run_id: uuid.UUID,
    user: User = Depends(current_active_user),
    session: AsyncSession = Depends(get_async_session),
) -> dict:
    run = await _run_or_404(run_id, session, user)
    markdown = read_report(run.data_dir, run.session_id)
    return {"exists": markdown is not None, "markdown": markdown or ""}


@router.get("/runs/{run_id}/report/view")
async def get_report_view(
    run_id: uuid.UUID,
    user: User = Depends(current_active_user),
    session: AsyncSession = Depends(get_async_session),
) -> dict:
    """The run's findings, proofs and proposed fixes joined per finding, for the
    in-app report. ``exists`` is false when the run produced no findings index."""
    run = await _run_or_404(run_id, session, user)
    view = await asyncio.to_thread(build_report_view, run.data_dir, run.session_id, run.commit_sha or "")
    if view is None:
        return {"exists": False}
    repo = await _repo_of(run, session)
    return {"exists": True, **view, "meta": {
        "name": repo.name if repo else "", "commit": run.commit_sha or "", "source": _source_label(repo),
        "finished_at": run.finished_at.isoformat() if run.finished_at else None,
        "context": (repo.scan_config if repo else None) or {},
    }}


@router.get("/runs/{run_id}/artifacts")
async def list_artifacts(
    run_id: uuid.UUID,
    user: User = Depends(current_active_user),
    session: AsyncSession = Depends(get_async_session),
) -> dict:
    run = await _run_or_404(run_id, session, user)
    return {"artifacts": available_artifacts(run.data_dir, run.session_id)}


@router.get("/runs/{run_id}/artifacts/{kind}", response_model=None)
async def download_artifact(
    run_id: uuid.UUID,
    kind: str,
    user: User = Depends(current_active_user),
    session: AsyncSession = Depends(get_async_session),
) -> FileResponse | StreamingResponse:
    run = await _run_or_404(run_id, session, user)
    if kind == REPORT_HTML_KIND:
        return await _report_html(run, session)
    if kind == REPORT_PACKAGE_KIND:
        return await _report_package(run, session)
    if kind in (PATCHES_KIND, BUNDLE_KIND, PROOF_SCRIPTS_KIND):
        if kind == PATCHES_KIND:
            buf = await asyncio.to_thread(build_patches_zip, run.data_dir, run.session_id)
            zip_name = PATCHES_ZIP_NAME
        elif kind == PROOF_SCRIPTS_KIND:
            buf = await asyncio.to_thread(build_proof_scripts_zip, run.data_dir, run.session_id)
            zip_name = PROOF_SCRIPTS_ZIP_NAME
        else:
            buf = await asyncio.to_thread(build_bundle_zip, run.data_dir, run.session_id)
            zip_name = f"vigilo-deliverables-{str(run.id)[:8]}.zip"
        if buf is None:
            raise HTTPException(status_code=404, detail="Artifact not found")

        def _chunks():
            try:
                while chunk := buf.read(64 * 1024):
                    yield chunk
            finally:
                buf.close()

        return StreamingResponse(
            _chunks(), media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{zip_name}"'},
        )
    opened = open_artifact(run.data_dir, run.session_id, kind)
    if opened is None:
        raise HTTPException(status_code=404, detail="Artifact not found")
    fh, name, media_type = opened

    def _file_chunks():
        try:
            while chunk := fh.read(64 * 1024):
                yield chunk
        finally:
            fh.close()

    return StreamingResponse(
        _file_chunks(), media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )


async def _repo_of(run: Run, session: AsyncSession) -> Repository | None:
    job = await session.get(Job, run.job_id)
    return await session.get(Repository, job.repository_id) if job else None


def _source_label(repo: Repository | None) -> str:
    from src.services.forges import get_forge
    forge = get_forge(repo.source_type) if repo else None
    return f"{forge.label} repository" if forge else "Uploaded archive"


async def _report_page(run: Run, session: AsyncSession) -> tuple[dict, dict, str] | None:
    view = await asyncio.to_thread(build_report_view, run.data_dir, run.session_id, run.commit_sha or "")
    if view is None:
        return None
    repo = await _repo_of(run, session)
    name = repo.name if repo else "Repository"
    data = report_html.page_data(
        view, name=name, commit=run.commit_sha or "", source=_source_label(repo),
        finished_at=run.finished_at, scan_config=(repo.scan_config if repo else None), run_key=str(run.id),
    )
    # ASCII only: the file name goes into an HTTP header (latin-1)
    slug = "".join(c if c.isascii() and c.isalnum() else "-" for c in name.lower()).strip("-") or "report"
    slug = "-".join(p for p in slug.split("-") if p)
    return data, view, slug


async def _report_html(run: Run, session: AsyncSession) -> StreamingResponse:
    """The shareable HTML report: the same content as the in-app report, as one
    self-contained file. Rendered from the run's findings, no model involved."""
    page = await _report_page(run, session)
    if page is None:
        raise HTTPException(status_code=404, detail="Artifact not found")
    data, _, slug = page
    body = (await asyncio.to_thread(report_html.render, data)).encode("utf-8")
    return StreamingResponse(
        iter([body]), media_type="text/html; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{slug}-security-assessment.html"'},
    )


async def _report_package(run: Run, session: AsyncSession) -> StreamingResponse:
    """The package for code owners: the report plus the proposed patches, the proof
    scripts and the raw reports, in one zip (same layout as the report generator's)."""
    page = await _report_page(run, session)
    if page is None:
        raise HTTPException(status_code=404, detail="Artifact not found")
    data, view, slug = page

    # files are opened only when written into the zip (see package_zip), never all
    # held in memory; the zip itself is spooled to disk when large and streamed
    d, sid = run.data_dir, run.session_id

    def build():
        patches = [(name, lambda name=name: open_deliverable(d, sid, "patches", name)) for name in patch_names(d, sid)]
        scripts = [("/".join(rel), lambda rel=rel: open_deliverable(d, sid, "harnesses", *rel))
                   for rel in proof_script_entries(d, sid)]
        return report_html.package_zip(data, view, patches, scripts, BUNDLE_MAX_BYTES)

    buf = await asyncio.to_thread(build)

    def _chunks():
        try:
            while chunk := buf.read(64 * 1024):
                yield chunk
        finally:
            buf.close()

    return StreamingResponse(
        _chunks(), media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{slug}-security-assessment.zip"'},
    )
