"""A run keeps the job's scan settings from when it was created: target URL, stages
and session cookie. Editing the job afterwards changes neither what a queued run
scans nor how an earlier run is shown."""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select

from src.webapi.models import RUN_QUEUED, RUN_RUNNING, RUN_SUCCEEDED, Run
from tests.webapi.test_execution import _make_job, _make_repo


@pytest.fixture(autouse=True)
def _one_slot(monkeypatch, session_maker):
    """One run at a time, so the second run waits in the queue; cookie lookups and
    run secrets go to the test database."""
    from src.webapi import settings as settings_mod
    monkeypatch.setenv("VIGILO_GLOBAL_CONCURRENT_RUN_CAP", "1")
    settings_mod.get_settings.cache_clear()
    monkeypatch.setattr("src.webapi.db._session_maker", lambda: session_maker)
    monkeypatch.setattr("src.webapi.engine.common.load_admin_config", AsyncMock(return_value=SimpleNamespace(
        default_max_concurrent_pipelines=8, executor="", model_small="", model_medium="",
        model_large="")))
    yield
    settings_mod.get_settings.cache_clear()


class _InputRecorder:
    """An engine that builds the real workflow input and keeps it."""

    def __init__(self):
        self.inputs: list[dict] = []

    async def start(self, run, job, repo):
        from src.webapi.engine.common import build_workflow_input
        self.inputs.append(await build_workflow_input(run, job, repo, "/repos/target", None))
        run.status = RUN_RUNNING


async def _job_with_queued_run(client, session_maker, user_token, preset="vuln"):
    h = {"Authorization": f"Bearer {user_token}"}
    repo = await _make_repo(client, user_token)
    job = (await _make_job(client, user_token, repo["id"], preset=preset,
                           target="https://app.example/start")).json()
    r = await client.post("/credentials", headers=h, json={
        "kind": "cookie_header", "label": "s", "secret": "sid=1"})
    cid = r.json()["id"]
    r = await client.patch(f"/jobs/{job['id']}", headers=h, json={"target_credential_id": cid})
    assert r.status_code == 200, r.text
    first = (await client.post(f"/jobs/{job['id']}/run", headers=h)).json()
    queued = (await client.post(f"/jobs/{job['id']}/run", headers=h)).json()
    assert queued["status"] == RUN_QUEUED, queued
    return h, job, cid, first, queued


async def _free_the_slot_and_drain(session_maker, first_id, engine):
    from src.webapi.runsvc import drain_queue
    async with session_maker() as s:
        run = (await s.scalars(select(Run).where(Run.status == RUN_RUNNING))).one()
        assert str(run.id) == first_id
        run.status = RUN_SUCCEEDED
        await s.commit()
        assert await drain_queue(s, engine) == 1


async def test_a_queued_run_scans_what_the_job_said_when_it_was_triggered(
        client, session_maker, user_token):
    h, job, cid, first, queued = await _job_with_queued_run(client, session_maker, user_token)
    r = await client.patch(f"/jobs/{job['id']}", headers=h, json={
        "target_url": "https://elsewhere.example", "stage_preset": "full",
        "target_credential_id": cid})
    assert r.status_code == 200 and r.json()["target_credential_id"] == cid

    engine = _InputRecorder()
    await _free_the_slot_and_drain(session_maker, first["id"], engine)
    data = engine.inputs[0]
    assert data["web_url"] == "https://app.example/start"
    assert data["stages"] == {"run_sca": False, "run_integrity": False, "run_remediation": False}
    assert data["auth"] == {"cookie": True}

    got = (await client.get(f"/runs/{queued['id']}", headers=h)).json()
    assert (got["stage_preset"], got["target_url"]) == ("vuln", "https://app.example/start")


async def test_a_run_triggered_after_an_edit_uses_the_new_settings(
        client, session_maker, user_token):
    h, job, _cid, first, queued = await _job_with_queued_run(client, session_maker, user_token)
    await client.patch(f"/jobs/{job['id']}", headers=h, json={
        "target_url": "https://elsewhere.example", "stage_preset": "full"})
    later = (await client.post(f"/jobs/{job['id']}/run", headers=h)).json()
    assert (later["stage_preset"], later["target_url"]) == ("full", "https://elsewhere.example")


async def test_an_earlier_runs_metrics_use_its_own_stages(client, session_maker, user_token):
    from src.webapi.metrics_service import upsert_run_metrics
    h = {"Authorization": f"Bearer {user_token}"}
    repo = await _make_repo(client, user_token)
    job = (await _make_job(client, user_token, repo["id"], preset="full")).json()
    run = (await client.post(f"/jobs/{job['id']}/run", headers=h)).json()
    await client.patch(f"/jobs/{job['id']}", headers=h, json={"stage_preset": "vuln"})
    async with session_maker() as s:
        row = await s.get(Run, __import__("uuid").UUID(run["id"]))
        row.status = RUN_SUCCEEDED
        await s.commit()
        metrics = await upsert_run_metrics(s, row)
    assert metrics.data["supply_chain_scanned"] is True


async def test_deleting_the_cookie_also_takes_it_from_queued_runs(
        client, session_maker, user_token):
    h, _job, cid, first, queued = await _job_with_queued_run(client, session_maker, user_token)
    assert (await client.delete(f"/credentials/{cid}", headers=h)).status_code == 204
    # No run points at it any more (on PostgreSQL the foreign key would refuse the
    # deletion otherwise; SQLite does not check it here).
    async with session_maker() as s:
        assert (await s.scalars(select(Run.target_credential_id))).all() == [None, None]
    engine = _InputRecorder()
    await _free_the_slot_and_drain(session_maker, first["id"], engine)
    assert "auth" not in engine.inputs[0] and "secrets" not in engine.inputs[0]


@pytest.mark.parametrize("edit", [
    {"target_credential_id": None},                      # the cookie is dropped
    {"target_url": "https://elsewhere.example"},         # the job moves: cookie cleared
])
async def test_a_cookie_taken_off_the_job_is_taken_off_its_queued_runs(
        client, session_maker, user_token, edit):
    h, job, _cid, first, queued = await _job_with_queued_run(client, session_maker, user_token)
    r = await client.patch(f"/jobs/{job['id']}", headers=h, json=edit)
    assert r.status_code == 200 and r.json()["target_credential_id"] is None
    engine = _InputRecorder()
    await _free_the_slot_and_drain(session_maker, first["id"], engine)
    data = engine.inputs[0]
    assert data["web_url"] == "https://app.example/start"   # still the target it was triggered for
    assert "auth" not in data and "secrets" not in data
