"""Choosing the optional stages per job (#30): supply chain, integrity and
remediation are switched one by one; stage_preset keeps working in the API."""
from __future__ import annotations

import pytest

from tests.webapi.test_execution import _make_repo

NONE = {"run_sca": False, "run_integrity": False, "run_remediation": False}
PRESETS = {
    "vuln": NONE,
    "vuln_patch": {**NONE, "run_remediation": True},
    "full": {"run_sca": True, "run_integrity": True, "run_remediation": True},
}


async def _create(client, token, **body):
    h = {"Authorization": f"Bearer {token}"}
    repo = await _make_repo(client, token)
    return await client.post("/jobs", headers=h, json={
        "repository_id": repo["id"], "name": "j", **body})


@pytest.mark.parametrize("preset", sorted(PRESETS))
async def test_each_preset_turns_into_its_switches(client, user_token, preset):
    r = await _create(client, user_token, stage_preset=preset)
    assert r.status_code == 201, r.text
    assert (r.json()["stage_preset"], r.json()["stages"]) == (preset, PRESETS[preset])


async def test_supply_chain_without_patches(client, user_token):
    r = await _create(client, user_token, stages={"run_sca": True})
    assert r.status_code == 201, r.text
    assert r.json()["stages"] == {**NONE, "run_sca": True}
    assert r.json()["stage_preset"] == "custom"


async def test_integrity_is_its_own_switch(client, user_token):
    r = await _create(client, user_token, stage_preset="full", stages={"run_sca": False})
    assert r.json()["stages"] == {"run_sca": False, "run_integrity": True, "run_remediation": True}


async def test_switches_that_match_a_preset_report_it(client, user_token):
    r = await _create(client, user_token, stages={"run_remediation": True})
    assert r.json()["stage_preset"] == "vuln_patch"


@pytest.mark.parametrize("body", [
    {},                                                  # neither
    {"stage_preset": "custom"},                          # names no preset: switches needed
    {"stage_preset": "everything"},
    {"stage_preset": "vuln", "stages": {"run_chain": True}},   # unknown switch
])
async def test_invalid_stage_input_is_422(client, user_token, body):
    r = await _create(client, user_token, **body)
    assert r.status_code == 422, (body, r.text)


async def test_editing_switches_keeps_the_others(client, user_token):
    h = {"Authorization": f"Bearer {user_token}"}
    job = (await _create(client, user_token, stage_preset="vuln_patch")).json()
    r = await client.patch(f"/jobs/{job['id']}", headers=h, json={"stages": {"run_sca": True}})
    assert r.status_code == 200 and r.json()["stages"] == {
        "run_sca": True, "run_integrity": False, "run_remediation": True}
    r = await client.patch(f"/jobs/{job['id']}", headers=h, json={"stage_preset": "vuln"})
    assert r.json()["stages"] == NONE and r.json()["stage_preset"] == "vuln"
    got = (await client.get(f"/jobs/{job['id']}", headers=h)).json()
    assert got["stages"] == NONE


async def test_an_older_run_keeps_its_stages_after_its_job_is_edited(client, user_token):
    h = {"Authorization": f"Bearer {user_token}"}
    job = (await _create(client, user_token, stage_preset="full")).json()
    run = (await client.post(f"/jobs/{job['id']}/run", headers=h)).json()
    r = await client.patch(f"/jobs/{job['id']}", headers=h, json={"stages": {
        "run_integrity": False, "run_remediation": False}})
    assert r.json()["stage_preset"] == "custom"
    got = (await client.get(f"/runs/{run['id']}", headers=h)).json()
    assert (got["stage_preset"], got["stages"]) == ("full", PRESETS["full"])
    later = (await client.post(f"/jobs/{job['id']}/run", headers=h)).json()
    assert later["stages"] == {"run_sca": True, "run_integrity": False, "run_remediation": False}
    assert later["stage_preset"] == "custom"


async def test_the_workflow_gets_the_switches(client, user_token, session_maker):
    import uuid

    from src.webapi.engine.base import build_stages_payload
    from src.webapi.models import Job
    job = (await _create(client, user_token, stages={"run_sca": True})).json()
    async with session_maker() as s:
        row = await s.get(Job, uuid.UUID(job["id"]))
    assert build_stages_payload(row) == {**NONE, "run_sca": True}


async def test_the_trace_rail_says_which_switch_drops_which_stage(client, user_token):
    from src.types.stages import StageSelection
    from src.webapi.trace_rail import steps_for
    rail = (await client.get("/pipeline/trace-rail",
                             headers={"Authorization": f"Bearer {user_token}"})).json()
    toggles = {s["key"]: s["toggle"] for s in rail["stages"]}
    assert toggles["supply-chain"] == "run_sca" and toggles["integrity"] == "run_integrity"
    assert toggles["remediation"] == "run_remediation" and toggles["survey"] is None
    assert "remediation" not in steps_for(StageSelection(run_remediation=False))


async def test_a_custom_job_read_back_can_be_sent_again(client, user_token):
    """A client that PATCHes what it read: "custom" names no preset, the switches decide."""
    h = {"Authorization": f"Bearer {user_token}"}
    job = (await _create(client, user_token, stages={"run_sca": True})).json()
    r = await client.patch(f"/jobs/{job['id']}", headers=h, json={
        "name": "renamed", "stage_preset": job["stage_preset"]})
    assert r.status_code == 200, r.text
    assert r.json()["stages"] == {**NONE, "run_sca": True}
    r = await client.patch(f"/jobs/{job['id']}", headers=h, json={
        "stage_preset": "custom", "stages": {"run_integrity": True}})
    assert r.json()["stages"] == {"run_sca": True, "run_integrity": True, "run_remediation": False}
