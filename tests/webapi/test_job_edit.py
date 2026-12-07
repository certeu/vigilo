"""Editing a job over PATCH /jobs/{id}: name, stages and target URL. The repository
stays fixed, and the session cookie never follows the job to another origin."""
from __future__ import annotations

from tests.webapi.test_execution import _make_job, _make_repo


async def _cookie(client, h):
    r = await client.post("/credentials", headers=h, json={
        "kind": "cookie_header", "label": "s", "secret": "sid=1"})
    assert r.status_code == 201, r.text
    return r.json()["id"]


async def _job_with_cookie(client, user_token, target="https://app.example/start"):
    h = {"Authorization": f"Bearer {user_token}"}
    repo = await _make_repo(client, user_token)
    job = (await _make_job(client, user_token, repo["id"], target=target)).json()
    cid = await _cookie(client, h)
    r = await client.patch(f"/jobs/{job['id']}", headers=h, json={"target_credential_id": cid})
    assert r.status_code == 200, r.text
    return h, job, cid


class TestJobEdit:
    async def test_name_preset_and_target_can_change(self, client, user_token):
        h = {"Authorization": f"Bearer {user_token}"}
        repo = await _make_repo(client, user_token)
        job = (await _make_job(client, user_token, repo["id"])).json()
        r = await client.patch(f"/jobs/{job['id']}", headers=h, json={
            "name": " renamed ", "stage_preset": "full", "target_url": " https://app.example "})
        assert r.status_code == 200, r.text
        body = r.json()
        assert (body["name"], body["stage_preset"], body["target_url"]) == (
            "renamed", "full", "https://app.example")
        got = (await client.get(f"/jobs/{job['id']}", headers=h)).json()
        assert (got["name"], got["stage_preset"], got["target_url"]) == (
            "renamed", "full", "https://app.example")

    async def test_clearing_the_target_drops_the_cookie(self, client, user_token):
        h, job, _ = await _job_with_cookie(client, user_token)
        r = await client.patch(f"/jobs/{job['id']}", headers=h, json={"target_url": ""})
        assert r.status_code == 200, r.text
        assert r.json()["target_url"] is None and r.json()["target_credential_id"] is None

    async def test_same_origin_keeps_the_cookie(self, client, user_token):
        h, job, cid = await _job_with_cookie(client, user_token)
        r = await client.patch(f"/jobs/{job['id']}", headers=h,
                               json={"target_url": "https://APP.example/other/path"})
        assert r.status_code == 200, r.text
        assert r.json()["target_credential_id"] == cid

    async def test_new_origin_drops_the_cookie_unless_reselected(self, client, user_token):
        h, job, cid = await _job_with_cookie(client, user_token)
        r = await client.patch(f"/jobs/{job['id']}", headers=h,
                               json={"target_url": "https://elsewhere.example"})
        assert r.status_code == 200, r.text
        assert r.json()["target_credential_id"] is None
        r = await client.patch(f"/jobs/{job['id']}", headers=h, json={
            "target_url": "https://third.example", "target_credential_id": cid})
        assert r.status_code == 200, r.text
        assert r.json()["target_credential_id"] == cid

    async def test_cookie_without_target_is_422(self, client, user_token):
        h, job, cid = await _job_with_cookie(client, user_token)
        r = await client.patch(f"/jobs/{job['id']}", headers=h,
                               json={"target_url": None, "target_credential_id": cid})
        assert r.status_code == 422, r.text

    async def test_invalid_values_are_422(self, client, user_token):
        h = {"Authorization": f"Bearer {user_token}"}
        repo = await _make_repo(client, user_token)
        job = (await _make_job(client, user_token, repo["id"])).json()
        for body in ({"name": "  "}, {"stage_preset": "everything"}):
            r = await client.patch(f"/jobs/{job['id']}", headers=h, json=body)
            assert r.status_code == 422, (body, r.text)

    async def test_repository_cannot_be_changed(self, client, user_token):
        h = {"Authorization": f"Bearer {user_token}"}
        repo = await _make_repo(client, user_token)
        other = await _make_repo(client, user_token, name="other")
        job = (await _make_job(client, user_token, repo["id"])).json()
        r = await client.patch(f"/jobs/{job['id']}", headers=h,
                               json={"repository_id": other["id"], "name": "x"})
        assert r.status_code == 200 and r.json()["repository_id"] == repo["id"]

    async def test_admin_cannot_point_the_owners_cookie_at_another_host(
            self, client, user_token, admin_token):
        _, job, cid = await _job_with_cookie(client, user_token)
        ha = {"Authorization": f"Bearer {admin_token}"}
        r = await client.patch(f"/jobs/{job['id']}", headers=ha, json={
            "target_url": "https://attacker.example", "target_credential_id": cid})
        assert r.status_code == 422, r.text
        h = {"Authorization": f"Bearer {user_token}"}
        got = (await client.get(f"/jobs/{job['id']}", headers=h)).json()
        assert (got["target_url"], got["target_credential_id"]) == ("https://app.example/start", cid)
        # Without the cookie the admin's edit goes through and the cookie is dropped.
        r = await client.patch(f"/jobs/{job['id']}", headers=ha,
                               json={"target_url": "https://elsewhere.example"})
        assert r.status_code == 200 and r.json()["target_credential_id"] is None

    async def test_admin_can_edit_other_fields_and_keep_the_cookie(
            self, client, user_token, admin_token):
        _, job, cid = await _job_with_cookie(client, user_token)
        ha = {"Authorization": f"Bearer {admin_token}"}
        r = await client.patch(f"/jobs/{job['id']}", headers=ha, json={
            "name": "by admin", "target_url": "https://app.example:443/other",
            "target_credential_id": cid})
        assert r.status_code == 200, r.text
        assert r.json()["target_credential_id"] == cid

    async def test_default_port_is_the_same_origin(self, client, user_token):
        h, job, cid = await _job_with_cookie(client, user_token)
        r = await client.patch(f"/jobs/{job['id']}", headers=h,
                               json={"target_url": "https://app.example:443/x"})
        assert r.status_code == 200 and r.json()["target_credential_id"] == cid
        r = await client.patch(f"/jobs/{job['id']}", headers=h,
                               json={"target_url": "https://app.example:8443/x"})
        assert r.status_code == 200 and r.json()["target_credential_id"] is None

    async def test_target_must_be_an_http_url_with_a_host(self, client, user_token):
        h = {"Authorization": f"Bearer {user_token}"}
        repo = await _make_repo(client, user_token)
        job = (await _make_job(client, user_token, repo["id"])).json()
        for bad in ("app.example", "ftp://app.example", "https://", "https://h:99999",
                    "https://app.example/" + "x" * 500, "https://app.example:0",
                    "https://app.example/ and https://evil.example",
                    "https://app.example/\nhttps://evil.example",
                    "https://evil.example\\@app.example/", "https://ａｐｐ.example",
                    "https://user:pw@app.example/", "https://user@app.example/"):
            r = await client.patch(f"/jobs/{job['id']}", headers=h, json={"target_url": bad})
            assert r.status_code == 422, (bad, r.text)
            r = await _make_job(client, user_token, repo["id"], target=bad)
            assert r.status_code == 422, (bad, r.text)

    async def test_create_trims_and_checks_the_name(self, client, user_token):
        h = {"Authorization": f"Bearer {user_token}"}
        repo = await _make_repo(client, user_token)
        for name in ("  ", "x" * 201):
            r = await client.post("/jobs", headers=h, json={
                "repository_id": repo["id"], "name": name, "stage_preset": "vuln"})
            assert r.status_code == 422, (name, r.text)
        r = await client.post("/jobs", headers=h, json={
            "repository_id": repo["id"], "name": " nightly ", "stage_preset": "vuln",
            "target_url": " "})
        assert r.status_code == 201 and (r.json()["name"], r.json()["target_url"]) == ("nightly", None)

    async def test_admin_cannot_attach_the_owners_cookie_in_a_second_request(
            self, client, user_token, admin_token):
        _, job, cid = await _job_with_cookie(client, user_token)
        ha = {"Authorization": f"Bearer {admin_token}"}
        r = await client.patch(f"/jobs/{job['id']}", headers=ha,
                               json={"target_url": "https://attacker.example"})
        assert r.status_code == 200 and r.json()["target_credential_id"] is None
        r = await client.patch(f"/jobs/{job['id']}", headers=ha, json={"target_credential_id": cid})
        assert r.status_code == 422, r.text

    async def test_admin_cannot_attach_the_owners_cookie_to_another_job(
            self, client, user_token, admin_token):
        h, _job, cid = await _job_with_cookie(client, user_token)
        repo = await _make_repo(client, user_token, name="second")
        other = (await _make_job(client, user_token, repo["id"], target="https://b.example")).json()
        ha = {"Authorization": f"Bearer {admin_token}"}
        r = await client.patch(f"/jobs/{other['id']}", headers=ha, json={"target_credential_id": cid})
        assert r.status_code == 422, r.text
        # ...but can drop the one a job has.
        r = await client.patch(f"/jobs/{_job['id']}", headers=ha, json={"target_credential_id": None})
        assert r.status_code == 200 and r.json()["target_credential_id"] is None
