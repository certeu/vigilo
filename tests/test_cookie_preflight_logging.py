"""The white-box preflight check of a job's session cookie.

It says in the run log (events.jsonl / workflow.log, shown on the run page) what it
found, fails the run on a cookie that cannot be sent or that the target rejects, and
never writes the cookie value anywhere: httpx rejects an invalid header value with
"Illegal header value b'<the value>'", which used to reach the worker log verbatim.
"""
from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from types import SimpleNamespace

import pytest
from temporalio.exceptions import ApplicationError

from src.audit.events import read_events
from src.temporal import activities as act

SECRET = "s3cr3t-session-value"


@asynccontextmanager
async def _local_server(with_cookie: int = 200, without: int = 200, location: str = "",
                        set_cookie: str = ""):
    """A throwaway HTTP server on 127.0.0.1: ``with_cookie`` when the request carries
    a Cookie header, else ``without`` (plus ``location`` on redirects)."""

    async def handler(reader, writer):
        head = (await reader.read(65536)).lower()
        status = with_cookie if b"\r\ncookie:" in head else without
        loc = f"location: {location}\r\n" if location and 300 <= status < 400 else ""
        if set_cookie:  # a target that renews the session on every answer
            loc += f"set-cookie: {set_cookie}; Path=/\r\n"
        writer.write(f"HTTP/1.1 {status} X\r\n{loc}content-length: 0\r\n\r\n".encode())
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    try:
        yield f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}/"
    finally:
        server.close()
        await server.wait_closed()


def _input(tmp_path, url):
    return SimpleNamespace(
        web_url=url, auth={"cookie": True}, session_id="s1", repo_path=str(tmp_path),
        output_path=str(tmp_path / "out"), workflow_id="wf",
    )


async def _preflight(monkeypatch, tmp_path, cookie: str, **server) -> list:
    """Run the check; return its run notes as (level, msg, data)."""
    async def fake_login(_config, _input, _template):
        return {"authentication": {"login_type": "cookie", "cookie_header": cookie}}

    monkeypatch.setattr(act, "_with_cookie_login", fake_login)
    async with _local_server(**server) as url:
        await act._preflight_cookie_check(_input(tmp_path, url))
    events, _ = read_events(str(tmp_path / "out" / "s1" / "events.jsonl"))
    return [(e.level, e.msg, e.data) for e in events if e.kind == "run.note"]


def _no_secret_anywhere(caplog, tmp_path):
    """Neither the worker log nor the run log (events.jsonl, workflow.log) has it."""
    assert SECRET not in caplog.text
    for f in (tmp_path / "out" / "s1").glob("*.*"):
        assert SECRET not in f.read_text(), f


@pytest.fixture(autouse=True)
def _debug_log(caplog):
    caplog.set_level(logging.DEBUG, logger=act.logger.name)


async def test_accepted_when_the_target_needs_a_login_without_it(monkeypatch, tmp_path, caplog):
    notes = await _preflight(monkeypatch, tmp_path, f"sid={SECRET}; theme=dark",
                             with_cookie=200, without=302, location="/login?next=/")
    assert [lvl for lvl, _m, _d in notes] == ["info", "info"]
    assert "2 cookie(s): sid, theme" in notes[0][1] and notes[0][2]["cookies"] == ["sid", "theme"]
    assert "session cookie accepted" in notes[1][1]
    assert notes[1][2] == {"status_with_cookie": 200, "status_without_cookie": 302,
                           "result": "accepted"}
    _no_secret_anywhere(caplog, tmp_path)


async def test_inconclusive_when_the_target_is_public(monkeypatch, tmp_path, caplog):
    notes = await _preflight(monkeypatch, tmp_path, f"sid={SECRET}")
    assert notes[-1][0] == "warn" and "inconclusive" in notes[-1][1]
    assert "cannot tell" in notes[-1][1]
    _no_secret_anywhere(caplog, tmp_path)


@pytest.mark.parametrize("without", [503, 401])
async def test_inconclusive_on_a_server_error(monkeypatch, tmp_path, caplog, without):
    notes = await _preflight(monkeypatch, tmp_path, f"sid={SECRET}", with_cookie=503, without=without)
    assert notes[-1][0] == "warn" and "answered 503" in notes[-1][1]
    assert notes[-1][2]["result"] == "inconclusive"


@pytest.mark.parametrize("cookie", [f"sid={SECRET}\n", f" sid={SECRET}; ", f"sid={SECRET}\t",
                                    f"sid=ü{SECRET}"])
async def test_surrounding_whitespace_is_ignored_like_the_agents_do(
        monkeypatch, tmp_path, caplog, cookie):
    notes = await _preflight(monkeypatch, tmp_path, cookie,
                             with_cookie=200, without=302, location="/login")
    assert "session cookie accepted" in notes[-1][1]
    _no_secret_anywhere(caplog, tmp_path)


async def test_expired_cookie_fails_the_run(monkeypatch, tmp_path, caplog):
    with pytest.raises(ApplicationError, match="expired or is invalid"):
        await _preflight(monkeypatch, tmp_path, f"sid={SECRET}", with_cookie=401, without=401)
    events, _ = read_events(str(tmp_path / "out" / "s1" / "events.jsonl"))
    last = [e for e in events if e.kind == "run.note"][-1]
    assert last.level == "error" and "expired or invalid" in last.msg
    _no_secret_anywhere(caplog, tmp_path)


async def test_redirect_to_a_login_page_counts_as_expired(monkeypatch, tmp_path, caplog):
    with pytest.raises(ApplicationError, match="expired or is invalid"):
        await _preflight(monkeypatch, tmp_path, f"sid={SECRET}", with_cookie=302, without=302,
                         location="https://idp.example/sso/auth")


@pytest.mark.parametrize("cookie,reason", [
    (f"sid=abc\n{SECRET}", "line breaks"),
    (SECRET, "no name=value pair"),
    (f"={SECRET}; ;", "no name=value pair"),
    (f"Cookie: sid={SECRET}", "paste only the header's value"),
    (f"Cookie: {SECRET}", "paste only the header's value"),
    (f"sid={SECRET}\x01", "control characters"),
])
async def test_unusable_cookie_fails_the_run_without_quoting_it(
        monkeypatch, tmp_path, caplog, cookie, reason):
    with pytest.raises(ApplicationError) as ei:
        await _preflight(monkeypatch, tmp_path, cookie)
    assert reason in str(ei.value) and SECRET not in str(ei.value)
    events, _ = read_events(str(tmp_path / "out" / "s1" / "events.jsonl"))
    assert [e.level for e in events if e.kind == "run.note"] == ["error"]
    _no_secret_anywhere(caplog, tmp_path)


async def test_network_error_is_reported_by_type_only(monkeypatch, tmp_path, caplog):
    async def fake_login(_config, _input, _template):
        return {"authentication": {"login_type": "cookie", "cookie_header": f"sid={SECRET}"}}

    class _Boom:
        def __init__(self, *_a, **_k): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *_a): return False
        async def get(self, *_a, **_k):
            raise ValueError(f"Illegal header value b'sid={SECRET}'")

    import httpx
    monkeypatch.setattr(httpx, "AsyncClient", _Boom)
    monkeypatch.setattr(act, "_with_cookie_login", fake_login)
    await act._preflight_cookie_check(_input(tmp_path, "https://app.example"))
    events, _ = read_events(str(tmp_path / "out" / "s1" / "events.jsonl"))
    last = [e for e in events if e.kind == "run.note"][-1]
    assert last.level == "warn" and "skipped: ValueError" in last.msg
    _no_secret_anywhere(caplog, tmp_path)


async def test_rejected_cookie_fails_even_if_the_second_request_would_fail(
        monkeypatch, tmp_path, caplog):
    async def fake_login(_config, _input, _template):
        return {"authentication": {"login_type": "cookie", "cookie_header": f"sid={SECRET}"}}

    class _Resp:
        status_code, headers = 401, {}

    class _Client:
        def __init__(self, *_a, **_k): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *_a): return False
        async def get(self, _url, headers=None):
            if headers:
                return _Resp()
            raise TimeoutError("second request")

    import httpx
    monkeypatch.setattr(httpx, "AsyncClient", _Client)
    monkeypatch.setattr(act, "_with_cookie_login", fake_login)
    with pytest.raises(ApplicationError, match="expired or is invalid"):
        await act._preflight_cookie_check(_input(tmp_path, "https://app.example"))


async def test_skipped_without_cookie_auth(monkeypatch):
    async def must_not_run(*_a):
        raise AssertionError("cookie must not be redeemed")

    monkeypatch.setattr(act, "_with_cookie_login", must_not_run)
    await act._preflight_cookie_check(SimpleNamespace(web_url="http://x", auth={}))
    await act._preflight_cookie_check(SimpleNamespace(web_url=None, auth={"cookie": True}))


async def test_a_renewed_session_does_not_count_as_sent_without_the_cookie(
        monkeypatch, tmp_path, caplog):
    notes = await _preflight(monkeypatch, tmp_path, f"sid={SECRET}", with_cookie=200,
                             without=302, location="/login", set_cookie="sid=renewed")
    assert "session cookie accepted" in notes[-1][1]


@pytest.mark.parametrize("cookie", [f"{SECRET}==", f"sid=abc; {SECRET}=", f"sid=abc; {'x' * 65}=v"])
async def test_a_name_that_may_be_the_secret_is_not_logged(monkeypatch, tmp_path, caplog, cookie):
    notes = await _preflight(monkeypatch, tmp_path, cookie,
                             with_cookie=200, without=302, location="/login")
    assert "(unnamed)" in notes[0][1]
    assert "x" * 65 not in notes[0][1]
    _no_secret_anywhere(caplog, tmp_path)

