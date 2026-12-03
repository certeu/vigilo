"""The executors echo agent text, commands and errors to the worker's stdout (the
container log) and log stream errors. A registered run secret, such as the session
cookie the login instructions hand the agent as ``cookie-set`` / ``curl`` commands,
must be masked there as it is in the audit files.

Each test runs the real ``execute()`` of one executor against a fake CLI process that
emits that CLI's stream format.
"""
from __future__ import annotations

import json
import logging

import pytest

from src.ai import claude_executor, codex_executor, opencode_executor
from src.audit import redact as redact_mod
from src.audit.redact import register_secret

COOKIE_VALUE = "s3cr3t-session-value-0123456789"
COOKIE = f"sessionid={COOKIE_VALUE}"


@pytest.fixture(autouse=True)
def _registered_cookie():
    redact_mod.clear()
    register_secret(COOKIE)
    yield
    redact_mod.clear()


class _FakeStream:
    def __init__(self, lines: list[bytes]) -> None:
        self._lines = list(lines)

    async def readline(self) -> bytes:
        return self._lines.pop(0) if self._lines else b""

    async def read(self) -> bytes:
        out, self._lines = b"".join(self._lines), []
        return out


class _FakeProc:
    pid = 0

    def __init__(self, events: list[dict], returncode: int, stderr: bytes = b"") -> None:
        self.stdout = _FakeStream([json.dumps(e).encode() + b"\n" for e in events])
        self.stderr = _FakeStream([stderr] if stderr else [])
        self.returncode = returncode

    def kill(self):  # pragma: no cover
        pass

    async def wait(self) -> int:
        return self.returncode


async def _run(module, events, monkeypatch, tmp_path, caplog, capsys, stderr=b"") -> str:
    """Everything the run wrote to stdout, the log and the workspace error.log."""

    async def fake_exec(*args, **kwargs):
        return _FakeProc(events, returncode=1, stderr=stderr)

    monkeypatch.setattr(module.asyncio, "create_subprocess_exec", fake_exec)
    with caplog.at_level(logging.DEBUG):
        await module.execute(
            prompt="x", agent_name="tester", model_tier="large", cwd=str(tmp_path),
        )
    error_log = tmp_path / "error.log"
    return "\n".join([
        capsys.readouterr().out,
        caplog.text,
        error_log.read_text() if error_log.exists() else "",
    ])


def _assert_masked(output: str, *expected_fragments: str) -> None:
    assert COOKIE_VALUE not in output
    for fragment in expected_fragments:
        assert fragment in output, fragment


@pytest.mark.asyncio
async def test_codex_masks_commands_text_and_errors(monkeypatch, tmp_path, caplog, capsys):
    events = [
        {"type": "turn.started"},
        {"type": "item.started", "item": {
            "type": "command_execution",
            "command": f"playwright-cli -s=a cookie-set sessionid {COOKIE_VALUE} --domain=x",
        }},
        {"type": "item.started", "item": {
            "type": "command_execution",
            "command": f"curl -H 'Cookie: {COOKIE}' https://app.example",
        }},
        {"type": "item.completed", "item": {
            "type": "assistant_message", "text": f"Logged in with {COOKIE_VALUE}.",
        }},
        {"type": "turn.failed", "error": {"message": f"request failed: {COOKIE}"}},
    ]
    output = await _run(codex_executor, events, monkeypatch, tmp_path, caplog, capsys)
    _assert_masked(
        output,
        "cookie-set sessionid *** --domain=x",
        "curl -H 'Cookie: ***' https://app.example",
        "Logged in with ***.",
        "ERROR: request failed: ***",
    )


@pytest.mark.asyncio
async def test_claude_masks_text_and_errors(monkeypatch, tmp_path, caplog, capsys):
    events = [
        {"type": "assistant", "message": {"content": [
            {"type": "text", "text": f"Setting the cookie {COOKIE_VALUE} now."},
        ]}},
        {"type": "error", "error": f"request failed: {COOKIE}"},
    ]
    output = await _run(claude_executor, events, monkeypatch, tmp_path, caplog, capsys)
    _assert_masked(output, "Setting the cookie *** now.", "ERROR: request failed: ***")


@pytest.mark.asyncio
async def test_opencode_masks_text_and_errors(monkeypatch, tmp_path, caplog, capsys):
    events = [
        {"type": "step_start", "part": {}},
        {"type": "text", "part": {
            "type": "text", "text": f"Setting the cookie {COOKIE_VALUE} now.",
        }},
        {"type": "error", "part": {}, "error": f"request failed: {COOKIE}"},
    ]
    output = await _run(opencode_executor, events, monkeypatch, tmp_path, caplog, capsys)
    _assert_masked(output, "Setting the cookie *** now.", "ERROR: request failed: ***")


@pytest.mark.asyncio
@pytest.mark.parametrize("module", [claude_executor, codex_executor, opencode_executor])
async def test_stderr_fallback_in_error_log_is_masked(module, monkeypatch, tmp_path, caplog, capsys):
    # No error event: a failed run falls back to the CLI's stderr for error.log.
    stderr = f"fatal: request with Cookie: {COOKIE} failed\n".encode()
    output = await _run(module, [], monkeypatch, tmp_path, caplog, capsys, stderr=stderr)
    assert (tmp_path / "error.log").exists()
    _assert_masked(output, "Cookie: *** failed")
