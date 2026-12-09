"""The executors hand the prompt to the agent CLI on stdin, not as an argument.

A process's arguments are readable by every user on the host (``ps``,
``/proc/<pid>/cmdline``), and the prompt can carry a run secret, such as the session
cookie in the login instructions. Each test runs the real ``execute()`` against a
stand-in CLI on PATH that records its arguments and its stdin.
"""
from __future__ import annotations

import json
import os
import stat
import sys

import pytest

from src.ai import claude_executor, codex_executor

COOKIE = "sessionid=s3cr3t-session-value-0123456789"
# Larger than a pipe buffer, so writing it must not deadlock.
PROMPT = f"Log in with: cookie-set {COOKIE}\n" + "context line\n" * 20_000

_FAKE_CLI = """#!{python}
import json, os, sys
prompt = sys.stdin.read()
with open(os.path.join(os.getcwd(), "cli-record.json"), "w") as fh:
    json.dump({{"argv": sys.argv[1:], "stdin": prompt}}, fh)
print(json.dumps({event}), flush=True)
"""

_CASES = {
    "claude": (claude_executor, {"type": "result", "subtype": "success", "result": "ok",
                                 "num_turns": 1, "total_cost_usd": 0}),
    "codex": (codex_executor, {"type": "turn.completed", "usage": {}}),
}


@pytest.mark.parametrize("cli", sorted(_CASES))
async def test_prompt_goes_to_stdin_not_argv(cli, tmp_path, monkeypatch):
    module, event = _CASES[cli]
    bindir = tmp_path / "bin"
    bindir.mkdir()
    exe = bindir / cli
    exe.write_text(_FAKE_CLI.format(python=sys.executable, event=repr(event)))
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}")
    work = tmp_path / "work"
    work.mkdir()

    await module.execute(prompt=PROMPT, agent_name="tester", model_tier="large",
                         cwd=str(work), idle_timeout_s=60)

    record = json.loads((work / "cli-record.json").read_text())
    assert record["stdin"] == PROMPT
    assert not any(COOKIE in a or "context line" in a for a in record["argv"])


_STUCK_CLI = """#!{python}
import time
time.sleep(30)  # never reads stdin, never writes
"""


@pytest.mark.parametrize("cli", sorted(_CASES))
async def test_a_cli_that_does_not_read_its_prompt_still_hits_the_idle_timeout(
        cli, tmp_path, monkeypatch):
    import time

    module, _event = _CASES[cli]
    bindir = tmp_path / "bin"
    bindir.mkdir()
    exe = bindir / cli
    exe.write_text(_STUCK_CLI.format(python=sys.executable))
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}")
    work = tmp_path / "work"
    work.mkdir()

    started = time.monotonic()
    result = await module.execute(prompt=PROMPT, agent_name="tester", model_tier="large",
                                  cwd=str(work), idle_timeout_s=2)
    assert time.monotonic() - started < 15
    assert not result.success
