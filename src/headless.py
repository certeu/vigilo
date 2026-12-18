"""Headless white-box assessment: one source tree in, one machine-readable result out.

Runs the same ``WhiteboxEngineWorkflow`` as the platform, without the web API, database
or a Temporal deployment, so other services can use Vigilo as a scan engine::

    python -m src.headless --source /input --output /output \\
        [--preset vuln|full] [--deadline EPOCH] [--run-id ID] \\
        [--model-socket /output/model.sock] [--pipeline-config JSON] [--temporal-cli PATH]

* ``--source`` is only read: it is copied into ``<output>/work/repo``, where the agents work.
* A private Temporal development server (``temporal`` CLI, ``--temporal-cli`` or
  ``VIGILO_TEMPORAL_CLI``) runs on loopback for this one assessment and stops with it.
* ``--model-socket`` points the agent CLI at a model endpoint exposed as a Unix socket:
  a loopback forwarder carries the CLI's HTTP to it, so the assessment can run in a
  container without any network. The caller's side of the socket holds the real
  credential; the CLI only gets a placeholder key.
* Patch generation is always off: the result is the reviewed findings, not fix branches.
* ``--deadline`` stops the run in time to report what the ledger holds as ``partial``.

Writes, under ``--output``:

* ``result.json`` (:data:`RESULT_SCHEMA`): outcome, reviewed findings, excluded findings
  with the reason, coverage counters and usage. Written on every exit path once the
  arguments are valid.
* ``progress.json``: the current stage and counters, refreshed while the run goes on.

Exit status: 0 completed or partial, 1 failed, 2 invalid invocation.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import re
import shutil
import stat
import subprocess
import sys
import time
import uuid
from collections.abc import MutableMapping, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any

logger = logging.getLogger("vigilo.headless")

RESULT_SCHEMA = "vigilo.headless.result/v1"
RESULT_FILE = "result.json"
PROGRESS_FILE = "progress.json"
PRESETS = ("vuln", "full")
EXECUTORS = ("codex", "opencode", "claude")
# Seconds kept before --deadline to stop the workflow and write the result.
DEFAULT_STOP_MARGIN_S = 120.0
CANCEL_GRACE_S = 30.0
PROGRESS_INTERVAL_S = 15.0
# The agents never see a real credential when a model socket is used.
PLACEHOLDER_KEY = "vigilo-headless-placeholder"
# Bounds on what the result carries: it is consumed by other services as untrusted data.
MAX_FINDINGS = 500
MAX_TEXT = 20_000
MAX_EVIDENCE = 16_000
MAX_HARNESS = 32_000
HARNESS_DIRNAME = "harnesses"
MAX_LIST_ITEMS = 50

# Temporal ApplicationError types the engine raises; anything else is reported as "other".
KNOWN_ERROR_TYPES = frozenset({
    "AuthenticationError", "PermissionError", "InvalidRequestError", "RequestTooLargeError",
    "ConfigurationError", "InvalidTargetError", "ExecutionLimitError", "ModelRefusalError",
    "StageFailedError", "ExecutionError", "OutputValidationError",
})
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_SEVERITY_ALIASES = {"informational": "info", "none": "info", "moderate": "medium"}
_STATUS_LABELS = ("Exploited", "Confirmed (harness)", "Potential", "Unconfirmed (Analysis)", "Unconfirmed")
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


class UsageError(Exception):
    """Invalid invocation (exit status 2)."""


# ---------------------------------------------------------------------------
# Arguments
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Options:
    source: Path
    output: Path
    preset: str = "vuln"
    run_id: str = ""
    deadline: float | None = None
    stop_margin: float = DEFAULT_STOP_MARGIN_S
    model_socket: Path | None = None
    pipeline_config: dict[str, Any] = field(default_factory=dict)
    temporal_cli: str = ""
    executor: str = "codex"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m src.headless",
        description="Run one Vigilo white-box assessment without the platform and write result.json.",
    )
    parser.add_argument("--source", required=True, help="Source tree to assess (only read)")
    parser.add_argument("--output", required=True, help="Directory for result.json and the working copy")
    parser.add_argument("--preset", default="vuln", choices=PRESETS,
                        help="vuln: code findings; full: plus supply-chain and integrity (no patches)")
    parser.add_argument("--run-id", default="", help="Identifier of this run (default: random)")
    parser.add_argument("--deadline", type=float, default=None,
                        help="Unix time by which the result must be written")
    parser.add_argument("--stop-margin", type=float, default=DEFAULT_STOP_MARGIN_S,
                        help="Seconds before --deadline at which the run is stopped (default 120)")
    parser.add_argument("--model-socket", default=None,
                        help="Unix socket of an OpenAI/Anthropic-compatible model endpoint")
    parser.add_argument("--pipeline-config", default="",
                        help="JSON object: max_concurrent_pipelines, leads_per_investigator, "
                             "findings_per_prover, investigation_followup_rounds")
    parser.add_argument("--temporal-cli", default="", help="Temporal CLI binary (default: $VIGILO_TEMPORAL_CLI)")
    parser.add_argument("--version", action="version", version=f"vigilo {vigilo_version()}")
    return parser


def parse_options(argv: Sequence[str] | None = None) -> Options:
    args = build_parser().parse_args(argv)
    source = Path(args.source).resolve()
    output = Path(args.output).resolve()
    if not source.is_dir():
        raise UsageError("--source must be a directory")
    if source == output or source in output.parents or output in source.parents:
        raise UsageError("--source and --output must not contain each other")
    run_id = args.run_id or f"headless-{uuid.uuid4().hex[:12]}"
    if not _ID.match(run_id):
        raise UsageError("--run-id may only contain letters, digits, '.', '_' and '-'")
    try:
        pipeline_config = json.loads(args.pipeline_config) if args.pipeline_config else {}
    except ValueError:
        raise UsageError("--pipeline-config must be a JSON object") from None
    if not isinstance(pipeline_config, dict):
        raise UsageError("--pipeline-config must be a JSON object")
    if args.deadline is not None and args.deadline - args.stop_margin <= time.time():
        raise UsageError("--deadline leaves no time for the assessment")
    model_socket = Path(args.model_socket) if args.model_socket else None
    if model_socket is not None and not model_socket.is_socket():
        raise UsageError("--model-socket is not a Unix socket")
    temporal_cli = args.temporal_cli or os.environ.get("VIGILO_TEMPORAL_CLI", "") or shutil.which("temporal") or ""
    if not temporal_cli or not os.access(temporal_cli, os.X_OK):
        raise UsageError("no Temporal CLI: pass --temporal-cli or set VIGILO_TEMPORAL_CLI")
    executor = os.environ.get("VIGILO_EXECUTOR", "codex").strip().lower() or "codex"
    if executor not in EXECUTORS:
        raise UsageError(f"VIGILO_EXECUTOR must be one of {', '.join(EXECUTORS)}")
    return Options(
        source=source, output=output, preset=args.preset, run_id=run_id, deadline=args.deadline,
        stop_margin=args.stop_margin, model_socket=model_socket, pipeline_config=pipeline_config,
        temporal_cli=temporal_cli, executor=executor,
    )


def vigilo_version() -> str:
    try:
        from importlib.metadata import version
        return version("vigilo")
    except Exception:  # noqa: BLE001 - a source checkout without installed metadata
        return "unknown"


# ---------------------------------------------------------------------------
# Model socket forwarding
# ---------------------------------------------------------------------------


class SocketForwarder:
    """Loopback TCP listener that pipes every connection to a Unix socket, byte for byte."""

    def __init__(self, socket_path: Path) -> None:
        self.socket_path = str(socket_path)
        self._server: asyncio.base_events.Server | None = None

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        return int(self._server.sockets[0].getsockname()[1])

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter) -> None:
        try:
            upstream_reader, upstream_writer = await asyncio.open_unix_connection(self.socket_path)
        except OSError as exc:
            logger.warning("model socket unavailable: %s", type(exc).__name__)
            client_writer.close()
            return
        await asyncio.gather(_pipe(client_reader, upstream_writer), _pipe(upstream_reader, client_writer))


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while chunk := await reader.read(65536):
            writer.write(chunk)
            await writer.drain()
    except (ConnectionError, OSError):
        pass
    finally:
        try:
            writer.close()
        except (ConnectionError, OSError):
            pass


PROXY_VARIABLES = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")


def prepare_agent_home(executor: str) -> None:
    """The Codex CLI refuses to start when $CODEX_HOME does not exist (e.g. on a fresh private /tmp)."""
    if executor == "codex":
        home = os.environ.get("CODEX_HOME") or str(Path.home() / ".codex")
        Path(home).mkdir(mode=0o700, parents=True, exist_ok=True)


def configure_model_endpoint(executor: str, base_url: str, repo_root: Path) -> None:
    """Point the chosen agent CLI at ``base_url`` (loopback forwarder) with a placeholder key.

    The model is reached only through the socket, so proxy settings (e.g. injected by a Docker client
    configuration) are dropped: they could only misroute the loopback requests.
    """
    for name in PROXY_VARIABLES:
        os.environ.pop(name, None)
    os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"
    if executor == "codex":
        os.environ["CODEX_BASE_URL"] = f"{base_url}/v1"
        os.environ.setdefault("CODEX_API_KEY", PLACEHOLDER_KEY)
        render_codex_config(repo_root)
    elif executor == "opencode":
        os.environ["LITELLM_BASE_URL"] = base_url
        os.environ.setdefault("LITELLM_API_KEY", PLACEHOLDER_KEY)
    else:
        os.environ["ANTHROPIC_BASE_URL"] = base_url
        os.environ.setdefault("ANTHROPIC_API_KEY", PLACEHOLDER_KEY)


def render_codex_config(repo_root: Path) -> None:
    """Render $CODEX_HOME/config.toml (the container entrypoint does this on the platform)."""
    script = repo_root / "scripts" / "config_codex.sh"
    template = repo_root / "configs" / "codex.template.toml"
    subprocess.run(["bash", str(script), str(template)], check=True, stdout=subprocess.DEVNULL,  # noqa: S603
                   env=dict(os.environ))


# ---------------------------------------------------------------------------
# Running the workflow
# ---------------------------------------------------------------------------


@dataclass
class RunState:
    status: str = "failed"           # completed | partial | failed
    reason: str | None = None        # time_limit | workflow_failed | setup_failed
    error_type: str | None = None
    failed_stage: str | None = None
    progress: dict[str, Any] = field(default_factory=dict)
    started: float = field(default_factory=time.time)


def prepare_workspace(options: Options) -> Path:
    """Copy the source into ``<output>/work/repo``; links are copied as links, never followed.

    The source is untrusted. Its ``.git`` folders are not copied: their config and hooks would run with the git
    commands the run executes (the workflow initialises a fresh repository). Its top-level ``deliverables``
    is not copied either: results are only read from this run's own output folder.
    """
    work = options.output / "work"
    if work.exists():
        raise UsageError(f"{work} already exists; use an empty --output")
    repo = work / "repo"
    top = os.path.realpath(options.source)

    def ignore(directory: str, names: list[str]) -> set[str]:
        skipped = {name for name in names if name == ".git"}
        if os.path.realpath(directory) == top and "deliverables" in names:
            skipped.add("deliverables")
        return skipped

    shutil.copytree(options.source, repo, symlinks=True, ignore=ignore)
    return repo


def isolate_git(work: Path, env: MutableMapping[str, str]) -> None:
    """Keep every git command of the run (preflight, checkpoints, agents) on the repository the workflow creates.

    The copy is untrusted. Git discovery would otherwise accept a planted bare-repository layout (``HEAD``,
    ``objects/``, ``refs/``, ``config``): the workflow would skip its ``git init`` and that config (e.g.
    ``core.fsmonitor``) would run commands. ``safe.bareRepository=explicit`` refuses such repositories at any depth;
    the ceiling stops discovery from leaving the work folder.
    """
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY"):
        env.pop(name, None)
    env["GIT_CEILING_DIRECTORIES"] = os.path.realpath(work)
    count = int(env.get("GIT_CONFIG_COUNT", "0") or "0")
    env[f"GIT_CONFIG_KEY_{count}"] = "safe.bareRepository"
    env[f"GIT_CONFIG_VALUE_{count}"] = "explicit"
    env["GIT_CONFIG_COUNT"] = str(count + 1)


def run_deliverables(options: Options) -> Path:
    """Where the workflow writes this run's deliverables (``repo/deliverables`` links here)."""
    return options.output / "work" / "run" / "deliverables"


def workflow_input(options: Options, repo: Path) -> dict[str, Any]:
    return {
        "web_url": "",  # code-only: no running target
        "repo_path": str(repo),
        "workflow_id": options.run_id,
        "session_id": options.run_id,
        "output_path": str(options.output / "work" / "run"),
        "stages": {"preset": options.preset, "run_remediation": False},
        "pipeline_config": options.pipeline_config,
    }


async def run_workflow(options: Options, repo: Path, *, activities: Sequence[Any] | None = None) -> RunState:
    """Run WhiteboxEngineWorkflow on a private Temporal dev server until done or the deadline."""
    from temporalio.client import WorkflowFailureError
    from temporalio.testing import WorkflowEnvironment
    from temporalio.worker import Worker

    from src.temporal.worker import ALL_ACTIVITIES, ALL_WORKFLOWS
    from src.temporal.whitebox_workflow import WhiteboxEngineWorkflow

    state = RunState()
    task_queue = f"vigilo-headless-{options.run_id}"
    # The Temporal server needs a user name; a container UID without a passwd entry has none.
    os.environ.setdefault("USER", "vigilo")
    async with await WorkflowEnvironment.start_local(
        dev_server_existing_path=options.temporal_cli, dev_server_log_level="error", ui=False,
    ) as env:
        async with Worker(
            env.client, task_queue=task_queue, workflows=ALL_WORKFLOWS,
            activities=list(activities if activities is not None else ALL_ACTIVITIES),
            max_heartbeat_throttle_interval=timedelta(seconds=2),
        ):
            handle = await env.client.start_workflow(
                WhiteboxEngineWorkflow.run, workflow_input(options, repo),
                id=options.run_id, task_queue=task_queue,
            )
            poller = asyncio.create_task(_poll_progress(handle, options.output, state))
            budget = None if options.deadline is None else options.deadline - options.stop_margin - time.time()
            try:
                result = await asyncio.wait_for(handle.result(), timeout=budget)
                state.status = "completed"
                if isinstance(result, dict):
                    state.progress = result
            except asyncio.TimeoutError:
                state.status, state.reason = "partial", "time_limit"
                await _stop(handle)
            except WorkflowFailureError as exc:
                state.status, state.reason = "failed", "workflow_failed"
                state.error_type = _error_type(exc)
                state.failed_stage = _clean_stage(state.progress.get("current_phase"))
                logger.error("assessment failed: %s", _error_message(exc))
            finally:
                poller.cancel()
                await asyncio.gather(poller, return_exceptions=True)
    return state


async def _stop(handle: Any) -> None:
    """Cancel the workflow at the deadline; terminate it if it does not stop in time."""
    try:
        await handle.cancel()
        await asyncio.wait_for(handle.result(), timeout=CANCEL_GRACE_S)
    except Exception:  # noqa: BLE001 - cancelled, failed or still running: terminate below
        pass
    try:
        await handle.terminate(reason="headless deadline")
    except Exception:  # noqa: BLE001 - already closed
        pass


async def _poll_progress(handle: Any, output: Path, state: RunState) -> None:
    while True:
        try:
            snapshot = await handle.query("get_progress")
            if isinstance(snapshot, dict):
                state.progress = snapshot
                write_json(output / PROGRESS_FILE, progress_document(snapshot))
        except Exception:  # noqa: BLE001 - query while a task is in flight or after close
            pass
        await asyncio.sleep(PROGRESS_INTERVAL_S)


def progress_document(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Identifiers and counters only (the snapshot also carries error text)."""
    usage = usage_from(snapshot)
    return {
        "schema": "vigilo.headless.progress/v1",
        "phase": _clean_stage(snapshot.get("current_phase")),
        "agent": _clean_stage(snapshot.get("current_agent")),
        "elapsed_ms": _int(snapshot.get("elapsed_ms")),
        **usage,
        "updated_at": int(time.time()),
    }


def _error_type(exc: BaseException) -> str:
    from temporalio.exceptions import ApplicationError

    found: str | None = None
    current: BaseException | None = exc
    for _ in range(12):
        if current is None:
            break
        if isinstance(current, ApplicationError) and current.type:
            found = current.type  # innermost wins
        current = getattr(current, "cause", None) or current.__cause__
    return found if found in KNOWN_ERROR_TYPES else "other"


def _error_message(exc: BaseException) -> str:
    from src.temporal.engine_common import unwrap_error
    return unwrap_error(exc)


def _clean_stage(value: Any) -> str | None:
    return value if isinstance(value, str) and re.fullmatch(r"[a-z][a-z0-9_-]{0,40}", value) else None


# ---------------------------------------------------------------------------
# Building the result
# ---------------------------------------------------------------------------


def usage_from(snapshot: dict[str, Any]) -> dict[str, Any]:
    metrics = snapshot.get("agent_metrics") or {}
    totals = {"agent_runs": len(snapshot.get("completed_agents") or []), "turns": 0,
              "input_tokens": 0, "output_tokens": 0, "reported_cost_usd": 0.0}
    for value in metrics.values() if isinstance(metrics, dict) else []:
        if not isinstance(value, dict):
            continue
        totals["turns"] += _int(value.get("num_turns"))
        totals["input_tokens"] += _int(value.get("input_tokens"))
        totals["output_tokens"] += _int(value.get("output_tokens"))
        cost = value.get("cost_usd")
        if isinstance(cost, (int, float)) and not isinstance(cost, bool) and cost > 0:
            totals["reported_cost_usd"] += float(cost)
    totals["reported_cost_usd"] = round(totals["reported_cost_usd"], 6)
    return totals


def build_result(options: Options, state: RunState) -> dict[str, Any]:
    """Fold the run's deliverables into the result document.

    Uses findings_index.json when the review stage wrote it, else folds the ledger
    directly (a run stopped early). The critic's annotations
    (findings_critique.json) decide severity, exclusion and duplicates, as in the
    platform's own report.
    """
    from src.pipeline.ledger import Ledger, build_findings_index, coverage_summary

    deliverables = run_deliverables(options)
    index = _load_json(deliverables / "findings_index.json")
    if not isinstance(index, dict):
        index = build_findings_index(Ledger(deliverables)) if deliverables.is_dir() else {"by_type": {}}
    critique = _load_json(deliverables / "findings_critique.json")
    annotations = critique.get("annotations") if isinstance(critique, dict) else None
    reviewed = isinstance(annotations, dict)
    findings, excluded = fold_findings(index, annotations if reviewed else {}, deliverables)
    try:
        coverage = coverage_summary(Ledger(deliverables)) if deliverables.is_dir() else {}
    except Exception:  # noqa: BLE001 - an unreadable ledger still yields a result
        coverage = {}
    status = state.status
    return {
        "schema": RESULT_SCHEMA,
        "vigilo_version": vigilo_version(),
        "run_id": options.run_id,
        "preset": options.preset,
        "status": status,
        "reason": state.reason,
        "error": {"type": state.error_type, "stage": state.failed_stage} if status == "failed" else None,
        "reviewed": reviewed,
        "summary": summary_text(status, state.reason, findings, excluded, reviewed),
        "findings": findings,
        "excluded": excluded,
        "accepted_risks": accepted_risks_summary(_load_json(deliverables / "accepted_risks_report.json")),
        "coverage": {k: coverage[k] for k in ("leads_total", "leads_open", "findings_total", "outcomes")
                     if k in coverage},
        "usage": usage_from(state.progress),
        "duration_ms": int((time.time() - state.started) * 1000),
    }


def accepted_risks_summary(report: Any) -> dict[str, Any] | None:
    """The repository's accepted risks and what they matched (None without the file)."""
    if not isinstance(report, dict):
        return None
    entries = []
    for e in report.get("entries") if isinstance(report.get("entries"), list) else []:
        if not isinstance(e, dict) or not _text(e.get("id"), 64):
            continue
        entries.append({
            "id": _text(e.get("id"), 64),
            "title": _text(e.get("title"), 500),
            "reference": _text(e.get("reference"), 1000),
            "review_by": _text(e.get("review_by"), 20),
            "review_overdue": e.get("review_overdue") is True,
            "matched": [_text(m.get("id"), 64) for m in e.get("matched_findings") or []
                        if isinstance(m, dict) and m.get("id")][:MAX_FINDINGS],
        })
    problems = report.get("problems") if isinstance(report.get("problems"), list) else []
    return {"source": _text(report.get("source"), 200), "entries": entries[:MAX_FINDINGS],
            "problems": [p for p in (_text(x, 1000) for x in problems[:MAX_FINDINGS]) if p]}


def fold_findings(index: dict[str, Any], annotations: dict[str, Any],
                  deliverables: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    included: list[dict[str, Any]] = []
    excluded: list[dict[str, Any]] = []
    by_type = index.get("by_type") if isinstance(index.get("by_type"), dict) else {}
    for kind, entries in by_type.items():
        for entry in entries if isinstance(entries, list) else []:
            if not isinstance(entry, dict):
                continue
            finding = normalise_finding(str(kind), entry, annotations, deliverables)
            if finding is None:
                continue
            if entry.get("status") == "suppressed":
                excluded.append(_excluded(finding, "suppressed_by_verdict"))
            elif entry.get("status") == "accepted":
                # Matched to an entry of the repository's .vigilo/accepted-risks.yml.
                excluded.append(_excluded(finding, "accepted_risk",
                                          accepted_risk=_text(entry.get("accepted_risk"), 64)))
            elif finding.pop("_include", True) is False:
                excluded.append(_excluded(finding, "excluded_by_review"))
            else:
                included.append(finding)
    findings = _collapse_groups(included, excluded)
    findings.sort(key=lambda f: (_SEVERITY_RANK.get(f["severity"], 5), f["id"]))
    return findings[:MAX_FINDINGS], excluded[:MAX_FINDINGS]


def normalise_finding(kind: str, entry: dict[str, Any], annotations: dict[str, Any],
                      deliverables: Path) -> dict[str, Any] | None:
    fid = _text(entry.get("ID") or entry.get("id"), 64)
    if not fid:
        return None
    note = annotations.get(fid) if isinstance(annotations.get(fid), dict) else {}
    original = _severity(entry.get("severity_proven") or entry.get("severity"))
    severity = _severity(note.get("severity_adjusted")) if note.get("severity_adjusted") else original
    status = entry.get("status") if entry.get("status") in ("exploited", "potential", "unconfirmed") else None
    finding: dict[str, Any] = {
        "id": fid,
        "kind": "chain" if kind == "chain" else kind if kind in ("supply_chain", "integrity") else "code",
        "category": _text(entry.get("category") or entry.get("vulnerability_type") or kind, 64),
        "title": _text(entry.get("title") or entry.get("package") or fid, 500),
        "severity": severity,
        "severity_original": original,
        "confidence": _text(entry.get("confidence"), 20),
        "status": status,
        "status_label": _status_label(note.get("status_adjusted"), status, entry.get("harness_confirmed")),
        "verdict": _text(entry.get("verdict"), 30),
        "verdict_summary": _text(entry.get("verdict_summary"), MAX_TEXT),
        "description": _text(entry.get("description") or entry.get("notes") or entry.get("summary"), MAX_TEXT),
        "file": _text(entry.get("file"), 1000),
        "line": _line(entry.get("line")),
        "cwe": _text(entry.get("cwe"), 20),
        "entry_point": _text(entry.get("entry_point"), 1000),
        "source": _text(entry.get("source"), 1000),
        "sink": _text(entry.get("sink"), 1000),
        "witness": _text(entry.get("witness"), MAX_TEXT),
        "preconditions": _strings(note.get("preconditions") or entry.get("preconditions")),
        "attack_path": _strings(entry.get("attack_path")),
        "chain_components": _strings(entry.get("chain_components")),
        "harness_confirmed": entry.get("harness_confirmed") if isinstance(entry.get("harness_confirmed"),
                                                                           bool) else None,
        "review": {
            "confidence": _text(note.get("confidence"), 30),
            "reachability": _text(note.get("reachability"), 40),
            "possible_false_positive": note.get("possible_false_positive") is True,
            "conditional_on": _text(note.get("conditional_on"), 1000),
            "framing_correction": _text(note.get("framing_correction"), 2000),
            "rationale": _text(note.get("rationale"), 4000),
        } if note else None,
        "group_id": _text(note.get("group_id"), 100),
        "evidence": _evidence(deliverables, entry.get("evidence_ref"), fid),
        "harness": _harness(deliverables, entry.get("harness_path")),
        "duplicates": [],
        "_include": note.get("include_in_report", True) is not False,
    }
    return finding


def _collapse_groups(included: list[dict[str, Any]], excluded: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One finding per critic ``group_id``: the most severe (then lowest ID) represents the group."""
    groups: dict[str, list[dict[str, Any]]] = {}
    kept: list[dict[str, Any]] = []
    for finding in included:
        if finding["group_id"]:
            groups.setdefault(finding["group_id"], []).append(finding)
        else:
            kept.append(finding)
    for members in groups.values():
        members.sort(key=lambda f: (_SEVERITY_RANK.get(f["severity"], 5), f["id"]))
        head, rest = members[0], members[1:]
        head["duplicates"] = [m["id"] for m in rest]
        kept.append(head)
        excluded.extend(_excluded(m, "duplicate", duplicate_of=head["id"]) for m in rest)
    return kept


def _excluded(finding: dict[str, Any], reason: str, **extra: Any) -> dict[str, Any]:
    return {"id": finding["id"], "title": finding["title"], "severity": finding["severity"],
            "reason": reason, **extra}


def summary_text(status: str, reason: str | None, findings: list[dict[str, Any]],
                 excluded: list[dict[str, Any]], reviewed: bool) -> str:
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
    breakdown = ", ".join(f"{counts[s]} {s}" for s in _SEVERITY_RANK if counts.get(s))
    head = {
        "completed": "Vigilo white-box review completed.",
        "partial": "Vigilo white-box review stopped at its time limit; results cover the work done so far.",
        "failed": "Vigilo white-box review failed; results cover the work recorded before the failure.",
    }.get(status, "Vigilo white-box review.")
    body = f" {len(findings)} finding(s) reported" + (f" ({breakdown})" if breakdown else "") + "."
    if excluded:
        body += (f" {len(excluded)} finding(s) excluded as refuted, out of report scope, duplicate "
                 "or an accepted risk of the repository.")
    if not reviewed:
        body += " The adversarial review step did not run, so severities are the agents' own."
    return head + body


def _status_label(adjusted: Any, status: str | None, harness: Any) -> str | None:
    if isinstance(adjusted, str) and adjusted in _STATUS_LABELS:
        return adjusted
    if status == "exploited":
        return "Exploited"
    if status == "potential":
        return "Confirmed (harness)" if harness is True else "Potential"
    if status == "unconfirmed":
        return "Unconfirmed (Analysis)"
    return None


def _evidence(deliverables: Path, ref: Any, finding_id: str) -> str | None:
    """The finding's evidence write-up, read only from deliverables/evidence/."""
    from src.pipeline.ledger import EVIDENCE_DIRNAME

    name = Path(ref).name if isinstance(ref, str) and ref else f"{re.sub(r'[^A-Za-z0-9_.-]', '_', finding_id)}.md"
    data = _read_deliverable(deliverables, EVIDENCE_DIRNAME, name, MAX_EVIDENCE)
    if data is None:
        return None
    text = data[:MAX_EVIDENCE].decode("utf-8", errors="replace")
    return text + ("\n[truncated]" if len(data) > MAX_EVIDENCE else "")


def _harness(deliverables: Path, ref: Any) -> dict[str, Any] | None:
    """The prover's harness script (``harness_path``), read only from deliverables/harnesses/."""
    if not isinstance(ref, str) or not ref.strip():
        return None
    name = Path(ref.strip()).name
    data = _read_deliverable(deliverables, HARNESS_DIRNAME, name, MAX_HARNESS)
    if data is None:
        return None
    suffix = Path(name).suffix.lstrip(".").lower()
    return {
        "name": _text(name, 200),
        "language": suffix if re.fullmatch(r"[a-z0-9+]{1,10}", suffix) else None,
        "code": data[:MAX_HARNESS].decode("utf-8", errors="replace"),
        "truncated": len(data) > MAX_HARNESS,
    }


def _read_deliverable(deliverables: Path, dirname: str, name: str, limit: int) -> bytes | None:
    """Up to ``limit + 1`` bytes of a regular file directly in ``deliverables/<dirname>/``.

    ``deliverables`` itself is a link the workflow creates to the run's output folder (it removes whatever
    the source had there first). The agents write the folders inside it, so neither ``<dirname>`` nor the
    file may be a link: the checks use lstat and the opened descriptor, not resolved paths.
    """
    if name in ("", ".", ".."):
        return None
    try:
        folder = deliverables.resolve() / dirname
        if not stat.S_ISDIR(os.lstat(folder).st_mode):
            return None
        fd = os.open(folder / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        chunks, remaining = [], limit + 1
        while remaining > 0 and (chunk := os.read(fd, min(remaining, 65536))):
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)


def _severity(value: Any) -> str:
    text = str(value or "medium").strip().lower()
    text = _SEVERITY_ALIASES.get(text, text)
    return text if text in _SEVERITY_RANK else "medium"


def _text(value: Any, limit: int) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    text = text.strip()
    if not text:
        return None
    return text if len(text) <= limit else text[:limit] + " [truncated]"


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return []
    return [t for t in (_text(v, 2000) for v in value[:MAX_LIST_ITEMS]) if t]


def _line(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip()) or None
    return None


def _int(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _load_json(path: Path) -> Any:
    try:
        if path.is_symlink() or not path.is_file():
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def write_json(path: Path, document: dict[str, Any]) -> None:
    """Atomic write, readable only by the run's user."""
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(document, handle, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


async def run(options: Options, *, activities: Sequence[Any] | None = None) -> dict[str, Any]:
    options.output.mkdir(parents=True, exist_ok=True)
    state = RunState()
    repo = options.output / "work" / "repo"
    forwarder: SocketForwarder | None = None
    try:
        repo = prepare_workspace(options)
        isolate_git(repo.parent, os.environ)
        prepare_agent_home(options.executor)
        if options.model_socket is not None:
            forwarder = SocketForwarder(options.model_socket)
            port = await forwarder.start()
            configure_model_endpoint(options.executor, f"http://127.0.0.1:{port}", Path(__file__).resolve().parents[1])
        state = await run_workflow(options, repo, activities=activities)
    except UsageError:
        raise
    except Exception as exc:  # noqa: BLE001 - every failure still yields a result document
        state.status, state.reason = "failed", "setup_failed"
        state.error_type = type(exc).__name__ if type(exc).__name__ in KNOWN_ERROR_TYPES else "other"
        logger.exception("headless assessment could not run")
    finally:
        if forwarder is not None:
            await forwarder.close()
    result = build_result(options, state)
    write_json(options.output / RESULT_FILE, result)
    return result


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, stream=sys.stderr,
                        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    try:
        options = parse_options(argv)
        result = asyncio.run(run(options))
    except UsageError as exc:
        print(f"vigilo headless: {exc}", file=sys.stderr)
        return 2
    logger.info("assessment %s: %d findings, %d excluded", result["status"],
                len(result["findings"]), len(result["excluded"]))
    return 1 if result["status"] == "failed" else 0


if __name__ == "__main__":
    sys.exit(main())
