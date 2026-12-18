# Headless white-box mode

`python -m src.headless` runs one white-box assessment of a source tree without the web UI, API, database or a Temporal
deployment, and writes a machine-readable result. It runs the same `WhiteboxEngineWorkflow` as the platform: survey,
plan, investigate, prove, critique, findings index. Other services use it to run Vigilo as a scan engine.

```bash
python -m src.headless --source /input --output /output \
    [--preset vuln|full] [--run-id ID] [--deadline EPOCH] [--stop-margin 120] \
    [--model-socket /relay/model.sock] [--pipeline-config '{"max_concurrent_pipelines": 2}'] \
    [--temporal-cli /usr/local/bin/temporal]
```

| Option | Meaning |
| --- | --- |
| `--source` | Repository to review. Only read. It is copied into `<output>/work/repo`, keeping symlinks as links, and the agents work on that copy. Its `.git` folders and its top-level `deliverables` are not copied: the run starts a fresh repository and reads results only from its own output. |
| `--output` | Writable directory for `result.json`, `progress.json` and the run's working files. |
| `--preset` | `vuln` (code findings) or `full` (also supply-chain and integrity). Patch generation is always off. |
| `--deadline`, `--stop-margin` | Unix time at which the caller stops waiting. Vigilo cancels the workflow `--stop-margin` seconds before it and reports what the ledger holds as `partial`. |
| `--model-socket` | Unix socket serving an OpenAI/Anthropic-compatible model endpoint. A loopback forwarder carries the agent CLI's HTTP to it, so the assessment can run with no network. The CLI gets only a placeholder key; the caller's side of the socket holds the real credential. Proxy variables are dropped. |
| `--pipeline-config` | JSON overrides of the workflow's pipeline settings (parallel agents, batch sizes, follow-up rounds). |
| `--temporal-cli` | The `temporal` CLI binary (default `$VIGILO_TEMPORAL_CLI`). A private dev server runs on loopback for this one assessment and stops with it. |

The agent CLI comes from `VIGILO_EXECUTOR` (`codex`, `claude`, `opencode`) and its usual model settings (for example
`CODEX_*_MODEL`, `CODEX_WIRE_API`). Exit status: `0` completed or partial, `1` failed, `2` invalid invocation.

## Output

`progress.json` (`vigilo.headless.progress/v1`) is refreshed every 15 seconds. It holds the stage, the agent and
counters only, never content.

`result.json` (`vigilo.headless.result/v1`) is written atomically with mode `0600` on every exit path once the arguments
are valid:

| Field | Content |
| --- | --- |
| `status`, `reason`, `error` | `completed`, `partial` (`time_limit`) or `failed`. A failure carries the workflow's error type and stage, both from a fixed allowlist. |
| `findings` | The findings in the report, sorted by severity. Each has an id, kind, category, title, severity (and the original severity if the critic changed it), confidence, proof status and verdict, file and line, CWE, entry point, source and sink, witness, preconditions, attack path, chain components, the critic's review (`possible_false_positive`, `conditional_on`, `framing_correction`, reachability, rationale), up to 16 KB of evidence from `deliverables/evidence/`, the prover's harness script as `harness` (`name`, `language`, `code` up to 32 KB, `truncated`; read only from `deliverables/harnesses/`), and the ids it absorbed as duplicates. |
| `excluded` | Findings left out, with the reason: `suppressed_by_verdict`, `excluded_by_review`, `duplicate` (with `duplicate_of`) or `accepted_risk` (with `accepted_risk`, the entry of the repository's `.vigilo/accepted-risks.yml` it matched, see [assessment options](assessment-options.md#accepted-risks)). |
| `accepted_risks` | `null` unless the repository has `.vigilo/accepted-risks.yml`. Otherwise its `source`, every entry (`id`, `title`, `reference`, `review_by`, `review_overdue`, `matched`: the IDs of the findings it matched, empty when none did) and the `problems` found with the file or the matches. |
| `reviewed`, `coverage` | Whether the critic ran. Leads total and open, findings total, outcomes. |
| `usage`, `duration_ms` | Agent runs, turns and tokens as Vigilo recorded them. |

Text fields are bounded. Treat every field as untrusted: it is derived from model output about untrusted code.

## In a container

The image contains the `temporal` CLI, pinned by version and sha256 in the [Dockerfile](../Dockerfile). A
locked-down run:

```bash
docker run --rm --network none --read-only --tmpfs /tmp:rw,nosuid,nodev,size=2g,mode=1777 \
  --cap-drop ALL --security-opt no-new-privileges --user 1000:1000 \
  -e HOME=/tmp -e CODEX_HOME=/tmp/.codex -e VIGILO_EXECUTOR=codex -e CODEX_WIRE_API=responses \
  -e CODEX_SMALL_MODEL=<model> -e CODEX_MEDIUM_MODEL=<model> -e CODEX_LARGE_MODEL=<model> \
  -v "$PWD/src-tree:/source:ro" -v "$PWD/out:/output" -v "$PWD/relay:/relay:ro" \
  --workdir /app --entrypoint python3 vigilo:local \
  -m src.headless --source /source --output /output --model-socket /relay/model.sock
```

The caller serves `/relay/model.sock`, forwards only the inference routes and injects the key. Without
`--model-socket`, the CLI uses its normal endpoint settings and needs network access.

## Tests

`tests/test_headless.py` covers result folding, critic suppression and duplicates, normalisation, evidence confinement,
options, the socket forwarder, and three real workflow runs on a private Temporal dev server. Only the agent activity is
faked; all other activities are real. The three runs check a completed run, a deadline that gives `partial`, and a
refusal that gives `failed`. Those tests need the `temporal` CLI:

```bash
VIGILO_TEMPORAL_CLI=/path/to/temporal uv run --frozen --all-extras --with pytest --with pytest-asyncio \
  pytest tests/test_headless.py
```
