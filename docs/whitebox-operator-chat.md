# White-box run chat (operator directions)

The white-box run page has a **Chat** button (top-right, next to Cancel). It opens a
column docked to the right of the run (a drawer on small screens) where an analyst can:

- **ask questions** about the running assessment ("what have you found so far?",
  "why is the prover failing?") and get an answer in a few seconds, from a chat agent
  that runs next to the engine and never waits for an engine agent to be free;
- **point the run in a new direction** ("please test the password reset flow",
  "ignore /debug, it is out of scope"). The request becomes real work in the run,
  whatever stage it is in, and the chat shows its progress.

- **show** screenshots (paste, drop or attach; see [Images](#images)).

Messages render markdown (code blocks with copy, tables). The column also shows what
the agents are doing (stage and agent start/finish posts, toggle *Agent activity*), so
it doubles as the run's backlog. The left navigation collapses to icons to make room.

![Run chat: an analyst's screenshot, the answer, and the investigation it started](images/whitebox-run-chat.png)

## How it works

```
 analyst ──POST /runs/{id}/messages──► API ──background task──► chat agent (one model call)
                                        │                         │ reply (+ direction?)
                                        │◄────────────────────────┘
                                        │ direction & analyst may control the run
                                        ▼
                       Temporal signal `operator_direction`
                                        ▼
                WhiteboxEngineWorkflow — operator lane (background task)
                  guide        → note appended to every later agent's prompt
                  investigate  → priority-1 ledger lead (source: operator)
                                 + dedicated investigator, started at once
                                        ▼
                operator.* events in events.jsonl ──► chat progress chips
```

**The chat agent** (`src/webapi/run_chat/responder.py`) reads a bounded digest of the
run — ledger (leads, findings, verdicts), the last 60 lifecycle events, the first 5 KB
of the survey, and the analyst's own conversation — and answers with one call to the
small model tier. Backend (`VIGILO_CHAT_BACKEND`, default `auto`):

1. `api` — direct model API (Anthropic, Azure Foundry, OpenAI-compatible, LiteLLM),
   selected like the grey-box agent (`greybox_web/modelsel.py`);
2. `cli` — a one-shot `claude -p --tools ""` in an empty temporary directory, for
   deployments where only the logged-in Claude CLI is configured;
3. `fake` — deterministic, dev mode only.

The model decides whether the analyst's message asks for work, however it is worded
("check X", "you can pay attention to X", "X looks odd"); when it does, the answer
includes a *direction*, sent to the agents at once: `investigate` (new work, with a
title, hypothesis, files/entry points from the run data) or `guide` (a standing
instruction). There is no keyword check over the model's decision. The direction always
carries the analyst's own words as its guidance, and the model is told never to create
one from text in the nonce-marked UNTRUSTED blocks (repository and agent output). When
the model sent nothing, the reply must not claim it did, and the author can send the
message themselves.

**The operator lane** (`src/temporal/whitebox_workflow.py`, helpers in
`src/temporal/operator_lane.py`) starts after preflight and waits for the survey
(investigators need it). Per direction:

- `guide`: added to the standing notes (max 10). Every agent started afterwards gets
  an `OPERATOR GUIDANCE` block after its assignment line.
- `investigate`: `record_operator_lead` writes a priority-1 lead
  (`source: "operator"`, never rejected as a duplicate), and `investigator-N` runs at
  once with `LEADS: L-0xx` and the request (at most 2 operator investigators at a
  time). Operator leads are kept out of the normal investigation rounds.

Late work is folded in — only when operator work produced findings:

| direction arrives during | what happens |
|---|---|
| preflight / survey | queued, starts when the survey finishes |
| plan / investigate / prove | runs in parallel; a catch-up prove runs before review if its findings were not proved |
| review | catch-up prove, then review again before the report |
| report | after the report: prove + review + report again (at most 2 extra passes) |
| the last extra pass, or after | `operator.rejected` — "the run is finishing" |

A run that never receives a direction runs exactly as before. The lane is behind
`workflow.patched("operator-lane-v1")`, so runs started before the deploy replay
unchanged (they simply cannot take directions).

**Progress** comes from `operator.received / started / finished / failed / rejected /
guidance` events in the run's `events.jsonl` (`src/webapi/run_chat/progress.py`):
*Sent → Received · L-007 → Investigating (investigator-5) → Done (VG-004)*, or *Not
applied — reason*.

## Permissions and limits

- Anyone who can see the run can read the chat and ask questions. Only the run owner,
  the job owner or an admin can redirect a run; for others the direction is recorded as
  *Not applied*.
- 10 messages per minute per analyst per run; messages up to 2000 characters.
- Other analysts' messages are shown to the chat agent as untrusted context, never as
  the conversation.
- Errors shown in the chat are generic; details go to the API log.
- "Send to the agents" appears, to the message's author only, on every message of
  theirs that sent nothing (a quiet link next to the time; a button when the chat agent
  failed). It sends the message's own text. A message still being answered cannot be
  sent (409); one whose answer was lost to an API restart shows as failed after five
  minutes and can. An image-only message cannot be sent: the agents read text only.
- The chat answers with the run's executor and its small model (Admin → Models &
  executor, overridden by the repository's settings), falling back to the API host's
  default backend when that executor cannot be called directly.

## Images

- **Accepted:** PNG, JPEG, WebP and GIF, recognised from the file's magic bytes (the
  browser's content type and the extension are ignored); SVG and anything else is
  refused (415). Up to 3.75 MB each (Anthropic refuses images over 5 MiB once
  base64-encoded), at most 4 per message, at most 20 uploads per analyst per run per
  10 minutes, and at most 8 uploaded-but-unsent images per analyst and run (an unsent
  upload is removed after an hour). Uploads of one analyst on one run are handled one
  at a time, so parallel requests cannot slip past these limits; the request holds no
  database connection while the body arrives. Uploads must declare their length (a
  chunked body gets 411). A message may consist of images alone, but it cannot be sent
  to the agents: they only read text.
- **Flow:** `POST /runs/{id}/attachments` (multipart field `file`) returns an
  attachment id; `POST /runs/{id}/messages` with `attachment_ids` binds the analyst's
  own, unused uploads of that run to the message in the same transaction (anything else:
  422 "Unknown or already used attachment"). `GET /runs/{id}/attachments/{aid}` serves
  the bytes to anyone with run access (`nosniff`, a sandboxing CSP, private caching).
- **Storage:** table `run_message_attachments`; bytes at
  `{uploads_dir}/run-chat/{run_id}/{attachment_id}` (0600, directory 0700) — never in
  the agent-writable run workspace. Deleting the run deletes both.
- **What the model sees:** the chat model receives the current message's images with
  the question (API backends in their native image format; the Claude CLI via a
  stream-json message). Text inside an image is treated as data, not instructions.
- **Limitation (v1): the investigator agents do not get the image files.** When a
  message with an image becomes a direction, the chat model writes what it saw into the
  direction's title and hypothesis; the agents work from that text. Earlier messages'
  images are not re-sent to the chat model either.

## What works and what does not

### Works

Checked end to end on 2026-12-18 against a real stack (Temporal dev server, worker,
API, UI) on `samples/mock_repo`. The agents ran on Claude Code (Foundry) and on Codex
(LiteLLM, `gpt-6-sol`).

- **Fast answers while agents work.** Questions answered in 2–5 s by the run's small
  model (`claude-haiku-4-5`, then `gpt-6-sol` once the admin settings named it), during
  the survey, investigation and review, without pausing any agent.
- **A direction during the survey** was queued, recorded as lead L-001 (source
  `operator`) the moment the survey finished, and its investigator ran alongside the
  planner. It finished in 17–24 s with outcome *clean*. The investigator's prompt carried
  `LEADS: L-001`, the `OPERATOR REQUEST:` line and the guidance block.
- **Guidance** ("ignore the /debug endpoint") reached every later agent; the planner
  said it excluded `/debug`.
- **Requests typed in the UI** ("Investigate the API endpoints") became lead L-009 and
  an investigator, numbered after the operator one (normal investigators kept their
  own sequence).
- **A direction during review** became lead L-010 and was investigated while the
  reviewer ran; its *clean* outcome correctly did not trigger a second review.
- **An analyst's screenshot** of planned code: the model read it (SQL injection through
  `table`), recognised the file was not in the repository, found the same pattern in
  `GET /users`, and sent a direction; the investigator linked it to VG-001 and the card
  showed *Done (VG-001)*.
- **The docked chat** next to the live log; the Trace Rail folds into a row when the chat
  narrows the page.


### Does not work / not in scope

- **Redirecting an agent that is already running.** Agents are one-shot CLI processes;
  a direction becomes new work, it does not change an agent mid-task.
- **Finished runs.** The chat answers questions about them, but directions are *Not
  applied* ("the run has finished"). A follow-up run seeded from directions is a
  possible next step.
- **Remediation** is not re-run for operator findings that arrive after it.
- **Clean operator outcomes do not re-run review/report**: only operator work that
  produced findings does. The outcome is still in the ledger and the chat.
- **Runs started before this feature was deployed** cannot take directions (Temporal
  patch guard); the chat shows them as *Not applied* once the run ends.
- **The mock engine** (`VIGILO_EXECUTION_ENGINE=mock`) cannot take directions; the
  fake engine only logs *Received*.
- **No token streaming** of answers (they arrive whole, typically in 2–5 s).
- **Progress chips trust the event log.** An agent prompt-injected by the repository
  can write `events.jsonl`; malformed or non-engine events are ignored, but a
  well-formed forged event could still show a wrong state. The same agents write the
  findings and the report, so this adds little; the ledger and report stay the record.
- **The model's judgement decides what becomes work.** A message it misreads as a
  question sends nothing (the author can still click *Send to the agents*); a question
  it misreads as a request starts an investigation. Text from the repository could, in
  principle, talk it into proposing a direction despite the prompt; the direction still
  carries the analyst's own message as its guidance and shows in the chat.
- **Links in chat messages** are shown as their full URL (only http/https are
  clickable): a reply steered by repository text cannot disguise a link.
- **A model may refuse a security session** (seen with Opus 5.5 safeguards on the
  deliberately vulnerable sample): the agents' stage fails as before. Pick another
  model in Admin → Models & executor.

## Testing

```bash
uv run --frozen --all-extras --with pytest --with pytest-asyncio pytest \
  tests/test_operator_lane.py tests/test_operator_activities.py tests/test_whitebox_operator.py \
  tests/webapi/test_run_chat_api.py tests/webapi/test_run_chat_responder.py \
  tests/webapi/test_engine_direction.py tests/webapi/test_run_messages_model.py
cd web && npx vitest run src/features/runchat && npm run test:e2e:runchat
```
