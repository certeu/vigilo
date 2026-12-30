# Changelog

All notable changes to Vigilo. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Grey-box login accounts accept an optional TOTP secret, so an assessment can sign
  in to accounts protected by an authenticator code (#62).

## [1.1.0] - 2026-12-18

### Added

- **White-box run chat.** A chat column on the run page to talk to a running
  assessment ([docs](docs/whitebox-operator-chat.md)):
  - questions are answered in seconds by a separate chat agent (the run's small
    model), from the ledger and the run's events, without pausing any agent;
  - requests become work at whatever stage the run is in: a lead plus an
    investigator started at once ("please check the upload handler"), or guidance
    passed to every later agent ("ignore /debug, it is out of scope"); findings
    from late requests are proven and reviewed before the report;
  - the chat model decides what is a request, however it is worded; the analyst can
    send any of their own messages to the agents with one click;
  - each request's progress is shown in the chat (received, investigating, done,
    with its findings); agents' activity streams into the same column;
  - analysts can paste, drop or attach screenshots (PNG, JPEG, WebP, GIF, up to
    3.75 MB); the chat model sees them, the agents get the analyst's text;
  - only the run owner, the job owner or an admin can redirect a run; everyone who
    can see the run can read its chat; repository text is passed to the chat model
    as untrusted data.
- Collapsible left navigation (icon rail, remembered per browser).
- Run as a scan engine from the CLI: `python -m src.headless` runs the white-box
  pipeline without UI, API or database and writes `result.json` (#56).
- Shareable single-file HTML report, white-box report view, invite links, full git
  history of uploaded repositories.
- Cancel action on the runs list (#20).

### Changed

- Chat answers, run pages and logs render markdown with code blocks; the Trace Rail
  folds into a row when the chat narrows the run page.
- The report says when third-party libraries were not checked (#53).
- Grey-box: less repeated and noisy work; cleaner Network and Traffic tabs.
- Cancelling a run cancels its Temporal workflow instead of terminating it (#21).

### Fixed

- The run page's live log stream held a database connection for the whole run:
  about 15 open run pages exhausted the connection pool and the API stopped
  answering.
- Codex runs logged every tool call two or three times.
- Agents of a worker started from a virtualenv (not Docker) could not find
  `vigilo-record` / `save-deliverable`.
- The run page reconnects its log stream after a dropped connection (#50).
- A 401 in the middle of a session redirects to the login page with a message (#41).
- Clear error when a job's repository has no uploaded source.
- WSTG links that 404 after the WSTG renumbering (#58).
- First-admin email validation mismatch (#34).
- Grey-box: planner spin on crashed cycles.

### Security

- Run secrets are masked in the executors' stdout and stream-error logs (#45).
- The session cookie value is kept out of the preflight warning (#31).

### Upgrade notes

- Two database migrations: `0026_run_messages` and `0027_run_message_attachments`
  (new tables only).
- Chat images are stored under `{uploads_dir}/run-chat/`; include it in backups
  alongside the other uploads.
- Runs already in flight during the upgrade keep working; they cannot take chat
  directions (they show as *Not applied* when they end). Rolling back after the
  upgrade breaks runs that started on the new version (Temporal patch marker
  `operator-lane-v1`); let them finish first.
- Optional: `VIGILO_CHAT_BACKEND=auto|api|cli|fake` (default `auto`).

## [1.0.0]

First public release.

[Unreleased]: https://github.com/certeu/vigilo/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/certeu/vigilo/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/certeu/vigilo/releases/tag/v1.0.0
