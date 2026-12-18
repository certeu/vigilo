"""White-box run chat: analyst questions answered fast, analyst directions
delivered to the running workflow.

* ``context``   — a bounded, read-only digest of a run (ledger, events, survey).
* ``responder`` — one model call (direct API → ``claude -p`` CLI → fake) that
  answers and, for requests, proposes a direction.
* ``progress``  — a direction's live state, from the run's ``operator.*`` events.

The workflow side lives in ``src/temporal/operator_lane.py``.
"""
