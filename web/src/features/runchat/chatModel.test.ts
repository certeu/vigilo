import { describe, expect, it } from "vitest";
import type { ActivityEntry, DirectionProgress, RunMessage } from "./types";
import {
  activityText, buildTimeline, canSendAnyway, isInFlight, pollInterval, progressLabel, repliedIds, timeMs, unreadCount, upsertMessage,
} from "./chatModel";

const msg = (o: Partial<RunMessage> = {}): RunMessage => ({
  id: "m1", run_id: "r", text: "t", created_by_name: "Ana", created_at: "2026-12-18T10:00:00Z", status: "replied",
  reply: null, replied_at: null, reply_model: null, error: null, direction: null, direction_state: null, direction_note: null,
  progress: null, ...o,
});

const prog = (o: Partial<DirectionProgress>): DirectionProgress => ({
  state: "sent", lead_id: null, actor: null, outcome: null, finding_ids: [], note: null, ...o,
});

const ev = (kind: string, ts: string, o: Partial<ActivityEntry> = {}): ActivityEntry => ({
  kind, ts, actor: "investigator-1", line: `${ts.replace("T", " ").slice(0, 19)}Z  INFO   investigate   investigator-1    started (attempt 1)`, ...o,
});

describe("buildTimeline", () => {
  it("orders messages, replies and activity by time; a reply follows its message on ties", () => {
    const a = msg({ id: "a", created_at: "2026-12-18T10:00:00Z", reply: "yes", replied_at: "2026-12-18T10:00:00Z" });
    const b = msg({ id: "b", created_at: "2026-12-18T10:02:00Z", status: "pending" });
    const items = buildTimeline([b, a], [ev("agent.started", "2026-12-18T10:01:00Z"), ev("agent.started", "2026-12-18T10:00:00Z")], true);
    expect(items.map((i) => i.key)).toEqual(["u:a", "r:a", "e:1", "e:0", "u:b"]);
    expect(items[1]).toMatchObject({ kind: "reply", text: "yes" });
  });
  it("keeps a reply after its message when replied_at is missing or earlier", () => {
    const m = msg({ reply: "x", replied_at: "2026-12-18T09:00:00Z" });
    expect(buildTimeline([m], [], true).map((i) => i.kind)).toEqual(["user", "reply"]);
    expect(buildTimeline([msg({ reply: "x" })], [], true).map((i) => i.kind)).toEqual(["user", "reply"]);
    expect(buildTimeline([msg({ reply: "  " })], [], true).map((i) => i.kind)).toEqual(["user"]);
  });
  it("shows agent/stage/operator posts, hides agent.turn and entries without a time", () => {
    const entries = [
      ev("agent.turn", "2026-12-18T10:00:01Z"),
      ev("agent.finished", "2026-12-18T10:00:02Z"),
      ev("agent.failed", "2026-12-18T10:00:03Z", { level: "error" }),
      ev("stage.started", "2026-12-18T10:00:04Z", { stage: "review", actor: "engine" }),
      ev("stage.finished", "2026-12-18T10:00:05Z", { stage: "review", actor: "engine" }),
      ev("operator.received", "2026-12-18T10:00:06Z", { actor: "operator" }),
      ev("agent.retrying", "2026-12-18T10:00:07Z"),
      { line: "legacy", kind: "agent.started" },
    ];
    const items = buildTimeline([], entries, true);
    expect(items.map((i) => (i.kind === "activity" ? i.entry.kind : ""))).toEqual([
      "agent.finished", "agent.failed", "stage.started", "stage.finished", "operator.received",
    ]);
    expect(items[1]).toMatchObject({ tone: "danger" });
    expect(items[2]).toMatchObject({ who: "Stage review" });
    expect(items[4]).toMatchObject({ who: "Operator", tone: "operator" });
  });
  it("the activity toggle hides agent and stage posts but keeps operator work", () => {
    const entries = [ev("agent.started", "2026-12-18T10:00:01Z"), ev("stage.started", "2026-12-18T10:00:02Z"), ev("operator.started", "2026-12-18T10:00:03Z")];
    expect(buildTimeline([], entries, false).map((i) => i.key)).toEqual(["e:2"]);
  });
});

describe("activityText", () => {
  it("strips the log columns", () => {
    expect(activityText(ev("agent.started", "2026-12-18T10:00:00Z"))).toBe("started (attempt 1)");
    expect(activityText({ line: "2026-12-18 10:00:00Z  ERROR  -             operator          lead L-3 failed: boom\nmore" })).toBe("lead L-3 failed: boom");
    expect(activityText({ line: "plain text" })).toBe("plain text");
  });
});

describe("progressLabel", () => {
  it("covers the chat agent's own states", () => {
    expect(progressLabel(msg({ status: "pending" }))).toEqual({ label: "Thinking…", tone: "active" });
    expect(progressLabel(msg({ status: "failed", error: "model down" }))).toEqual({ label: "Couldn't answer", tone: "danger" });
    expect(progressLabel(msg({ reply: "an answer" }))).toBeNull();
  });
  it("covers every direction progress state", () => {
    const at = (p: Partial<DirectionProgress>) => progressLabel(msg({ progress: prog(p) }));
    expect(at({ state: "sent" })?.tone).toBe("neutral");
    expect(at({ state: "received", lead_id: "L-012" })).toEqual({ label: "Received · L-012", tone: "active" });
    expect(at({ state: "investigating", actor: "investigator-7", lead_id: "L-012" })?.label).toBe("Investigating (investigator-7 · L-012)");
    expect(at({ state: "investigating" })?.label).toBe("Investigating");
    expect(at({ state: "done", outcome: "confirmed", finding_ids: ["VG-004", "VG-005"] })).toEqual({ label: "Done (VG-004, VG-005)", tone: "success" });
    expect(at({ state: "done", outcome: "clean" })?.label).toBe("Done — nothing found");
    expect(at({ state: "done", outcome: "inconclusive" })?.label).toBe("Done — inconclusive");
    expect(at({ state: "failed", note: "agent crashed" })).toEqual({ label: "Failed — agent crashed", tone: "danger" });
    expect(at({ state: "rejected", note: "run finishing" })).toEqual({ label: "Not applied — run finishing", tone: "warning" });
    expect(at({ state: "not_applied", note: "run finished" })?.label).toBe("Not applied — run finished");
    expect(at({ state: "guidance" })?.tone).toBe("guidance");
  });
  it("falls back to direction_state when there is no progress yet", () => {
    expect(progressLabel(msg({ direction_state: "not_applied", direction_note: "not permitted" }))?.label).toBe("Not applied — not permitted");
    expect(progressLabel(msg({ direction_state: "sent" }))?.label).toMatch(/^Sent/);
  });
});

describe("polling and actions", () => {
  it("polls fast while something moves, slow on a live run, stops when finished", () => {
    expect(pollInterval([msg({ status: "pending" })], false)).toBe(1000);
    expect(pollInterval([msg({ progress: prog({ state: "investigating" }) })], false)).toBe(3000);
    expect(pollInterval([msg({ status: "pending" }), msg({ progress: prog({ state: "sent" }) })], false)).toBe(1000);
    expect(pollInterval([msg({ progress: prog({ state: "done" }) })], false)).toBe(5000);
    expect(pollInterval([], false)).toBe(5000);
    expect(pollInterval([msg({ progress: prog({ state: "received" }) })], true)).toBeNull();
    expect(pollInterval([msg({ status: "pending" })], true)).toBe(1000);
    expect(isInFlight(msg({ progress: prog({ state: "sent" }) }))).toBe(true);
  });
  it("offers send-anyway when the server suggests it, on a live run only", () => {
    expect(canSendAnyway(msg({ status: "failed", suggest_send: true }), false)).toBe(true);
    expect(canSendAnyway(msg({ reply: "x", suggest_send: true }), false)).toBe(true);
    expect(canSendAnyway(msg({ reply: "x", suggest_send: false }), false)).toBe(false);
    expect(canSendAnyway(msg({ status: "failed", suggest_send: true }), true)).toBe(false);
  });
});

describe("unread and helpers", () => {
  it("counts replies not yet seen", () => {
    const ms = [msg({ id: "a", reply: "r" }), msg({ id: "b", reply: "r" }), msg({ id: "c" })];
    expect(repliedIds(ms)).toEqual(["a", "b"]);
    expect(unreadCount(ms, new Set())).toBe(2);
    expect(unreadCount(ms, new Set(["a"]))).toBe(1);
    expect(unreadCount(ms, new Set(["a", "b"]))).toBe(0);
  });
  it("upserts by id oldest first and reads zone-less times as UTC", () => {
    const a = msg({ id: "a", created_at: "2026-12-18T10:00:00Z" });
    const b = msg({ id: "b", created_at: "2026-12-18T09:00:00Z" });
    expect(upsertMessage([a], b).map((m) => m.id)).toEqual(["b", "a"]);
    expect(upsertMessage([a, b], { ...a, status: "pending" }).find((m) => m.id === "a")?.status).toBe("pending");
    expect(timeMs("2026-12-18T10:00:00")).toBe(timeMs("2026-12-18T10:00:00Z"));
    expect(timeMs("2026-12-18T10:00:00+00:00")).toBe(timeMs("2026-12-18T10:00:00Z"));
  });
});
