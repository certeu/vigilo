// Pure model of the white-box run chat: the timeline (analyst messages, chat-agent
// replies, compact agent-activity posts), the progress chip of a message's direction,
// and the unread-reply count.
import type { ActivityEntry, RunMessage } from "./types";

/** Message text limit of POST /runs/{id}/messages. */
export const MESSAGE_MAX = 2000;

/** Log kinds shown as activity posts (agent.turn and the rest stay in the log pane). */
const AGENT_KINDS = new Set(["agent.started", "agent.finished", "agent.failed"]);
const STAGE_KINDS = new Set(["stage.started", "stage.finished"]);
const isOperatorKind = (k: string | undefined): boolean => !!k && k.startsWith("operator.");

/**
 * Whether a log entry becomes an activity post. Operator events (the work the
 * analyst's directions created) are always shown; agent and stage events only when
 * "Show agent activity" is on.
 */
export function isActivity(e: ActivityEntry, showActivity: boolean): boolean {
  if (!e.ts) return false;
  if (isOperatorKind(e.kind)) return true;
  return showActivity && (AGENT_KINDS.has(e.kind ?? "") || STAGE_KINDS.has(e.kind ?? ""));
}

// The served `line` is a rendered log line: "YYYY-MM-DD HH:MM:SSZ  LEVEL  stage  actor  msg".
const LINE_HEAD = /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?Z\s+\S+\s+\S+\s+\S+\s+/;

/** The event message without the log line's timestamp/level/stage/actor columns (first line only). */
export function activityText(e: ActivityEntry): string {
  const first = e.line.split("\n", 1)[0] ?? "";
  const m = first.match(LINE_HEAD);
  return (m ? first.slice(m[0].length) : first).trim();
}

/** Post text: the event message; stage events drop the "stage " the post's label already says. */
function postText(e: ActivityEntry): string {
  const t = activityText(e);
  return STAGE_KINDS.has(e.kind ?? "") ? t.replace(/^stage\s+/i, "") : t;
}

export type ActivityTone = "neutral" | "success" | "danger" | "operator";

export function activityTone(e: ActivityEntry): ActivityTone {
  if (e.level === "error" || e.kind === "agent.failed" || e.kind === "operator.failed") return "danger";
  if (isOperatorKind(e.kind)) return "operator";
  if (e.kind === "agent.finished") return "success";
  return "neutral";
}

/** Who the post is about: the agent, the stage for stage events, "Operator" for operator events. */
export function activityWho(e: ActivityEntry): string {
  if (STAGE_KINDS.has(e.kind ?? "")) return e.stage ? `Stage ${e.stage}` : "Stage";
  if (isOperatorKind(e.kind)) return "Operator";
  return e.actor || "agent";
}

export type TimelineItem =
  | { kind: "user"; key: string; at: string; message: RunMessage }
  | { kind: "reply"; key: string; at: string; message: RunMessage; text: string }
  | { kind: "activity"; key: string; at: string; entry: ActivityEntry; who: string; text: string; tone: ActivityTone };

/** Epoch ms of an ISO time; a time without a zone is taken as UTC (as the backend writes it). */
export function timeMs(iso: string): number {
  const hasZone = /(?:Z|[+-]\d\d:?\d\d)$/i.test(iso);
  const t = Date.parse(hasZone ? iso : `${iso}Z`);
  return Number.isNaN(t) ? 0 : t;
}

const hasReply = (m: Pick<RunMessage, "reply">): boolean => !!m.reply?.trim();

/**
 * Timeline oldest -> newest. Each message at its `created_at`; its reply at
 * `replied_at` (or right after the message when unknown/earlier); activity posts at
 * their `ts`. Ties: a message before its reply, both before activity at the same
 * instant; activity keeps the log order.
 */
export function buildTimeline(
  messages: readonly RunMessage[],
  activity: readonly ActivityEntry[],
  showActivity: boolean,
): TimelineItem[] {
  const items: { item: TimelineItem; t: number; order: number; seq: number }[] = [];
  let seq = 0;
  for (const m of messages) {
    const t = timeMs(m.created_at);
    items.push({ item: { kind: "user", key: `u:${m.id}`, at: m.created_at, message: m }, t, order: 0, seq: seq++ });
    if (hasReply(m)) {
      const rt = m.replied_at ? timeMs(m.replied_at) : t;
      const at = rt >= t && m.replied_at ? m.replied_at : m.created_at;
      items.push({
        item: { kind: "reply", key: `r:${m.id}`, at, message: m, text: m.reply!.trim() },
        t: Math.max(rt, t), order: 1, seq: seq++,
      });
    }
  }
  activity.forEach((e, i) => {
    if (!isActivity(e, showActivity)) return;
    items.push({
      item: { kind: "activity", key: `e:${i}`, at: e.ts!, entry: e, who: activityWho(e), text: postText(e), tone: activityTone(e) },
      t: timeMs(e.ts!), order: 2, seq: seq++,
    });
  });
  items.sort((a, b) => a.t - b.t || a.order - b.order || a.seq - b.seq);
  return items.map((x) => x.item);
}

export type ProgressTone = "neutral" | "active" | "success" | "warning" | "danger" | "guidance";

export interface ProgressLabel {
  label: string;
  tone: ProgressTone;
}

const withNote = (head: string, note: string | null | undefined): string => (note?.trim() ? `${head} — ${note.trim()}` : head);

/**
 * The status chip of a message: its direction's progress when it has one, else the
 * chat agent's state ("Thinking…" / "Couldn't answer"). Null for a plain answered question.
 */
export function progressLabel(m: Pick<RunMessage, "status" | "direction" | "direction_state" | "direction_note" | "progress">): ProgressLabel | null {
  const p = m.progress;
  if (p) {
    switch (p.state) {
      case "sent":
        return { label: "Sent — waiting for the engine", tone: "neutral" };
      case "received":
        return { label: p.lead_id ? `Received · ${p.lead_id}` : "Received", tone: "active" };
      case "investigating": {
        const who = [p.actor, p.lead_id].filter(Boolean).join(" · ");
        return { label: who ? `Investigating (${who})` : "Investigating", tone: "active" };
      }
      case "done": {
        if (p.finding_ids.length > 0) return { label: `Done (${p.finding_ids.join(", ")})`, tone: "success" };
        if (p.outcome === "clean") return { label: "Done — nothing found", tone: "success" };
        return { label: withNote("Done", p.outcome), tone: "success" };
      }
      case "failed":
        return { label: withNote("Failed", p.note), tone: "danger" };
      case "rejected":
        return { label: withNote("Not applied", p.note), tone: "warning" };
      case "not_applied":
        return { label: withNote("Not applied", p.note), tone: "warning" };
      case "guidance":
        return { label: "Guidance — applied to every agent from now on", tone: "guidance" };
    }
  }
  if (m.direction_state === "not_applied") return { label: withNote("Not applied", m.direction_note), tone: "warning" };
  if (m.direction_state === "sent") return { label: "Sent — waiting for the engine", tone: "neutral" };
  if (m.status === "pending") return { label: "Thinking…", tone: "active" };
  if (m.status === "failed") return { label: "Couldn't answer", tone: "danger" };
  return null;
}

/** Progress states that still move on their own (the chat polls fast while any is shown). */
export function isInFlight(m: Pick<RunMessage, "status" | "progress">): boolean {
  if (m.status === "pending") return true;
  const s = m.progress?.state;
  return s === "sent" || s === "received" || s === "investigating";
}

/**
 * Whether to offer "Send to the agents": the server suggests it on the viewer's own
 * messages that sent nothing (the model decided it was not a request, or the chat agent
 * failed) and the run can still take directions.
 */
export function canSendAnyway(m: Pick<RunMessage, "suggest_send">, terminal: boolean): boolean {
  return !terminal && m.suggest_send === true;
}

/** Ids of messages that carry a reply. */
export function repliedIds(messages: readonly RunMessage[]): string[] {
  return messages.filter(hasReply).map((m) => m.id);
}

/** Replies not yet seen in the open chat panel. */
export function unreadCount(messages: readonly RunMessage[], seen: ReadonlySet<string>): number {
  return messages.reduce((n, m) => n + (hasReply(m) && !seen.has(m.id) ? 1 : 0), 0);
}

/**
 * Next poll delay in ms: 1 s while an answer is pending (answers take seconds), 3 s
 * while a direction is in progress (an investigation takes minutes), 5 s on a live
 * run, null to stop. On a finished run only an unanswered question keeps polling (a
 * direction's progress no longer changes once the run is over).
 */
export function pollInterval(messages: readonly RunMessage[], terminal: boolean): number | null {
  const pending = messages.some((m) => m.status === "pending");
  if (terminal) return pending ? 1000 : null;
  if (pending) return 1000;
  return messages.some(isInFlight) ? 3000 : 5000;
}

/** Local clock time "14:03" of an ISO time. */
export function clockTime(iso: string): string {
  const t = timeMs(iso);
  if (!t) return "";
  return new Date(t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

/** Insert or replace a message by id, keeping oldest-first order. */
export function upsertMessage(list: readonly RunMessage[], m: RunMessage): RunMessage[] {
  const out = list.some((x) => x.id === m.id) ? list.map((x) => (x.id === m.id ? m : x)) : [...list, m];
  return out.sort((a, b) => timeMs(a.created_at) - timeMs(b.created_at));
}
