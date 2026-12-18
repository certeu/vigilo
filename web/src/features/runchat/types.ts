// Types of the white-box run chat (GET/POST /api/runs/{id}/messages).

export type DirectionState =
  | "sent" | "received" | "investigating" | "done" | "failed" | "rejected" | "not_applied" | "guidance";

/** Where a direction is, derived by the backend from the run's operator.* events. */
export interface DirectionProgress {
  state: DirectionState;
  lead_id: string | null;
  actor: string | null;
  outcome: string | null;
  finding_ids: string[];
  note: string | null;
}

export interface Direction {
  id: string;
  kind: "investigate" | "guide";
  title: string;
  hypothesis?: string;
  files?: string[];
  entry_points?: string[];
  guidance?: string;
}

/** An image the analyst attached (POST /runs/{id}/attachments). `url` is an API path. */
export interface RunAttachment {
  id: string;
  content_type: string;
  size: number;
  /** Display only (sanitised by the server). */
  filename: string;
  /** "/runs/{run_id}/attachments/{id}" — without the /api prefix. */
  url: string;
}

export type RunMessageStatus = "pending" | "replied" | "failed";

export interface RunMessage {
  id: string;
  run_id: string;
  text: string;
  created_by_name: string;
  created_at: string;
  status: RunMessageStatus;
  reply: string | null;
  replied_at: string | null;
  reply_model: string | null;
  error: string | null;
  direction: Direction | null;
  direction_state: "sent" | "not_applied" | null;
  direction_note: string | null;
  progress: DirectionProgress | null;
  /** Offer "Send to the agents anyway" (chat agent failed, or an unhandled request). */
  suggest_send?: boolean;
  /** Images attached to the message, in upload order (absent on older servers). */
  attachments?: RunAttachment[];
}

/** One run log entry as served by /runs/{id}/logs/stream (the fields the chat reads). */
export interface ActivityEntry {
  line: string;
  kind?: string;
  actor?: string | null;
  stage?: string | null;
  level?: string;
  ts?: string;
  data?: unknown;
}
