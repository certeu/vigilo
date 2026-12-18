// Typed client for the white-box run chat. Paths are listed without /api; `request` adds it.
import { ApiError, request } from "../../api/client";
import type { RunMessage } from "./types";

const base = (runId: string) => `/runs/${encodeURIComponent(runId)}/messages`;

export const runChatApi = {
  /** Oldest first. */
  messages: (runId: string) => request<RunMessage[]>(base(runId)),
  /** 202 with the stored message (status `pending`); the answer arrives by polling. */
  send: (runId: string, text: string) =>
    request<RunMessage>(base(runId), { method: "POST", body: JSON.stringify({ text }) }),
  /** "Send to the agents anyway": turn the message itself into a direction (409 if it already has one). */
  sendAnyway: (runId: string, messageId: string) =>
    request<RunMessage>(`${base(runId)}/${encodeURIComponent(messageId)}/direction`, { method: "POST" }),
};

/** Analyst-facing text for a failed send / send-anyway. */
export function chatErrorMessage(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.status === 429) return "Too many messages — wait a minute.";
    if (err.status === 404) return "This run is no longer available.";
    if (err.status === 409) return "This message was already sent to the agents.";
    if (err.status === 422) return err.message || "The message is empty or too long.";
    return err.message || `Request failed (${err.status}).`;
  }
  return err instanceof Error ? err.message : "Could not send the message.";
}
