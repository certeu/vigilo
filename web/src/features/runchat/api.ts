// Typed client for the white-box run chat. Paths are listed without /api; `request` adds it.
import { ApiError, request } from "../../api/client";
import type { RunAttachment, RunMessage } from "./types";

const base = (runId: string) => `/runs/${encodeURIComponent(runId)}/messages`;

export const runChatApi = {
  /** Oldest first. */
  messages: (runId: string) => request<RunMessage[]>(base(runId)),
  /**
   * 202 with the stored message (status `pending`); the answer arrives by polling.
   * `attachment_ids` is only sent when there are some (older servers forbid the field).
   */
  send: (runId: string, text: string, attachmentIds: readonly string[] = []) =>
    request<RunMessage>(base(runId), {
      method: "POST",
      body: JSON.stringify(attachmentIds.length ? { text, attachment_ids: attachmentIds } : { text }),
    }),
  /** "Send to the agents anyway": turn the message itself into a direction (409 if it already has one). */
  sendAnyway: (runId: string, messageId: string) =>
    request<RunMessage>(`${base(runId)}/${encodeURIComponent(messageId)}/direction`, { method: "POST" }),
  /** Upload one image (multipart field `file`); bound to a message when the message is posted. */
  upload: (runId: string, file: File) => {
    const form = new FormData();
    form.append("file", file, file.name || "image");
    return request<RunAttachment>(`/runs/${encodeURIComponent(runId)}/attachments`, { method: "POST", body: form });
  },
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

/** Analyst-facing text for a failed image upload. */
export function uploadErrorMessage(err: unknown, filename: string): string {
  const name = filename ? `“${filename}”` : "The image";
  if (err instanceof ApiError) {
    if (err.status === 413) return `${name} is larger than 5 MB.`;
    if (err.status === 415) return `${name} isn't a PNG, JPEG, WebP or GIF image.`;
    if (err.status === 429) return "Too many images uploaded to this run — wait a few minutes and try again.";
    if (err.status === 422) return `${name} is empty or unreadable.`;
    if (err.status === 404 || err.status === 405) return "This server can't take images yet.";
    return `Could not upload ${name} (${err.message || err.status}).`;
  }
  return `Could not upload ${name}.`;
}
