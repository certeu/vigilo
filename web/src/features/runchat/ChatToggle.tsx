import { forwardRef } from "react";
import { ChatBubbleLeftEllipsisIcon } from "@heroicons/react/24/outline";

/** Header toggle for the run chat panel, with a badge counting chat replies not yet seen. */
export const ChatToggle = forwardRef<
  HTMLButtonElement,
  { open: boolean; onToggle: () => void; unread: number; terminal: boolean; count: number }
>(function ChatToggle({ open, onToggle, unread, terminal, count }, ref) {
  // Shown on finished runs too: the analyst can still ask about the findings.
  const finishedTitle = count > 0
    ? `Ask about this finished run (${count} ${count === 1 ? "message" : "messages"})`
    : "Ask about this finished run and its findings";
  return (
    <button
      ref={ref}
      type="button"
      className={`inline-flex items-center gap-2 rounded-md border border-hint-line px-3 py-1.5 text-sm font-medium text-hint-ink transition hover:brightness-95 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-hint/40 ${open ? "bg-hint-line/40" : "bg-hint-soft"}`}
      onClick={onToggle}
      aria-expanded={open}
      aria-label={unread > 0 ? `Chat, ${unread} new ${unread === 1 ? "reply" : "replies"}` : "Chat"}
      title={terminal ? finishedTitle : "Ask about this run or tell the agents what to look at"}
    >
      <ChatBubbleLeftEllipsisIcon className="h-4 w-4 text-hint" aria-hidden="true" />
      Chat
      {unread > 0 && (
        <span className="rounded-full bg-hint px-1.5 text-[11px] font-semibold leading-4 text-white" aria-hidden="true">
          {unread}
        </span>
      )}
    </button>
  );
});
