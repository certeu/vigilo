import { useEffect, useId, useMemo, useRef, useState, type FormEvent, type KeyboardEvent } from "react";
import { createPortal } from "react-dom";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { ArrowsPointingInIcon, ArrowsPointingOutIcon, PaperAirplaneIcon, XMarkIcon } from "@heroicons/react/24/outline";
import { chatErrorMessage } from "./api";
import {
  MESSAGE_MAX, buildTimeline, canSendAnyway, clockTime, progressLabel, type ActivityTone, type ProgressTone, type TimelineItem,
} from "./chatModel";
import type { ActivityEntry } from "./types";
import type { RunMessagesData } from "./useRunMessages";

const CHIP_CLASS: Record<ProgressTone, string> = {
  neutral: "border-line bg-canvas text-slate",
  active: "border-accent/30 bg-accent/5 text-accent",
  success: "border-emerald-200 bg-emerald-50 text-emerald-800",
  warning: "border-severity-medium/30 bg-severity-medium/5 text-severity-medium",
  danger: "border-severity-critical/30 bg-severity-critical/5 text-severity-critical",
  guidance: "border-hint-line bg-hint-soft text-hint-ink",
};

const DOT_CLASS: Record<ActivityTone, string> = {
  neutral: "bg-slate/50",
  success: "bg-emerald-600",
  danger: "bg-severity-critical",
  operator: "bg-hint",
};

/**
 * White-box run chat: a non-modal dock (bottom right) where the analyst asks questions
 * about the run (answered by a chat agent in seconds) or gives directions that the
 * backend turns into work in the running workflow. The timeline also carries compact
 * agent-activity posts so it reads as the run's backlog. On a finished run it still
 * answers questions; directions can no longer be applied.
 */
export function RunChatDock({
  open,
  onClose,
  terminal,
  chat,
  activity,
}: {
  open: boolean;
  onClose: () => void;
  terminal: boolean;
  chat: RunMessagesData;
  activity: readonly ActivityEntry[];
}) {
  const { messages, loaded, loadError, send, sendAnyway } = chat;
  const [wide, setWide] = useState(false);
  const [showActivity, setShowActivity] = useState(true);
  const [text, setText] = useState("");
  const [sending, setSending] = useState(false);
  const [serverError, setServerError] = useState<string | null>(null);
  const [anywayBusy, setAnywayBusy] = useState<string | null>(null);
  const [anywayError, setAnywayError] = useState<{ id: string; text: string } | null>(null);
  const uid = useId();
  const textRef = useRef<HTMLTextAreaElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const stickToBottom = useRef(true);

  const items = useMemo(() => buildTimeline(messages, activity, showActivity), [messages, activity, showActivity]);
  const signature = `${items.length}:${items[items.length - 1]?.key ?? ""}:${messages.map((m) => `${m.status}${m.progress?.state ?? ""}`).join("")}`;

  // Follow the newest item unless the analyst scrolled up to read.
  useEffect(() => {
    const el = listRef.current;
    if (open && el && stickToBottom.current) el.scrollTop = el.scrollHeight;
  }, [open, signature]);
  useEffect(() => {
    if (open) stickToBottom.current = true;
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const raf = requestAnimationFrame(() => textRef.current?.focus());
    return () => cancelAnimationFrame(raf);
  }, [open]);

  if (!open) return null;

  const trimmed = text.trim();
  const tooLong = trimmed.length > MESSAGE_MAX;

  async function submit(e?: FormEvent) {
    e?.preventDefault();
    if (sending || !trimmed || tooLong) return;
    setSending(true);
    setServerError(null);
    try {
      await send(trimmed);
      setText("");
      stickToBottom.current = true;
      textRef.current?.focus();
    } catch (err) {
      setServerError(chatErrorMessage(err));
    } finally {
      setSending(false);
    }
  }

  async function forward(id: string) {
    if (anywayBusy) return;
    setAnywayBusy(id);
    setAnywayError(null);
    try {
      await sendAnyway(id);
    } catch (err) {
      setAnywayError({ id, text: chatErrorMessage(err) });
    } finally {
      setAnywayBusy(null);
    }
  }

  const onTextKey = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
      e.preventDefault();
      void submit();
    }
  };

  const onDockKey = (e: KeyboardEvent) => {
    if (e.key === "Escape") {
      e.stopPropagation();
      onClose();
    }
  };

  const onScroll = () => {
    const el = listRef.current;
    if (el) stickToBottom.current = el.scrollHeight - el.scrollTop - el.clientHeight < 60;
  };

  return createPortal(
    <section
      role="dialog"
      aria-modal="false"
      aria-labelledby={`${uid}-title`}
      onKeyDown={onDockKey}
      className={`fixed bottom-4 right-4 z-[60] flex max-h-[70vh] w-[calc(100vw-2rem)] flex-col overflow-hidden rounded-lg border border-line bg-surface shadow-xl ${wide ? "sm:w-[560px]" : "sm:w-[380px]"}`}
    >
      <header className="flex items-start gap-2 border-b border-line px-4 py-2.5">
        <div className="min-w-0 flex-1">
          <h2 id={`${uid}-title`} className="font-display text-sm font-semibold text-ink">Run chat</h2>
          <label className="mt-0.5 flex items-center gap-1.5 text-xs text-slate">
            <input type="checkbox" checked={showActivity} onChange={(e) => setShowActivity(e.target.checked)} />
            Show agent activity
          </label>
        </div>
        <button
          type="button"
          className="hidden rounded p-1 text-slate hover:bg-canvas hover:text-ink sm:block"
          onClick={() => setWide((w) => !w)}
          aria-label={wide ? "Narrow the chat" : "Widen the chat"}
          title={wide ? "Narrow" : "Widen"}
        >
          {wide ? <ArrowsPointingInIcon className="h-4 w-4" /> : <ArrowsPointingOutIcon className="h-4 w-4" />}
        </button>
        <button type="button" className="rounded p-1 text-slate hover:bg-canvas hover:text-ink" onClick={onClose} aria-label="Close chat">
          <XMarkIcon className="h-4 w-4" />
        </button>
      </header>

      <div ref={listRef} onScroll={onScroll} className="min-h-[8rem] flex-1 overflow-y-auto bg-canvas/60 px-3 py-3">
        {!loaded ? (
          <p className="text-xs text-slate" role="status">Loading messages…</p>
        ) : items.length === 0 ? (
          <div className="px-2 py-4 text-center text-xs text-slate">
            <p className="font-medium text-ink">No messages yet</p>
            <p className="mt-1">
              {terminal
                ? "Ask what the run found or why it did something."
                : "Ask what the agents found so far, or tell them what to look at — requests become work in the run and their progress shows here."}
            </p>
          </div>
        ) : (
          <ol className="space-y-2.5" aria-live="polite" aria-label="Messages">
            {items.map((it) =>
              it.kind === "user" ? (
                <UserBubble
                  key={it.key}
                  item={it}
                  terminal={terminal}
                  busy={anywayBusy === it.message.id}
                  error={anywayError?.id === it.message.id ? anywayError.text : null}
                  onSendAnyway={() => void forward(it.message.id)}
                />
              ) : it.kind === "reply" ? (
                <ReplyBubble key={it.key} item={it} />
              ) : (
                <ActivityPost key={it.key} item={it} />
              ),
            )}
          </ol>
        )}
        {loadError && <p className="mt-2 text-xs text-severity-medium">Could not refresh messages ({loadError}). Retrying.</p>}
      </div>

      <form onSubmit={submit} className="space-y-2 border-t border-line px-3 py-2.5" noValidate>
        {terminal && (
          <p className="text-[11px] leading-snug text-slate">This run has finished — questions only; new directions can't be applied.</p>
        )}
        <div className="flex items-end gap-2">
          <label htmlFor={`${uid}-text`} className="sr-only">Message</label>
          <textarea
            id={`${uid}-text`}
            ref={textRef}
            className="field max-h-40 min-h-[3.75rem] flex-1 resize-y"
            rows={2}
            maxLength={MESSAGE_MAX}
            value={text}
            placeholder="Ask about this run, or tell the agents what to look at…"
            onChange={(e) => setText(e.target.value)}
            onKeyDown={onTextKey}
          />
          <button type="submit" className="btn-primary px-2.5 py-1.5 disabled:opacity-60" disabled={sending || !trimmed || tooLong} aria-label="Send">
            <PaperAirplaneIcon className="h-4 w-4" aria-hidden="true" />
            <span className="text-xs">{sending ? "Sending…" : "Send"}</span>
          </button>
        </div>
        <p className="flex justify-between gap-2 text-[11px] leading-snug text-slate">
          <span>Enter to send, Shift+Enter for a new line.</span>
          {text.length > MESSAGE_MAX - 200 && <span className="tabular-nums">{text.length}/{MESSAGE_MAX}</span>}
        </p>
        {serverError && <p role="alert" className="rounded border border-severity-critical/40 bg-red-50 px-2 py-1.5 text-xs text-severity-critical">{serverError}</p>}
      </form>
    </section>,
    document.body,
  );
}

function Chip({ label, tone }: { label: string; tone: ProgressTone }) {
  return <span className={`inline-block max-w-full break-words rounded border px-1.5 py-px text-[11px] font-medium ${CHIP_CLASS[tone]}`}>{label}</span>;
}

function UserBubble({
  item,
  terminal,
  busy,
  error,
  onSendAnyway,
}: {
  item: Extract<TimelineItem, { kind: "user" }>;
  terminal: boolean;
  busy: boolean;
  error: string | null;
  onSendAnyway: () => void;
}) {
  const m = item.message;
  const chip = progressLabel(m);
  const d = m.direction;
  return (
    <li className="ml-8 flex flex-col items-end">
      <div className="max-w-full rounded-lg rounded-br-sm border border-hint-line bg-hint-soft px-3 py-2 text-[13px] text-ink">
        <p className="whitespace-pre-wrap break-words">{m.text}</p>
      </div>
      <p className="mt-0.5 flex flex-wrap items-center justify-end gap-x-1.5 text-[11px] text-slate">
        <span>{m.created_by_name || "analyst"}</span>·<time dateTime={m.created_at}>{clockTime(m.created_at)}</time>
        {!d && chip && <>· <Chip {...chip} /></>}
      </p>
      {d && (
        <div className="mt-1 w-full rounded-md border border-line bg-surface px-2.5 py-1.5 text-xs shadow-card">
          <p className="font-semibold text-hint-ink">{d.kind === "guide" ? "Guidance" : "New investigation"}</p>
          <p className="mt-0.5 break-words text-ink">{d.title}</p>
          {chip && <p className="mt-1"><Chip {...chip} /></p>}
        </div>
      )}
      {m.status === "failed" && m.error && <p className="mt-0.5 text-right text-[11px] text-severity-critical">{m.error}</p>}
      {canSendAnyway(m, terminal) && (
        <button
          type="button"
          className="mt-1 rounded border border-hint-line bg-surface px-2 py-0.5 text-[11px] font-medium text-hint-ink hover:bg-hint-soft disabled:opacity-60"
          onClick={onSendAnyway}
          disabled={busy}
          title="Turn this message into work for the agents"
        >
          {busy ? "Sending…" : "Send to the agents anyway"}
        </button>
      )}
      {error && <p role="alert" className="mt-0.5 text-right text-[11px] text-severity-critical">{error}</p>}
    </li>
  );
}

function ReplyBubble({ item }: { item: Extract<TimelineItem, { kind: "reply" }> }) {
  const m = item.message;
  return (
    <li className="mr-8 flex flex-col items-start">
      <p className="mb-0.5 text-[11px] text-slate">
        <span className="font-medium text-hint-ink">Chat agent</span>
        {m.replied_at && <> · <time dateTime={m.replied_at}>{clockTime(m.replied_at)}</time></>}
      </p>
      <div className="max-w-full rounded-lg rounded-bl-sm border border-line bg-surface px-3 py-2 text-[13px] text-ink shadow-card">
        {/* The reply may quote repository text: no images, links shown as plain text. */}
        <div className="markdown-chat break-words [overflow-wrap:anywhere]">
          <ReactMarkdown remarkPlugins={[remarkGfm]} disallowedElements={["img", "a"]} unwrapDisallowed>
            {item.text}
          </ReactMarkdown>
        </div>
      </div>
    </li>
  );
}

function ActivityPost({ item }: { item: Extract<TimelineItem, { kind: "activity" }> }) {
  return (
    <li className="flex items-baseline gap-1.5 px-1 text-[11px] leading-snug text-slate">
      <span className={`mt-1 h-1.5 w-1.5 shrink-0 self-start rounded-full ${DOT_CLASS[item.tone]}`} aria-hidden="true" />
      <span className="min-w-0 flex-1 break-words">
        <span className="font-medium text-ink">{item.who}</span> {item.text}
      </span>
      <time dateTime={item.at} className="shrink-0 tabular-nums">{clockTime(item.at)}</time>
    </li>
  );
}
