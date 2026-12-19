import {
  useEffect, useId, useLayoutEffect, useMemo, useRef, useState,
  type ClipboardEvent, type DragEvent, type FormEvent, type KeyboardEvent, type RefObject,
} from "react";
import {
  ArrowUpIcon, PaperClipIcon, PhotoIcon, XMarkIcon,
} from "@heroicons/react/24/outline";
import { RightPanel } from "../../components/RightPanel";
import { chatErrorMessage } from "./api";
import { IMAGE_ACCEPT, MAX_IMAGES } from "./attachments";
import { AuthImage } from "./AuthImage";
import { ChatMarkdown, CopyButton } from "./ChatMarkdown";
import {
  MESSAGE_MAX, buildTimeline, canSendAnyway, clockTime, progressLabel, type ActivityTone, type ProgressTone, type TimelineItem,
} from "./chatModel";
import { Lightbox, type LightboxImage } from "./Lightbox";
import type { ActivityEntry } from "./types";
import { useChatDraft, type ChatDraft } from "./useChatDraft";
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

const isFileDrag = (e: DragEvent) => Array.from(e.dataTransfer?.types ?? []).includes("Files");

/**
 * White-box run chat as the shell's right column (an overlay drawer below lg): the
 * analyst asks about the run (answered by a chat agent in seconds) — with screenshots if
 * useful — or gives directions that the backend turns into work in the running workflow.
 * The timeline also carries compact agent-activity posts so it reads as the run's
 * backlog. On a finished run it still answers questions; directions can no longer be applied.
 */
export function RunChatPanel({
  runId,
  open,
  onClose,
  terminal,
  chat,
  activity,
}: {
  runId: string;
  open: boolean;
  onClose: () => void;
  terminal: boolean;
  chat: RunMessagesData;
  activity: readonly ActivityEntry[];
}) {
  const { messages, loaded, loadError, send, sendAnyway } = chat;
  const draft = useChatDraft(runId, send);
  const [showActivity, setShowActivity] = useState(true);
  const [anywayBusy, setAnywayBusy] = useState<string | null>(null);
  const [anywayError, setAnywayError] = useState<{ id: string; text: string } | null>(null);
  const [preview, setPreview] = useState<LightboxImage | null>(null);
  const [dragging, setDragging] = useState(false);
  const dragDepth = useRef(0);
  const uid = useId();
  const textRef = useRef<HTMLTextAreaElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const stickToBottom = useRef(true);
  const lastAutoTop = useRef(0);
  /** Follow the newest item (when the analyst has not scrolled up to read). */
  const follow = () => {
    const el = listRef.current;
    if (!el || !stickToBottom.current) return;
    el.scrollTop = el.scrollHeight;
    lastAutoTop.current = el.scrollTop;
  };

  const items = useMemo(() => buildTimeline(messages, activity, showActivity), [messages, activity, showActivity]);
  const signature = `${items.length}:${items[items.length - 1]?.key ?? ""}:${messages.map((m) => `${m.status}${m.progress?.state ?? ""}`).join("")}`;

  // Opening the panel starts at the newest item; then follow it unless the analyst
  // scrolled up to read.
  useEffect(() => {
    if (open) stickToBottom.current = true;
  }, [open]);
  useEffect(() => {
    if (open) follow();
  }, [open, signature]);
  // The list shrinks when the composer grows (images, long text): stay at the bottom.
  useEffect(() => {
    const el = listRef.current;
    if (!open || !el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(() => {
      follow();
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const raf = requestAnimationFrame(() => textRef.current?.focus());
    return () => cancelAnimationFrame(raf);
  }, [open]);

  if (!open) return null;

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

  const onPanelKey = (e: KeyboardEvent) => {
    if (e.key === "Escape") {
      e.stopPropagation();
      onClose();
    }
  };

  const onScroll = () => {
    const el = listRef.current;
    if (!el) return;
    // Only an upward scroll by the analyst stops following; content growing below the
    // last automatic position (images loading) must not.
    if (el.scrollHeight - el.scrollTop - el.clientHeight < 60) stickToBottom.current = true;
    else if (el.scrollTop < lastAutoTop.current - 2) stickToBottom.current = false;
  };

  // Drag-and-drop images anywhere on the panel.
  const onDragEnter = (e: DragEvent) => {
    if (!isFileDrag(e)) return;
    e.preventDefault();
    dragDepth.current += 1;
    setDragging(true);
  };
  const onDragOver = (e: DragEvent) => {
    if (!isFileDrag(e)) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = "copy";
  };
  const onDragLeave = (e: DragEvent) => {
    if (!isFileDrag(e)) return;
    dragDepth.current = Math.max(0, dragDepth.current - 1);
    if (dragDepth.current === 0) setDragging(false);
  };
  const onDrop = (e: DragEvent) => {
    if (!isFileDrag(e)) return;
    e.preventDefault();
    dragDepth.current = 0;
    setDragging(false);
    draft.addFiles(Array.from(e.dataTransfer.files));
    textRef.current?.focus();
  };

  return (
    <RightPanel>
      <section
        role="complementary"
        aria-labelledby={`${uid}-title`}
        onKeyDown={onPanelKey}
        onDragEnter={onDragEnter}
        onDragOver={onDragOver}
        onDragLeave={onDragLeave}
        onDrop={onDrop}
        className={[
          "fixed bottom-0 right-0 top-14 z-30 flex w-full flex-col border-l border-line bg-surface shadow-xl sm:w-[420px]",
          "lg:relative lg:top-0 lg:z-auto lg:h-full lg:shadow-none",
        ].join(" ")}
      >
        <header className="flex items-center gap-2 border-b border-line px-4 py-2.5">
          <div className="min-w-0 flex-1">
            <h2 id={`${uid}-title`} className="font-display text-sm font-semibold text-ink">Run chat</h2>
          </div>
          <label className="flex items-center gap-1.5 text-xs text-slate">
            <input type="checkbox" checked={showActivity} onChange={(e) => setShowActivity(e.target.checked)} />
            Agent activity
          </label>
          <button type="button" className="rounded p-1 text-slate hover:bg-canvas hover:text-ink" onClick={onClose} aria-label="Close chat" title="Close (Esc)">
            <XMarkIcon className="h-4 w-4" />
          </button>
        </header>

        <div
          ref={listRef}
          onScroll={onScroll}
          // Images load after the scroll-to-bottom: keep following the newest item.
          onLoadCapture={follow}
          // relative: absolutely positioned descendants (sr-only text) are laid out and
          // clipped in this scroller; otherwise they overflow the panel and the page.
          className="relative min-h-0 flex-1 overflow-y-auto px-4 py-4"
        >
          {!loaded ? (
            <p className="text-xs text-slate" role="status">Loading messages…</p>
          ) : items.length === 0 ? (
            <div className="px-4 py-10 text-center text-sm text-slate">
              <p className="font-display font-medium text-ink">No messages yet</p>
              <p className="mx-auto mt-1.5 max-w-xs text-xs leading-relaxed">
                {terminal
                  ? "Ask what the run found or why it did something. You can attach screenshots."
                  : "Ask what the agents found so far, or tell them what to look at — requests become work in the run and their progress shows here. You can attach screenshots."}
              </p>
            </div>
          ) : (
            <ol className="space-y-4 [&>.act+.act]:!mt-1.5" aria-live="polite" aria-label="Messages">
              {items.map((it) =>
                it.kind === "user" ? (
                  <UserMessage
                    key={it.key}
                    item={it}
                    runId={runId}
                    terminal={terminal}
                    busy={anywayBusy === it.message.id}
                    error={anywayError?.id === it.message.id ? anywayError.text : null}
                    onSendAnyway={() => void forward(it.message.id)}
                    onOpenImage={setPreview}
                  />
                ) : it.kind === "reply" ? (
                  <AssistantReply key={it.key} item={it} runId={runId} onOpenImage={setPreview} />
                ) : (
                  <ActivityPost key={it.key} item={it} />
                ),
              )}
            </ol>
          )}
          {loadError && <p className="mt-2 text-xs text-severity-medium">Could not refresh messages ({loadError}). Retrying.</p>}
        </div>

        <Composer
          uid={uid}
          draft={draft}
          terminal={terminal}
          textRef={textRef}
          onSent={() => {
            stickToBottom.current = true;
            textRef.current?.focus();
          }}
          onOpenImage={setPreview}
        />

        {dragging && (
          <div className="pointer-events-none absolute inset-2 z-10 flex flex-col items-center justify-center gap-2 rounded-lg border-2 border-dashed border-hint-line bg-hint-soft/90 text-sm font-medium text-hint-ink">
            <PhotoIcon className="h-7 w-7 text-hint" aria-hidden="true" />
            Drop images to attach
          </div>
        )}
        {preview && <Lightbox image={preview} onClose={() => setPreview(null)} />}
      </section>
    </RightPanel>
  );
}

function Composer({
  uid,
  draft,
  terminal,
  textRef,
  onSent,
  onOpenImage,
}: {
  uid: string;
  draft: ChatDraft;
  terminal: boolean;
  textRef: RefObject<HTMLTextAreaElement>;
  onSent: () => void;
  onOpenImage: (img: LightboxImage) => void;
}) {
  const fileRef = useRef<HTMLInputElement>(null);
  const { text, setText, images, notices, error, phase, canSend } = draft;
  const busy = phase !== null;

  // Auto-grow up to ~8 lines, then scroll.
  useLayoutEffect(() => {
    const el = textRef.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight, 200)}px`;
  }, [text, textRef]);

  async function submit(e?: FormEvent) {
    e?.preventDefault();
    if (await draft.submit()) onSent();
  }

  const onKey = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
      e.preventDefault();
      void submit();
    }
  };

  const onPaste = (e: ClipboardEvent<HTMLTextAreaElement>) => {
    const files = Array.from(e.clipboardData?.files ?? []);
    if (!files.length) return;
    e.preventDefault();
    draft.addFiles(files);
  };

  const full = images.length >= MAX_IMAGES;
  return (
    <form onSubmit={submit} className="border-t border-line bg-surface px-3 pb-3 pt-2.5" noValidate>
      {terminal && (
        <p className="mb-2 px-1 text-[11px] leading-snug text-slate">This run has finished — questions only; new directions can't be applied.</p>
      )}
      <div className="rounded-xl border border-line bg-surface shadow-card transition focus-within:border-hint-line focus-within:ring-2 focus-within:ring-hint/15">
        {images.length > 0 && (
          <ul className="flex flex-wrap gap-2 px-3 pt-3" aria-label="Images to send">
            {images.map((img) => (
              <li key={img.key} className="group relative">
                <button
                  type="button"
                  onClick={() => onOpenImage({ localUrl: img.previewUrl, alt: img.file.name || "image" })}
                  className="block h-14 w-14 overflow-hidden rounded-lg border border-line bg-canvas"
                  aria-label={`Preview ${img.file.name || "image"}`}
                  title={img.file.name}
                >
                  <img src={img.previewUrl} alt="" className={`h-full w-full object-cover ${busy && !img.uploaded ? "opacity-60" : ""}`} />
                </button>
                <button
                  type="button"
                  onClick={() => draft.removeImage(img.key)}
                  disabled={busy}
                  className="absolute -right-1.5 -top-1.5 rounded-full border border-line bg-surface p-0.5 text-slate shadow-card hover:text-ink disabled:hidden"
                  aria-label={`Remove ${img.file.name || "image"}`}
                  title="Remove"
                >
                  <XMarkIcon className="h-3 w-3" aria-hidden="true" />
                </button>
              </li>
            ))}
          </ul>
        )}
        <label htmlFor={`${uid}-text`} className="sr-only">Message</label>
        <textarea
          id={`${uid}-text`}
          ref={textRef}
          className="block max-h-[200px] w-full resize-none bg-transparent px-3 py-2.5 text-sm leading-relaxed text-ink outline-none placeholder:text-slate/70"
          rows={1}
          maxLength={MESSAGE_MAX}
          value={text}
          placeholder="Ask about this run, or tell the agents what to look at…"
          onChange={(e) => setText(e.target.value)}
          onKeyDown={onKey}
          onPaste={onPaste}
        />
        <div className="flex items-center gap-2 px-2 pb-2">
          <input
            ref={fileRef}
            type="file"
            accept={IMAGE_ACCEPT}
            multiple
            className="hidden"
            tabIndex={-1}
            aria-hidden="true"
            onChange={(e) => {
              draft.addFiles(Array.from(e.target.files ?? []));
              e.target.value = "";
              textRef.current?.focus();
            }}
          />
          <button
            type="button"
            onClick={() => fileRef.current?.click()}
            disabled={busy || full}
            className="rounded-md p-1.5 text-slate transition hover:bg-canvas hover:text-ink disabled:opacity-40"
            aria-label="Attach images"
            title={full ? `Up to ${MAX_IMAGES} images per message` : "Attach images (PNG, JPEG, WebP, GIF · up to 3.75 MB)"}
          >
            <PaperClipIcon className="h-5 w-5" aria-hidden="true" />
          </button>
          <span className="min-w-0 flex-1 truncate text-[11px] text-slate" role="status">
            {phase === "uploading"
              ? `Uploading ${images.length === 1 ? "image" : "images"}…`
              : phase === "sending"
                ? "Sending…"
                : text.length > MESSAGE_MAX - 200
                  ? `${text.length}/${MESSAGE_MAX}`
                  : ""}
          </span>
          <button
            type="submit"
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg bg-accent text-white transition hover:brightness-110 disabled:bg-line disabled:text-slate"
            disabled={!canSend}
            aria-label={busy ? "Sending" : "Send"}
            title="Send (Enter)"
          >
            {busy ? (
              <span className="h-3.5 w-3.5 animate-spin rounded-full border-2 border-white/40 border-t-white" aria-hidden="true" />
            ) : (
              <ArrowUpIcon className="h-4 w-4" aria-hidden="true" />
            )}
          </button>
        </div>
      </div>
      {notices.length > 0 && (
        <div role="alert" className="mt-2 flex items-start gap-2 rounded-md border border-severity-medium/30 bg-severity-medium/5 px-2.5 py-1.5 text-xs text-severity-medium">
          <ul className="min-w-0 flex-1 space-y-0.5">
            {notices.map((n, i) => <li key={i} className="break-words">{n}</li>)}
          </ul>
          <button type="button" onClick={draft.dismissNotices} className="shrink-0 rounded p-0.5 hover:bg-severity-medium/10" aria-label="Dismiss">
            <XMarkIcon className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
      )}
      {error && (
        <p role="alert" className="mt-2 rounded-md border border-severity-critical/40 bg-red-50 px-2.5 py-1.5 text-xs text-severity-critical">{error}</p>
      )}
      <p className="mt-1.5 px-1 text-[11px] text-slate/80">Enter to send · Shift+Enter for a new line · paste or drop images</p>
    </form>
  );
}

function Chip({ label, tone }: { label: string; tone: ProgressTone }) {
  return <span className={`inline-block max-w-full break-words rounded border px-1.5 py-px text-[11px] font-medium ${CHIP_CLASS[tone]}`}>{label}</span>;
}

function UserMessage({
  item,
  runId,
  terminal,
  busy,
  error,
  onSendAnyway,
  onOpenImage,
}: {
  item: Extract<TimelineItem, { kind: "user" }>;
  runId: string;
  terminal: boolean;
  busy: boolean;
  error: string | null;
  onSendAnyway: () => void;
  onOpenImage: (img: LightboxImage) => void;
}) {
  const m = item.message;
  const chip = progressLabel(m);
  const d = m.direction;
  const atts = m.attachments ?? [];
  const body = m.text.trim();
  return (
    <li className="ml-10 flex flex-col items-end">
      {atts.length > 0 && (
        <ul className="mb-1.5 flex flex-wrap justify-end gap-1.5" aria-label="Attached images">
          {atts.map((a) => (
            <li key={a.id}>
              <button
                type="button"
                onClick={() => onOpenImage({ apiPath: a.url, alt: a.filename || "image" })}
                className="block overflow-hidden rounded-lg border border-line bg-canvas"
                aria-label={`Open ${a.filename || "image"}`}
                title={a.filename}
              >
                <AuthImage apiPath={a.url} alt={a.filename || "image"} className="block h-20 w-20 object-cover" />
              </button>
            </li>
          ))}
        </ul>
      )}
      {body && (
        <div className="min-w-0 max-w-full rounded-2xl rounded-br-md bg-hint-soft px-3.5 py-2 text-sm text-ink">
          <ChatMarkdown text={body} runId={runId} onOpenImage={onOpenImage} variant="user" />
        </div>
      )}
      <p className="mt-1 flex flex-wrap items-center justify-end gap-x-1.5 text-[11px] text-slate">
        <span>{m.created_by_name || "analyst"}</span>·<time dateTime={m.created_at}>{clockTime(m.created_at)}</time>
        {!d && chip && <>· <Chip {...chip} /></>}
        {canSendAnyway(m, terminal) && m.status !== "failed" && (
          <>
            ·
            <button
              type="button"
              className="rounded font-medium text-slate underline-offset-2 hover:text-hint-ink hover:underline disabled:opacity-60"
              onClick={onSendAnyway}
              disabled={busy}
              title="The chat agent did not send this to the agents. Send it as work for them."
            >
              {busy ? "Sending…" : "Send to the agents"}
            </button>
          </>
        )}
      </p>
      {d && (
        <div className="mt-1.5 w-full rounded-lg border border-line bg-surface px-3 py-2 text-xs shadow-card">
          <p className="font-semibold text-hint-ink">{d.kind === "guide" ? "Guidance" : "New investigation"}</p>
          <p className="mt-0.5 break-words text-ink">{d.title}</p>
          {chip && <p className="mt-1.5"><Chip {...chip} /></p>}
        </div>
      )}
      {m.status === "failed" && m.error && <p className="mt-0.5 text-right text-[11px] text-severity-critical">{m.error}</p>}
      {canSendAnyway(m, terminal) && m.status === "failed" && (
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

function AssistantReply({
  item,
  runId,
  onOpenImage,
}: {
  item: Extract<TimelineItem, { kind: "reply" }>;
  runId: string;
  onOpenImage: (img: LightboxImage) => void;
}) {
  const m = item.message;
  return (
    <li className="group/reply text-sm text-ink">
      <ChatMarkdown text={item.text} runId={runId} onOpenImage={onOpenImage} />
      <div className="mt-1 flex items-center gap-1.5 text-[11px] text-slate">
        <CopyButton getText={() => item.text} label="Copy reply" className="-ml-1" />
        <span className="font-medium text-hint-ink">Chat agent</span>
        {m.replied_at && <>· <time dateTime={m.replied_at}>{clockTime(m.replied_at)}</time></>}
        {m.reply_model && <span className="mono min-w-0 truncate text-slate/70" title={m.reply_model}>· {m.reply_model}</span>}
      </div>
    </li>
  );
}

function ActivityPost({ item }: { item: Extract<TimelineItem, { kind: "activity" }> }) {
  return (
    <li className="act flex items-baseline gap-1.5 text-[11px] leading-snug text-slate">
      <span className={`mt-1 h-1.5 w-1.5 shrink-0 self-start rounded-full ${DOT_CLASS[item.tone]}`} aria-hidden="true" />
      <span className="min-w-0 flex-1 break-words">
        <span className="font-medium text-ink">{item.who}</span> {item.text}
      </span>
      <time dateTime={item.at} className="shrink-0 tabular-nums">{clockTime(item.at)}</time>
    </li>
  );
}
