// The white-box run chat on RunDetail: the header toggle (rendered in place) plus the
// chat panel (portaled into the shell's right column). Owns the open state and which
// replies have been seen.
import { useCallback, useEffect, useRef, useState } from "react";
import { ChatToggle } from "./ChatToggle";
import { RunChatPanel } from "./RunChatPanel";
import { repliedIds, unreadCount } from "./chatModel";
import type { ActivityEntry } from "./types";
import { useRunMessages } from "./useRunMessages";

export function RunChat({ runId, terminal, activity }: { runId: string; terminal: boolean; activity: readonly ActivityEntry[] }) {
  const chat = useRunMessages(runId, terminal);
  const { messages, loaded } = chat;
  const [open, setOpen] = useState(false);
  const toggleRef = useRef<HTMLButtonElement>(null);
  // Replies already seen. Seeded with the replies present at first load so a page reload
  // does not flag old answers as new; afterwards a reply counts as seen once the panel shows it.
  const [seen, setSeen] = useState<ReadonlySet<string>>(() => new Set());
  const seeded = useRef(false);

  useEffect(() => {
    if (!loaded) return;
    if (!seeded.current || open) {
      seeded.current = true;
      const ids = repliedIds(messages);
      setSeen((prev) => (ids.every((id) => prev.has(id)) ? prev : new Set([...prev, ...ids])));
    }
  }, [loaded, open, messages]);

  const toggle = useCallback(() => setOpen((o) => !o), []);
  const close = useCallback(() => {
    setOpen(false);
    toggleRef.current?.focus();
  }, []);

  const unread = open ? 0 : unreadCount(messages, seen);
  return (
    <>
      <ChatToggle ref={toggleRef} open={open} onToggle={toggle} unread={unread} terminal={terminal} count={messages.length} />
      <RunChatPanel runId={runId} open={open} onClose={close} terminal={terminal} chat={chat} activity={activity} />
    </>
  );
}
