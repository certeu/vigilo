// The run's chat messages, polled: every 1 s while a question is being answered or a
// direction is in flight, every 5 s otherwise while the run is live, not at all once
// the run is finished and nothing is pending (see pollInterval).
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { runChatApi } from "./api";
import { pollInterval, upsertMessage } from "./chatModel";
import type { RunMessage } from "./types";

export interface RunMessagesData {
  /** Oldest first. */
  messages: RunMessage[];
  loaded: boolean;
  loadError: string | null;
  send: (text: string, attachmentIds?: readonly string[]) => Promise<RunMessage>;
  sendAnyway: (messageId: string) => Promise<RunMessage>;
  refresh: () => Promise<void>;
}

export function useRunMessages(runId: string, terminal: boolean): RunMessagesData {
  const [messages, setMessages] = useState<RunMessage[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const current = useRef(runId);
  current.current = runId;

  const refresh = useCallback(async () => {
    try {
      const list = await runChatApi.messages(runId);
      if (current.current !== runId) return;
      setMessages(Array.isArray(list) ? list : []);
      setLoadError(null);
    } catch (e) {
      if (current.current === runId) setLoadError(e instanceof Error ? e.message : "Could not load messages");
    } finally {
      if (current.current === runId) setLoaded(true);
    }
  }, [runId]);

  // Another run: never show the previous one's messages.
  useEffect(() => {
    setMessages([]);
    setLoaded(false);
    setLoadError(null);
    void refresh();
  }, [refresh]);

  const interval = loaded ? pollInterval(messages, terminal) : null;
  const refreshRef = useRef(refresh);
  refreshRef.current = refresh;
  useEffect(() => {
    if (interval == null) return;
    const t = setInterval(() => { void refreshRef.current(); }, interval);
    return () => clearInterval(t);
  }, [interval]);

  const send = useCallback(
    async (text: string, attachmentIds: readonly string[] = []) => {
      const m = await runChatApi.send(runId, text, attachmentIds);
      if (current.current === runId) setMessages((l) => upsertMessage(l, m));
      return m;
    },
    [runId],
  );

  const sendAnyway = useCallback(
    async (messageId: string) => {
      const m = await runChatApi.sendAnyway(runId, messageId);
      if (current.current === runId) setMessages((l) => upsertMessage(l, m));
      return m;
    },
    [runId],
  );

  return useMemo(
    () => ({ messages, loaded, loadError, send, sendAnyway, refresh }),
    [messages, loaded, loadError, send, sendAnyway, refresh],
  );
}
