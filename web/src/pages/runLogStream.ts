// Follows a run's log over SSE (/runs/{id}/logs/stream) and reconnects when the
// connection drops, so a proxy timeout or a network blip does not freeze the page.
//
// Every connection streams the log from the beginning, so each one replaces what
// the previous one delivered (onEntries always gets the full list). The server ends
// a stream with an "end" event once the run is over, but also after a long time
// cap; the run's own status (isFinished) decides whether to reconnect.

export type LogStreamState = "connecting" | "live" | "reconnecting" | "finished" | "disconnected";

export interface FollowOptions<T> {
  url: string;
  token: () => string | null;
  parse: (data: string) => T;
  onEntries: (entries: T[]) => void;
  onState: (state: LogStreamState) => void;
  /** True once the run is in a terminal state. */
  isFinished: () => boolean;
  signal: AbortSignal;
  fetchFn?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
}

/** Wait before reconnect attempt ``n`` (0-based): 1 s, 2 s, 4 s, 8 s, then 15 s. */
export function backoffMs(n: number): number {
  return Math.min(15_000, 1000 * 2 ** Math.min(n, 4));
}

export async function followLogStream<T>(o: FollowOptions<T>): Promise<void> {
  const fetchFn = o.fetchFn ?? fetch;
  const sleep = o.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  let failures = 0;
  let ends = 0; // "end" events while the run still looked active, in a row
  let reported = 0; // length of the last list handed to onEntries
  const report = (list: T[]) => {
    reported = list.length;
    o.onEntries([...list]);
  };
  for (let first = true; !o.signal.aborted; first = false) {
    o.onState(first ? "connecting" : "reconnecting");
    let ended = false;
    const fresh: T[] = [];
    try {
      const token = o.token();
      const resp = await fetchFn(o.url, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
        signal: o.signal,
      });
      if (resp.status === 401 || resp.status === 403 || resp.status === 404) {
        // Logged out or no access: retrying cannot help. The page's own polling
        // reports it.
        o.onState("disconnected");
        return;
      }
      if (!resp.ok || !resp.body) throw new Error(`HTTP ${resp.status}`);
      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      o.onState("live");
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        failures = 0; // data arrived: the next drop starts the backoff over
        buf += decoder.decode(value, { stream: true });
        const events = buf.split("\n\n");
        buf = events.pop() ?? "";
        let changed = false;
        for (const ev of events) {
          const lines = ev.split("\n");
          if (lines.some((l) => l.trim() === "event: end")) {
            ended = true;
            continue;
          }
          const text = lines.find((l) => l.startsWith("data:"))?.slice(5).trim();
          if (text && text !== "{}") {
            fresh.push(o.parse(text));
            changed = true;
          }
        }
        // A reconnect replays the log from the start: hold the replay back until it
        // has caught up, so the log does not shrink (and lose the reader's place).
        if (changed && fresh.length >= reported) report(fresh);
      }
    } catch {
      if (o.signal.aborted) return;
    }
    // A complete replay that is shorter: the log itself changed (e.g. a legacy text
    // log replaced by the structured one). Show it as it is now.
    if (ended && fresh.length < reported) report(fresh);
    if (o.isFinished()) {
      o.onState("finished");
      return;
    }
    // An "end" while the run still looks active is the server's time cap, or a
    // status poll that has not caught up yet: follow on after a short wait.
    await sleep(ended ? backoffMs(ends++) : backoffMs(failures++));
    if (!ended) ends = 0;
  }
}
