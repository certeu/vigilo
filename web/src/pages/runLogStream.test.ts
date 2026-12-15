import { describe, expect, it } from "vitest";
import { backoffMs, followLogStream, type LogStreamState } from "./runLogStream";

const enc = new TextEncoder();

// A response whose body delivers ``chunks`` one read at a time and then ends, or
// errors when ``drop`` (after the reader got every chunk).
function sse(chunks: string[], drop = false, status = 200): Response {
  let i = 0;
  const body = new ReadableStream<Uint8Array>({
    pull(c) {
      if (i < chunks.length) c.enqueue(enc.encode(chunks[i++]));
      else if (drop) c.error(new TypeError("network error"));
      else c.close();
    },
  });
  return new Response(body, { status });
}

const last = <T,>(xs: T[]): T | undefined => xs[xs.length - 1];
const data = (line: string) => `data: ${JSON.stringify({ line })}\n\n`;

function harness(responses: (() => Response)[], finishedAfter = Infinity) {
  const states: LogStreamState[] = [];
  const snapshots: string[][] = [];
  const sleeps: number[] = [];
  let calls = 0;
  const controller = new AbortController();
  const done = followLogStream<{ line: string }>({
    url: "/api/runs/r1/logs/stream",
    token: () => "tok",
    parse: (t) => JSON.parse(t),
    onEntries: (e) => snapshots.push(e.map((x) => x.line)),
    onState: (s) => states.push(s),
    isFinished: () => calls >= finishedAfter,
    signal: controller.signal,
    fetchFn: (async () => {
      const r = responses[Math.min(calls, responses.length - 1)]();
      calls += 1;
      return r;
    }) as typeof fetch,
    sleep: async (ms) => {
      sleeps.push(ms);
      if (sleeps.length > 20) controller.abort();
    },
  });
  return { done, states, snapshots, sleeps, calls: () => calls };
}

describe("run log stream", () => {
  it("reconnects after a dropped connection and replaces the replayed log", async () => {
    const h = harness([
      () => sse([data("a"), data("b")], true),
      () => sse([data("a"), data("b"), data("c"), "event: end\ndata: {}\n\n"]),
    ], 2);
    await h.done;
    expect(h.calls()).toBe(2);
    expect(last(h.snapshots)).toEqual(["a", "b", "c"]);
    expect(h.states).toEqual(["connecting", "live", "reconnecting", "live", "finished"]);
  });

  it("stops at the end of a finished run without reconnecting", async () => {
    const h = harness([() => sse([data("a"), "event: end\ndata: {}\n\n"])], 1);
    await h.done;
    expect(h.calls()).toBe(1);
    expect(h.sleeps).toEqual([]);
    expect(last(h.states)).toBe("finished");
  });

  it("follows on when the stream ends while the run is still active", async () => {
    const h = harness([
      () => sse([data("a"), "event: end\ndata: {}\n\n"]),
      () => sse([data("a"), data("b"), "event: end\ndata: {}\n\n"]),
    ], 2);
    await h.done;
    expect(h.calls()).toBe(2);
    expect(last(h.snapshots)).toEqual(["a", "b"]);
  });

  it("backs off while the server is unreachable", async () => {
    const h = harness([() => sse([], false, 502), () => sse([], false, 502), () => sse([], false, 502),
      () => sse(["event: end\ndata: {}\n\n"])], 4);
    await h.done;
    expect(h.sleeps).toEqual([1000, 2000, 4000]);
  });

  it("gives up when logged out", async () => {
    const h = harness([() => sse([], false, 401)]);
    await h.done;
    expect(h.calls()).toBe(1);
    expect(h.states).toEqual(["connecting", "disconnected"]);
  });

  it("caps the backoff at 15 seconds", () => {
    expect([0, 1, 2, 3, 4, 5, 9].map(backoffMs)).toEqual([1000, 2000, 4000, 8000, 15000, 15000, 15000]);
  });

  it("does not show a shorter log while a reconnect replays it", async () => {
    const h = harness([
      () => sse([data("a"), data("b"), data("c")], true),
      // The replay arrives in several chunks; the first ones are shorter than what is shown.
      () => sse([data("a"), data("b"), data("c") + data("d"), "event: end\ndata: {}\n\n"]),
    ], 2);
    await h.done;
    const lengths = h.snapshots.map((s) => s.length);
    expect(lengths).toEqual([...lengths].sort((x, y) => x - y));
    expect(last(h.snapshots)).toEqual(["a", "b", "c", "d"]);
  });

  it("backs off when the stream keeps ending while the run looks active", async () => {
    const h = harness([() => sse([data("a"), "event: end\ndata: {}\n\n"])], 5);
    await h.done;
    expect(h.sleeps).toEqual([1000, 2000, 4000, 8000]);
  });
});

