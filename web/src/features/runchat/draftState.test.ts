import { describe, expect, it } from "vitest";
import { afterSend } from "./draftState";

const img = (key: string) => ({ key });

describe("afterSend", () => {
  it("clears what was sent", () => {
    const a = img("a");
    expect(afterSend([a], [a], "hello", "hello")).toEqual({ images: [], text: "", revoke: [a] });
  });

  it("keeps an image added while the message was sending", () => {
    const a = img("a");
    const late = img("late");
    const r = afterSend([a, late], [a], "hi", "hi");
    expect(r.images).toEqual([late]);
    expect(r.revoke).toEqual([a]);
  });

  it("matches images by key (an upload replaces the entry)", () => {
    const r = afterSend([{ key: "a", uploaded: true }], [{ key: "a", uploaded: false }], "", "");
    expect(r.images).toEqual([]);
    expect(r.revoke).toEqual([{ key: "a", uploaded: true }]);
  });

  it("keeps text typed while the message was sending", () => {
    expect(afterSend([], [], "hello and more", "hello").text).toBe("hello and more");
  });
});
