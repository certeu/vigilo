import { describe, expect, it } from "vitest";
import { MAX_IMAGE_BYTES, canSubmit, checkImages, formatBytes, runAttachmentPath } from "./attachments";

const f = (name: string, type: string, size = 1000) => ({ name, type, size });
const RUN = "71f43e65-a6d5-4fbc-b745-293d7cefce52";
const ORIGIN = "http://127.0.0.1:18690";

describe("checkImages", () => {
  it("accepts PNG, JPEG, WebP and GIF", () => {
    const files = [f("a.png", "image/png"), f("b.jpg", "image/jpeg"), f("c.webp", "image/webp"), f("d.gif", "image/gif")];
    expect(checkImages(0, files)).toEqual({ accepted: files, errors: [] });
  });

  it("rejects other types, SVG included", () => {
    const r = checkImages(0, [f("x.svg", "image/svg+xml"), f("notes.pdf", "application/pdf"), f("", "")]);
    expect(r.accepted).toEqual([]);
    expect(r.errors).toEqual([
      "“x.svg” can't be attached — only PNG, JPEG, WebP or GIF images.",
      "“notes.pdf” can't be attached — only PNG, JPEG, WebP or GIF images.",
      "This file can't be attached — only PNG, JPEG, WebP or GIF images.",
    ]);
  });

  it("rejects files over 3.75 MB (the API limit) and empty files", () => {
    expect(MAX_IMAGE_BYTES).toBe(3_750_000);
    const ok = f("ok.png", "image/png", MAX_IMAGE_BYTES);
    const r = checkImages(0, [f("big.png", "image/png", MAX_IMAGE_BYTES + 1), ok, f("zero.png", "image/png", 0)]);
    expect(r.accepted).toEqual([ok]);
    expect(r.errors).toEqual(["“big.png” is larger than 3.75 MB.", "“zero.png” is empty."]);
  });

  it("stops at 4 images per message, counting the draft", () => {
    const r = checkImages(2, [f("1.png", "image/png"), f("2.png", "image/png"), f("3.png", "image/png"), f("4.png", "image/png")]);
    expect(r.accepted.map((x) => x.name)).toEqual(["1.png", "2.png"]);
    expect(r.errors).toEqual(["Up to 4 images per message — 2 not added."]);
    expect(checkImages(4, [f("5.png", "image/png")]).accepted).toEqual([]);
  });
});

describe("canSubmit", () => {
  it("needs text or an image, and text within the limit", () => {
    expect(canSubmit("  ", 0, 10)).toBe(false);
    expect(canSubmit("  ", 1, 10)).toBe(true);
    expect(canSubmit("hi", 0, 10)).toBe(true);
    expect(canSubmit("x".repeat(11), 1, 10)).toBe(false);
  });
});

describe("runAttachmentPath", () => {
  const id = "0b6f1a52-6a7e-4c1e-9b39-0f6f7f0f2c11";
  it("accepts this run's attachment URL, with or without /api or the origin", () => {
    const want = `/runs/${RUN}/attachments/${id}`;
    expect(runAttachmentPath(`/runs/${RUN}/attachments/${id}`, RUN, ORIGIN)).toBe(want);
    expect(runAttachmentPath(`/api/runs/${RUN}/attachments/${id}`, RUN, ORIGIN)).toBe(want);
    expect(runAttachmentPath(`${ORIGIN}/api/runs/${RUN}/attachments/${id}`, RUN, ORIGIN)).toBe(want);
  });

  it("rejects other runs, other origins and other paths", () => {
    expect(runAttachmentPath(`/runs/other-run/attachments/${id}`, RUN, ORIGIN)).toBeNull();
    expect(runAttachmentPath(`https://evil.example/api/runs/${RUN}/attachments/${id}`, RUN, ORIGIN)).toBeNull();
    expect(runAttachmentPath(`//evil.example/runs/${RUN}/attachments/${id}`, RUN, ORIGIN)).toBeNull();
    expect(runAttachmentPath(`/runs/${RUN}/attachments/${id}/x`, RUN, ORIGIN)).toBeNull();
    expect(runAttachmentPath(`/runs/${RUN}/attachments/${id}?a=1`, RUN, ORIGIN)).toBeNull();
    expect(runAttachmentPath(`/runs/${RUN}/attachments/%2e%2e`, RUN, ORIGIN)).toBeNull();
    expect(runAttachmentPath(`/runs/${RUN}/attachments/../../users/me`, RUN, ORIGIN)).toBeNull();
    expect(runAttachmentPath(`/runs/${RUN}/logs`, RUN, ORIGIN)).toBeNull();
    expect(runAttachmentPath("data:image/png;base64,AAAA", RUN, ORIGIN)).toBeNull();
    expect(runAttachmentPath("javascript:alert(1)", RUN, ORIGIN)).toBeNull();
    expect(runAttachmentPath("", RUN, ORIGIN)).toBeNull();
    expect(runAttachmentPath(`/runs/${RUN}/attachments/${id}`, "", ORIGIN)).toBeNull();
  });
});

describe("formatBytes", () => {
  it("shows KB below 1 MB and MB above", () => {
    expect(formatBytes(1)).toBe("1 KB");
    expect(formatBytes(640_000)).toBe("640 KB");
    expect(formatBytes(1_234_567)).toBe("1.2 MB");
  });
});
