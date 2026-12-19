import { describe, expect, it } from "vitest";
import { preserveLineBreaks } from "./markdownText";

describe("preserveLineBreaks", () => {
  it("turns single newlines into hard breaks, keeps paragraphs", () => {
    expect(preserveLineBreaks("a\nb\n\nc")).toBe("a\\\nb\n\nc");
  });

  it("leaves fenced code untouched", () => {
    const t = "What is this about?\n\n```\nhel;o\nworld\n```\nafter\nmore";
    expect(preserveLineBreaks(t)).toBe("What is this about?\n\n```\nhel;o\nworld\n```\nafter\\\nmore");
    expect(preserveLineBreaks("~~~js\na\nb\n~~~")).toBe("~~~js\na\nb\n~~~");
  });

  it("does not break tables, lists, headings or existing breaks", () => {
    expect(preserveLineBreaks("| a | b |\n|---|---|\n| 1 | 2 |")).toBe("| a | b |\n|---|---|\n| 1 | 2 |");
    expect(preserveLineBreaks("intro\n- one\n- two")).toBe("intro\n- one\n- two");
    expect(preserveLineBreaks("# Title\ntext")).toBe("# Title\ntext");
    expect(preserveLineBreaks("x  \ny")).toBe("x  \ny");
    expect(preserveLineBreaks("a\r\nb")).toBe("a\\\nb");
  });
});
