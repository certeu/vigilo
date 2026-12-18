// The chat markdown renderer: code blocks, safe links, no raw HTML, only this run's images.
import { describe, expect, it } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { ChatMarkdown } from "./ChatMarkdown";

const RUN = "run-1";
const ORIGIN = "http://ui.test";
const render = (text: string, variant: "reply" | "user" = "reply") =>
  renderToStaticMarkup(createElement(ChatMarkdown, { text, runId: RUN, onOpenImage: () => {}, variant, origin: ORIGIN }));

describe("ChatMarkdown", () => {
  it("renders fenced code as a code block with a copy button", () => {
    const html = render("Look:\n\n```python\nprint('x')\n```");
    expect(html).toMatch(/<pre><code class="language-python">print\(&#x27;x&#x27;\)\n<\/code><\/pre>/);
    expect(html).toContain('aria-label="Copy code"');
  });

  it("renders the analyst's fenced code too, without raw backticks", () => {
    const html = render("What is this about?\n\n```\nhel;o\n```", "user");
    expect(html).toContain("<pre><code>hel;o\n</code></pre>");
    expect(html).not.toContain("```");
    expect(html).toContain("markdown-chat-user");
  });

  it("keeps the analyst's single line breaks", () => {
    expect(render("one\ntwo", "user")).toContain("one<br/>");
  });

  it("shows a link's real destination: the URL is the link text", () => {
    // A reply may be steered by repository text: "[the docs](https://evil/?d=secret)"
    // must not hide where a click goes.
    const html = render("[the docs](https://example.org/a?d=s3cret) [bad](javascript:alert(1))");
    expect(html).toContain(
      '<a href="https://example.org/a?d=s3cret" target="_blank" rel="noopener noreferrer nofollow" title="https://example.org/a?d=s3cret">https://example.org/a?d=s3cret</a>');
    expect(html).not.toContain(">the docs<");
    expect(html).not.toContain("javascript:");
  });

  it("keeps non-web links inert", () => {
    const html = render("[mail](mailto:a@b.c) [file](file:///etc/passwd)");
    expect(html).not.toContain("<a ");
  });

  it("shows raw HTML as text", () => {
    const html = render('hi <img src="https://evil.example/x.png" onerror="alert(1)"> <b>bold</b>');
    expect(html).not.toMatch(/<img|<b>/);
    expect(html).toContain("&lt;b&gt;");
  });

  it("shows only this run's attachment images; any other image becomes its alt text", () => {
    const html = render(`![mine](/runs/${RUN}/attachments/abc-1) ![remote](https://evil.example/x.png) ![other](/runs/run-2/attachments/abc-1)`);
    expect(html).toContain('aria-label="Open image: mine"');
    expect(html).toContain("[remote]");
    expect(html).toContain("[other]");
    expect(html).not.toContain("evil.example");
    expect(html).not.toMatch(/<img/);
  });
});
