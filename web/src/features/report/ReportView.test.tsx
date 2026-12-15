// The executive summary must not present unchecked libraries as a clean result.
import { describe, expect, it } from "vitest";
import { createElement } from "react";
import { renderToString } from "react-dom/server";
import { ReportView } from "./ReportView";
import type { ReportViewData } from "./model";

const base: ReportViewData = { exists: true, findings: [], summary: {}, root_causes: [] };

function render(data: ReportViewData): string {
  // without React's text-node separators, so sentences read as one string
  return renderToString(createElement(ReportView, { data, runId: "r1" })).replace(/<!-- -->/g, "");
}

describe("report summary: dependencies", () => {
  it("says the libraries were not checked when the run had no supply-chain analysis", () => {
    const html = render({ ...base, dependencies_checked: false });
    expect(html).toContain("third-party libraries were not checked in this run");
    expect(html).toContain("Third-party libraries were not checked in this run.");
    expect(html).not.toContain("No library needs an urgent upgrade.");
    expect(html).toContain("Third-party dependencies were not checked in this run.");
    expect(html).toContain("Third-party libraries were not checked in this run (no supply-chain analysis).");
  });

  it("reports zero issues when the libraries were checked", () => {
    const html = render({ ...base, dependencies_checked: true });
    expect(html).toContain("No library needs an urgent upgrade.");
    expect(html).toContain("deployment files and third-party dependencies.");
    expect(html).not.toContain("not checked");
  });
});
