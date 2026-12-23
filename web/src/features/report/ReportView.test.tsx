// The executive summary must not present unchecked libraries as a clean result.
import { describe, expect, it } from "vitest";
import { createElement } from "react";
import { renderToString } from "react-dom/server";
import { ReportView } from "./ReportView";
import type { AcceptedRisks, ReportFinding, ReportViewData } from "./model";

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

// Accepted risks (.vigilo/accepted-risks.yml): their own section, never counted as issues.
function finding(id: string, extra: Partial<ReportFinding> = {}): ReportFinding {
  return {
    id, title: `Finding ${id}`, source: "code", category: "authorization", severity: "high", confidence: "confirmed",
    proof: "", possible_false_positive: false, in_report: true, cwe: "", location: "app/x.py:1", description: "",
    evidence: "", legitimate_reason: "", combines: [], attack_path: [], entry_point: "", data_flow: "",
    preconditions: [], proof_summary: "", proof_input: "", rationale: "", note: "", conditional_on: [],
    reachability: "", package: "", fixed_version: "", cves: "", manifest: "", references: [], fix_status: "",
    fix_method: "", has_fix: false, proof_script: "", patches: [], hardening: false, ...extra,
  };
}

const risks: AcceptedRisks = {
  source: ".vigilo/accepted-risks.yml",
  problems: ["VG-9: its file app/y.py is outside the files of accepted risk 'reports'"],
  entries: [
    { id: "reports", title: "Team leads see other units' reports", routes: ["GET /reports/{unit}"], components: [],
      files: ["app/reports/*.py"], exposure: "read only", rationale: "Same data in HR.", reference: "docs/audit.md",
      accepted_by: "Security board", accepted_on: "2026-03-01", review_by: "2026-06-01", review_overdue: true,
      findings: ["VG-2"] },
    { id: "accounts", title: "Project leads see every account", routes: [], components: [], files: [],
      exposure: "list", rationale: "Staffing.", reference: "https://wiki.example/42", accepted_by: "",
      accepted_on: "", review_by: "", review_overdue: false, findings: [] },
  ],
};

describe("report: accepted risks", () => {
  it("lists them in their own section and leaves them out of the counts", () => {
    const html = render({ ...base, findings: [finding("VG-1"), finding("VG-2", { accepted_risk: "reports" })], accepted_risks: risks });
    expect(html).toContain("Accepted risks");
    expect(html).toContain("Team leads see other units&#x27; reports");
    expect(html).toContain("the review date has passed");
    expect(html).toContain("No finding of this run matched this decision.");
    expect(html).toContain("Entries that could not be applied");
    // one issue in the code, not two: the "critical or high" tile counts VG-1 only
    expect(html).toMatch(/Critical or high in the code<\/[a-z]+>(<[^>]+>)*1</);
  });

  it("has no section when the repository declares none", () => {
    const html = render({ ...base, findings: [finding("VG-1")] });
    expect(html).not.toContain("Accepted risks");
  });
});
