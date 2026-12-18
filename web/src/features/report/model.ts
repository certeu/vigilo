// In-app white-box report: data shape served by GET /runs/{id}/report/view and the
// plain-language wording shown to developers. Raw pipeline values (harness_error,
// not_testable, ...) are never shown as such; they are translated here. The findings
// are presented as the run's markdown report presents them: its findings table gives the
// reported issues (related findings grouped under a lead), the rest are hardening items.

export interface PatchFile {
  name: string;
  diff: string;
  truncated: boolean;
}

export interface GroupMember {
  id: string;
  title: string;
  location: string;
  proof: string;
  proof_script: string;
  severity: string;
}

export interface ReportFinding {
  id: string;
  title: string;
  source: "code" | "dependency";
  category: string;
  severity: string;
  confidence: string;
  proof: string;
  possible_false_positive: boolean;
  in_report: boolean;
  /** The repository's accepted risk this finding matched (.vigilo/accepted-risks.yml), or "". */
  accepted_risk?: string;
  cwe: string;
  location: string;
  description: string;
  evidence: string;
  legitimate_reason: string;
  combines: string[];
  attack_path: string[];
  entry_point: string;
  data_flow: string;
  preconditions: string[];
  proof_summary: string;
  proof_input: string;
  rationale: string;
  note: string;
  conditional_on: string[];
  reachability: string;
  package: string;
  fixed_version: string;
  cves: string;
  manifest: string;
  references: string[];
  fix_status: string;
  fix_method: string;
  has_fix: boolean;
  proof_script: string;
  patches: PatchFile[];
  // alignment with the markdown report
  hardening?: boolean;
  member_of?: string;
  members?: GroupMember[];
  demonstrated_by?: string[];
  partial_by?: string[];
  writeup?: { exploit?: string; proof?: string; remediation?: string };
}

export interface FixSummary {
  patches: number;
  findings_covered: number;
  verified: number;
  incomplete: number;
  not_verified: number;
}

export interface RootCause {
  title: string;
  affected: string[];
  description: string;
  remediation: string;
}

export interface ReportMeta {
  name: string;
  commit: string;
  source: string;
  finished_at: string | null;
  context: { description?: string; focus?: string | string[]; avoid?: string | string[] };
}

export interface AcceptedRisk {
  id: string;
  title: string;
  routes: string[];
  components: string[];
  files: string[];
  exposure: string;
  rationale: string;
  reference: string;
  accepted_by: string;
  accepted_on: string;
  review_by: string;
  review_overdue: boolean;
  /** IDs of the findings of this run that matched it. */
  findings: string[];
}

export interface AcceptedRisks {
  source: string;
  entries: AcceptedRisk[];
  problems: string[];
}

export interface ReportViewData {
  exists: boolean;
  findings?: ReportFinding[];
  fixes?: FixSummary;
  proof_scripts?: number;
  report_markdown?: string;
  remediation_markdown?: string;
  summary?: { scope?: string[]; risks?: string[]; priorities?: string[] };
  root_causes?: RootCause[];
  models?: string[];
  live_target?: string;
  /** False when the run did not check third-party libraries (no supply-chain analysis). */
  dependencies_checked?: boolean;
  /** The repository's accepted risks; null when it declares none. */
  accepted_risks?: AcceptedRisks | null;
  meta?: ReportMeta;
}

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export const SEVERITY_LABEL: Record<string, string> = {
  critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info",
};
export const SEVERITY_MEANING: Record<string, string> = {
  critical: "Severe impact, exploitable without special conditions (for example remote code execution or full takeover). Fix immediately.",
  high: "Significant impact, or easy to exploit. Fix soon.",
  medium: "Limited impact, or needs specific preconditions.",
  low: "Minor impact.",
  info: "No direct security impact; for information.",
};

export const CONFIDENCES = ["confirmed", "potential", "conditional", "theoretical", "defense-in-depth"] as const;
export const CONFIDENCE_LABEL: Record<string, string> = {
  confirmed: "Confirmed", potential: "Potential", conditional: "Conditional",
  theoretical: "Theoretical", "defense-in-depth": "Defense in depth", unrated: "Not rated",
};
export const CONFIDENCE_MEANING: Record<string, string> = {
  confirmed: "The evidence establishes the issue in the default setup.",
  potential: "Strong evidence in the code, not fully demonstrated.",
  conditional: "Real, but only with a specific configuration or deployment (see \"Only if\" in the finding).",
  theoretical: "The weak pattern exists, but no realistic way to exploit it was found.",
  "defense-in-depth": "Not exploitable on its own: a hardening recommendation.",
};

export const PROOF: Record<string, [string, string]> = {
  confirmed: ["Demonstrated", "A proof script reproduced the issue against the code."],
  partial: ["Partly demonstrated", "A proof script ran, but it does not show the complete attack: see \"Why this rating\"."],
  not_testable: ["Not demonstrated", "Could not be reproduced automatically (it typically needs a running application or a specific configuration). The finding is based on code analysis."],
  false_positive: ["Not reproducible", "The proof did not reproduce the issue: treat it as unlikely."],
  unconfirmed: ["Not attempted", "No proof was attempted: the finding comes from code analysis only."],
};

export const FIX_OUTCOMES: [string, string][] = [
  ["Fix verified", "The proof script now prints NOT_VULNERABLE: the patch removes the issue the proof demonstrated."],
  ["Fix incomplete", "The proof script still prints VULNERABLE: the patch does not fully fix the issue."],
  ["Not verified: proof could not run", "The proof script failed to run in the scan environment (for example, the project's build tools or runtime were missing). Apply the patch and run the proof script yourself."],
  ["Not verified: no proof script", "No proof script exists for this finding, so the patch was only checked to apply cleanly. Review and test it yourself."],
];

export const DEPENDENCY_INTRO =
  "Known vulnerabilities (CVEs) in the third-party libraries this project uses. Each one is rated by whether the vulnerable part of the library is actually reachable from this application: a critical CVE in a library function the application never calls is rated low or informational. The usual fix is to upgrade the library to the \"Fixed in\" version.";

export const ACCEPTED_INTRO =
  "Behaviour the repository documents as accepted by design. Findings that lie fully inside one of these decisions are listed here and not counted as issues; anything beyond an accepted scope is reported as a normal issue.";
export const HARDENING_INTRO =
  "Weaknesses Vigilo did not count as reported issues: not exploitable as found, contained by the deployment, or library vulnerabilities whose vulnerable code the application does not reach. Worth fixing when convenient.";

// Official CWE names (MITRE); unknown ids are shown with their link only.
export const CWE_NAMES: Record<string, string> = {
  "15": "External Control of System or Configuration Setting", "20": "Improper Input Validation",
  "22": "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
  "78": "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
  "79": "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
  "89": "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
  "94": "Improper Control of Generation of Code ('Code Injection')",
  "113": "Improper Neutralization of CRLF Sequences in HTTP Headers ('HTTP Request/Response Splitting')",
  "180": "Incorrect Behavior Order: Validate Before Canonicalize", "200": "Exposure of Sensitive Information to an Unauthorized Actor",
  "209": "Generation of Error Message Containing Sensitive Information", "284": "Improper Access Control", "285": "Improper Authorization",
  "287": "Improper Authentication", "288": "Authentication Bypass Using an Alternate Path or Channel", "294": "Authentication Bypass by Capture-replay",
  "295": "Improper Certificate Validation", "297": "Improper Validation of Certificate with Host Mismatch", "306": "Missing Authentication for Critical Function",
  "307": "Improper Restriction of Excessive Authentication Attempts", "311": "Missing Encryption of Sensitive Data", "319": "Cleartext Transmission of Sensitive Information",
  "327": "Use of a Broken or Risky Cryptographic Algorithm", "330": "Use of Insufficiently Random Values", "345": "Insufficient Verification of Data Authenticity",
  "346": "Origin Validation Error", "347": "Improper Verification of Cryptographic Signature", "352": "Cross-Site Request Forgery (CSRF)",
  "384": "Session Fixation", "400": "Uncontrolled Resource Consumption", "409": "Improper Handling of Highly Compressed Data (Data Amplification)",
  "434": "Unrestricted Upload of File with Dangerous Type", "441": "Unintended Proxy or Intermediary ('Confused Deputy')",
  "444": "Inconsistent Interpretation of HTTP Requests ('HTTP Request/Response Smuggling')", "502": "Deserialization of Untrusted Data",
  "522": "Insufficiently Protected Credentials", "532": "Insertion of Sensitive Information into Log File", "601": "URL Redirection to Untrusted Site ('Open Redirect')",
  "611": "Improper Restriction of XML External Entity Reference", "613": "Insufficient Session Expiration", "639": "Authorization Bypass Through User-Controlled Key",
  "668": "Exposure of Resource to Wrong Sphere", "674": "Uncontrolled Recursion", "706": "Use of Incorrectly-Resolved Name or Reference",
  "749": "Exposed Dangerous Method or Function", "770": "Allocation of Resources Without Limits or Throttling",
  "776": "Improper Restriction of Recursive Entity References in DTDs ('XML Entity Expansion')", "798": "Use of Hard-coded Credentials",
  "841": "Improper Enforcement of Behavioral Workflow", "862": "Missing Authorization", "863": "Incorrect Authorization",
  "916": "Use of Password Hash With Insufficient Computational Effort", "918": "Server-Side Request Forgery (SSRF)",
  "942": "Permissive Cross-domain Policy with Untrusted Domains", "1021": "Improper Restriction of Rendered UI Layers or Frames",
  "1333": "Inefficient Regular Expression Complexity",
};

export function cweList(value: string): { id: string; name: string; url: string }[] {
  return (value.match(/CWE-\d+/g) ?? []).map((id) => ({
    id, name: CWE_NAMES[id.slice(4)] ?? "", url: `https://cwe.mitre.org/data/definitions/${id.slice(4)}.html`,
  }));
}

export function proofLabel(proof: string): string {
  return PROOF[proof]?.[0] ?? "";
}

export const isAccepted = (f: ReportFinding) => !!f.accepted_risk;
export const isReported = (f: ReportFinding) => !f.member_of && !f.hardening && !isAccepted(f);
export const isHardening = (f: ReportFinding) => !f.member_of && !!f.hardening && !isAccepted(f);
export const isDemonstrated = (f: ReportFinding) => (f.demonstrated_by ?? (f.proof === "confirmed" ? [f.id] : [])).length > 0;
export const isPartly = (f: ReportFinding) => !isDemonstrated(f) && (f.partial_by ?? []).length > 0;

// One sentence on what happened to the finding's proposed fix, or "" without one.
export function fixText(f: Pick<ReportFinding, "has_fix" | "fix_status" | "fix_method" | "proof_script">): string {
  if (!f.has_fix) return "";
  if (f.fix_status === "pass") return "Fix verified.";
  if (f.fix_status === "fail") return "Fix incomplete: the proof still reproduces the issue after the patch. Do not rely on this patch as it is.";
  // the check runs per patch: a shared patch's failed proof run says nothing about a
  // finding that has no proof script of its own
  if (f.fix_method === "harness_error" && f.proof_script)
    return "Not verified: the proof script could not run in the scan environment. Apply the patch and run it yourself.";
  return "Not verified: no proof script for this finding. Review and test the patch yourself.";
}

export const isSevere = (f: ReportFinding) => f.severity === "critical" || f.severity === "high";

export function countBy<T extends string>(list: ReportFinding[], key: keyof ReportFinding, values: readonly T[]) {
  return values.map((v) => ({ key: v, value: list.filter((f) => f[key] === v).length }));
}

export function lines(value: string | string[] | undefined): string[] {
  if (Array.isArray(value)) return value.map((v) => String(v).trim()).filter(Boolean);
  return String(value ?? "").split("\n").map((v) => v.trim()).filter(Boolean);
}

// "Reviewed" ticks: kept in this browser, per run.
export function loadReviewed(runId: string): Set<string> {
  try { return new Set(JSON.parse(localStorage.getItem(`vigilo-reviewed:${runId}`) ?? "[]") as string[]); } catch { return new Set(); }
}
export function saveReviewed(runId: string, ids: Set<string>) {
  try { localStorage.setItem(`vigilo-reviewed:${runId}`, JSON.stringify([...ids])); } catch { /* storage unavailable */ }
}
