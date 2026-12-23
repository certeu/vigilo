import { createContext, Fragment, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { ChevronDownIcon, ChevronRightIcon } from "@heroicons/react/24/outline";
import { Bar, BarChart, Cell, LabelList, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { SeverityChip } from "../../components/ui";
import { ACCENT } from "../../lib/severity";
import {
  ACCEPTED_INTRO, CONFIDENCES, CONFIDENCE_LABEL, CONFIDENCE_MEANING, DEPENDENCY_INTRO, FIX_OUTCOMES, HARDENING_INTRO, PROOF,
  SEVERITIES, SEVERITY_LABEL, SEVERITY_MEANING, countBy, cweList, fixText, isAccepted, isDemonstrated, isHardening, isPartly,
  isReported, isSevere, lines, loadReviewed, proofLabel, saveReviewed,
  type AcceptedRisks, type FixSummary, type PatchFile, type ReportFinding, type ReportMeta, type ReportViewData,
} from "./model";

// One-hue ordinal ramp (dark = more certain), validated for colour-vision deficiency.
const CONFIDENCE_COLORS = ["#0e3d7e", "#1757ac", "#257de0", "#519ced", "#84b9f3"];
// Status colours for the charts: distinct steps so adjacent bars stay apart; rows are labelled.
const SEV_COLOR: Record<string, string> = {
  critical: "#dc3c3d", high: "#f18a59", medium: "#fbb315", low: "#8a93a3", info: "#b8bec9",
};
const AXIS = { fontSize: 12, fill: "#606A7B" };
const MAX_FIRST = 8;
// Agent-written markdown may point images at any server: rendering them would make the
// analyst's browser fetch them (beacons, data in the URL, internal hosts). Not rendered.
export const NO_IMAGES = ["img"];
type Part = "exploit" | "proof" | "remediation";

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;

interface Ctx {
  openFinding: (id: string) => void;
  openPart: (f: ReportFinding, part: Part, opener: HTMLElement | null) => void;
}
const ReportCtx = createContext<Ctx>({ openFinding: () => {}, openPart: () => {} });

// ---------------------------------------------------------------- page

export function ReportView({ data, runId }: { data: ReportViewData; runId: string }) {
  const findings = useMemo(() => data.findings ?? [], [data.findings]);
  const byId = useMemo(() => Object.fromEntries(findings.map((f) => [f.id, f])), [findings]);
  const code = useMemo(() => findings.filter((f) => f.source === "code" && isReported(f)), [findings]);
  const deps = useMemo(() => findings.filter((f) => f.source === "dependency" && isReported(f)), [findings]);
  const hardening = useMemo(() => findings.filter(isHardening), [findings]);
  const accepted = useMemo(() => findings.filter(isAccepted), [findings]);
  const fixes: FixSummary = data.fixes ?? { patches: 0, findings_covered: 0, verified: 0, incomplete: 0, not_verified: 0 };
  const severe = code.filter(isSevere), depSevere = deps.filter(isSevere);
  const meta = data.meta;

  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [scrollTo, setScrollTo] = useState<string | null>(null);
  const [reveal, setReveal] = useState<{ id: string; n: number } | null>(null);
  const [reviewed, setReviewed] = useState<Set<string>>(() => loadReviewed(runId));
  const [modal, setModal] = useState<{ f: ReportFinding; part: Part } | null>(null);
  const opener = useRef<HTMLElement | null>(null);

  const toggle = useCallback((id: string) => setExpanded((prev) => {
    const next = new Set(prev);
    if (next.has(id)) next.delete(id); else next.add(id);
    return next;
  }), []);
  // a grouped finding opens its group's row
  const openFinding = useCallback((id: string) => {
    const lead = byId[id]?.member_of || id;
    setExpanded((prev) => new Set(prev).add(lead));
    setReveal((r) => ({ id: lead, n: (r?.n ?? 0) + 1 }));   // a table hiding it clears its filters
    setScrollTo(lead);
  }, [byId]);
  useEffect(() => {
    if (!scrollTo) return;
    // the row may appear only after its table has cleared its filters: wait a few frames
    let tries = 0, frame = 0;
    const go = () => {
      const row = document.getElementById(`finding-${scrollTo}`);
      if (row) { row.scrollIntoView({ behavior: "smooth", block: "start" }); setScrollTo(null); }
      else if (tries++ < 10) frame = requestAnimationFrame(go);
      else setScrollTo(null);
    };
    frame = requestAnimationFrame(go);
    return () => cancelAnimationFrame(frame);
  }, [scrollTo, expanded]);
  const setDone = useCallback((id: string, on: boolean) => setReviewed((prev) => {
    const next = new Set(prev);
    if (on) next.add(id); else next.delete(id);
    saveReviewed(runId, next);
    return next;
  }), [runId]);
  const ctx = useMemo<Ctx>(() => ({
    openFinding,
    openPart: (f, part, el) => { opener.current = el; setModal({ f, part }); },
  }), [openFinding]);
  const closeModal = useCallback(() => { setModal(null); opener.current?.focus(); }, []);

  const tableProps = { expanded, onToggle: toggle, reviewed, onReview: setDone, reveal };
  const cond = code.filter((f) => f.confidence === "conditional").length;
  const finished = meta?.finished_at ? new Date(meta.finished_at) : null;

  return (
    <ReportCtx.Provider value={ctx}>
      <div className="space-y-10">
        <Section id="report-details" title="Assessment details">
          <dl className="card grid grid-cols-[160px_minmax(0,1fr)] gap-x-6 gap-y-2 p-4 text-sm">
            <Fact k="Repository" v={meta?.name} />
            <Fact k="Commit" v={meta?.commit} mono />
            <Fact k="Source" v={meta?.source} />
            <Fact k="Assessment date" v={finished && !Number.isNaN(finished.getTime())
              ? finished.toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric" }) : ""} />
            <Fact k="AI model" v={(data.models ?? []).join(", ")} mono />
            <Fact k="Method" v={data.live_target
              ? `White-box: automated analysis of the source code by Vigilo, with tests against a running instance (${data.live_target}). Nothing was changed in the repository.`
              : "White-box: automated analysis of the source code by Vigilo. No running instance was tested and nothing was changed in the repository."} />
          </dl>
        </Section>

        <Section id="report-summary" title="Executive summary">
          <div className="mb-4 grid grid-cols-2 gap-4 lg:grid-cols-4">
            <Tile label="Issues in the code" value={code.length} note={`${code.filter(isDemonstrated).length} demonstrated with a proof`} />
            <Tile label="Critical or high in the code" value={severe.length} note="issues in the application's own code rated critical or high" />
            {data.dependencies_checked === false
              ? <Tile label="Dependency issues" value="—" note="third-party libraries were not checked in this run" />
              : <Tile label="Dependency issues" value={deps.length} note={`${depSevere.length} critical or high`} />}
            <Tile label="Proposed patches" value={fixes.patches} note={`covering ${plural(fixes.findings_covered, "finding")}`} />
          </div>
          <div className="max-w-4xl space-y-3 text-sm">
            <p className="font-semibold">
              {severe.length
                ? `Bottom line: start with the ${plural(severe.length, "critical or high issue")} in the code listed under Key observations. `
                : "Bottom line: no issue in the code is rated critical or high. "}
              {`${cond} of the ${code.length} issues in the code only apply under a specific configuration or deployment. `}
              {data.dependencies_checked === false
                ? "Third-party libraries were not checked in this run."
                : depSevere.length ? `${depSevere.length} ${depSevere.length === 1 ? "library needs" : "libraries need"} an upgrade soon.` : "No library needs an urgent upgrade."}
            </p>
            {(data.summary?.risks ?? []).map((p, i) => <Md key={i} text={p} />)}
          </div>
        </Section>

        <Section id="report-observations" title="Key observations">
          <div className="space-y-4">
            {severe.length > 0 && (
              <ShortList title="Fix first: critical and high issues in the code" items={severe}
                render={(f) => <>{f.title}<span className="text-slate"> — {CONFIDENCE_LABEL[f.confidence] ?? f.confidence}{isDemonstrated(f) ? ", demonstrated" : ""}</span></>} />
            )}
            {depSevere.length > 0 && (
              <ShortList title="Libraries to upgrade first" items={depSevere}
                render={(f) => <><span className="mono text-xs">{f.package}</span><span className="text-slate">{f.fixed_version ? ` — upgrade to ${f.fixed_version} or later` : ""}</span></>} />
            )}
            {(data.root_causes ?? []).length > 0 && (
              <div>
                <h3 className="mb-1 mt-2 text-base font-semibold">Underlying causes</h3>
                <div className="mb-3 max-w-4xl text-sm text-slate">
                  {(data.summary?.priorities ?? []).length
                    ? (data.summary?.priorities ?? []).map((p, i) => <Md key={i} text={p} />)
                    : "Patterns behind several findings at once. Fixing a cause addresses all the findings linked to it, and prevents similar ones."}
                </div>
                <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
                  {(data.root_causes ?? []).map((rc, i) => (
                    <div key={i} className="card space-y-2 p-4 text-sm">
                      <h4 className="font-semibold">{i + 1}. {rc.title}</h4>
                      <Md text={rc.description} />
                      {rc.remediation && (
                        <div className="rounded-md bg-canvas p-3"><div className="text-xs font-semibold text-slate">What to do</div><Md text={rc.remediation} /></div>
                      )}
                      {rc.affected.length > 0 && (
                        <div className="flex flex-wrap items-center gap-1"><span className="text-xs font-semibold text-slate">Findings:</span>
                          {rc.affected.map((id) => <FindingLink key={id} id={id} />)}</div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </Section>

        <Section id="report-scope" title="Audit objective and scope">
          <div className="max-w-4xl space-y-3 text-sm">
            <p>
              The objective of this assessment was to identify security weaknesses in the source code of {meta?.name || "this repository"}
              {meta?.commit ? " at the commit above" : ""} that an attacker could exploit, to rate each one by how serious and how certain it is,
              to demonstrate it where possible, and to propose a fix. The whole repository was in scope, including configuration, deployment files
              {data.dependencies_checked === false
                ? ". Third-party dependencies were not checked in this run."
                : " and third-party dependencies."}
            </p>
            {(data.summary?.scope ?? []).length > 0 && (
              <><h3 className="font-semibold">What was examined</h3>{(data.summary?.scope ?? []).map((p, i) => <Md key={i} text={p} />)}</>
            )}
          </div>
          <ScanContext context={meta?.context} />
        </Section>

        <Guide />

        <Section id="report-code" title="Issues in the code" lead="Weaknesses found in the application's own source code.">
          <div className="mb-6 grid grid-cols-1 gap-4 lg:grid-cols-2">
            <ChartCard title="By severity" desc="How serious each issue is">
              <HBars label="Issues in the code by severity" rows={countBy(code, "severity", SEVERITIES).map((r) => ({
                label: SEVERITY_LABEL[r.key], value: r.value, color: SEV_COLOR[r.key], note: SEVERITY_MEANING[r.key],
              }))} />
            </ChartCard>
            <ChartCard title="By confidence" desc="How certain each finding is">
              <HBars label="Issues in the code by confidence" rows={countBy(code, "confidence", CONFIDENCES).map((r, i) => ({
                label: CONFIDENCE_LABEL[r.key], value: r.value, color: CONFIDENCE_COLORS[i], note: CONFIDENCE_MEANING[r.key],
              }))} />
            </ChartCard>
            <ChartCard title="By category" desc="Type of weakness">
              <HBars label="Issues in the code by category" rows={categories(code).map(([label, value]) => ({ label, value, color: ACCENT }))} />
            </ChartCard>
            <ChartCard title="Fix checks" desc="Whether each proposed patch was verified">
              <FixChecks fixes={fixes} />
            </ChartCard>
          </div>
          <FindingsTable findings={code} kind="code" {...tableProps} />
        </Section>

        <Section id="report-deps" title="Dependency (supply-chain) issues" lead={DEPENDENCY_INTRO}>
          {data.dependencies_checked === false
            ? <p className="text-sm text-slate">Third-party libraries were not checked in this run (no supply-chain analysis).</p>
            : <FindingsTable findings={deps} kind="dependency" {...tableProps} />}
        </Section>

        {hardening.length > 0 && (
          <Section id="report-hardening" title="Hardening recommendations" lead={HARDENING_INTRO}>
            <FindingsTable findings={hardening} kind="hardening" {...tableProps} />
          </Section>
        )}

        {data.accepted_risks && (
          <Section id="report-accepted" title="Accepted risks" lead={ACCEPTED_INTRO}>
            <AcceptedRiskList risks={data.accepted_risks} />
            {accepted.length > 0 && <FindingsTable findings={accepted} kind="accepted" risks={data.accepted_risks} {...tableProps} />}
          </Section>
        )}
      </div>
      {modal && <PartModal f={modal.f} part={modal.part} onClose={closeModal} />}
    </ReportCtx.Provider>
  );
}

function categories(list: ReportFinding[]): [string, number][] {
  const m = new Map<string, number>();
  for (const f of list) m.set(f.category, (m.get(f.category) ?? 0) + 1);
  return [...m.entries()].sort((a, b) => b[1] - a[1]);
}

// ---------------------------------------------------------------- building blocks

function Section({ id, title, lead, children }: { id: string; title: string; lead?: string; children: ReactNode }) {
  return (
    <section id={id} className="scroll-mt-4">
      <h2 className="mb-1 border-b border-line pb-1 text-lg font-semibold">{title}</h2>
      {lead && <p className="mb-4 max-w-4xl text-sm text-slate">{lead}</p>}
      <div className={lead ? "" : "mt-3"}>{children}</div>
    </section>
  );
}

function Fact({ k, v, mono }: { k: string; v?: string | null; mono?: boolean }) {
  if (!v) return null;
  return <><dt className="text-slate">{k}</dt><dd className={`min-w-0 break-words ${mono ? "mono text-xs leading-5" : ""}`}>{v}</dd></>;
}

function Md({ text }: { text: string }) {
  // react-markdown never renders raw HTML: agent-written text stays text
  return <div className="markdown-inline [overflow-wrap:anywhere]"><ReactMarkdown remarkPlugins={[remarkGfm]} disallowedElements={NO_IMAGES}>{text}</ReactMarkdown></div>;
}

function Tile({ label, value, note }: { label: string; value: number | string; note?: string }) {
  return (
    <div className="card p-4">
      <div className="text-xs font-medium uppercase tracking-wide text-slate">{label}</div>
      <div className="mt-1 font-display text-3xl font-semibold">{value}</div>
      {note && <div className="mt-1 text-xs text-slate">{note}</div>}
    </div>
  );
}

function FindingLink({ id }: { id: string }) {
  const { openFinding } = useContext(ReportCtx);
  return (
    <button type="button" className="mono rounded border border-line px-1.5 text-xs text-accent hover:bg-canvas"
      onClick={() => openFinding(id)}>{id}</button>
  );
}

function ShortList({ title, items, render }: { title: string; items: ReportFinding[]; render: (f: ReportFinding) => ReactNode }) {
  return (
    <div className="card p-4">
      <h3 className="mb-2 text-sm font-semibold">{title}</h3>
      <ul className="divide-y divide-line text-sm">
        {items.slice(0, MAX_FIRST).map((f) => (
          <li key={f.id} className="flex min-w-0 flex-wrap items-center gap-2 py-1.5 [overflow-wrap:anywhere]">
            <SeverityChip severity={f.severity} /> <FindingLink id={f.id} /> <span>{render(f)}</span>
          </li>
        ))}
        {items.length > MAX_FIRST && <li className="py-1.5 text-xs text-slate">and {items.length - MAX_FIRST} more in the table below</li>}
      </ul>
    </div>
  );
}

function ScanContext({ context }: { context?: ReportMeta["context"] }) {
  const description = String(context?.description ?? "").trim();
  const focus = lines(context?.focus), avoid = lines(context?.avoid);
  if (!description && !focus.length && !avoid.length) return null;
  return (
    <div className="card mt-4 max-w-5xl space-y-3 p-4 text-sm">
      {description && (<div><h3 className="font-semibold">Context given to Vigilo</h3><p className="mt-1">{description}</p></div>)}
      {focus.length > 0 && (
        <div><h3 className="font-semibold">Areas prioritised</h3>
          <ul className="mt-1 list-disc space-y-0.5 pl-5">{focus.map((x, i) => <li key={i}>{x}</li>)}</ul>
          <p className="mt-1 text-xs text-slate">These areas set the order of the work; nothing was excluded, and the rest of the code was reviewed as well.</p>
        </div>
      )}
      {avoid.length > 0 && (<div><h3 className="font-semibold">Instructions</h3><ul className="mt-1 list-disc space-y-0.5 pl-5">{avoid.map((x, i) => <li key={i}>{x}</li>)}</ul></div>)}
    </div>
  );
}

function ChartCard({ title, desc, children }: { title: string; desc: string; children: ReactNode }) {
  return (
    <div className="card min-w-0 p-4">
      <h3 className="text-sm font-semibold">{title}</h3>
      <div className="mb-2 text-xs text-slate">{desc}</div>
      {children}
    </div>
  );
}

interface BarRow { label: string; value: number; color: string; note?: string }

function HBars({ rows, label }: { rows: BarRow[]; label: string }) {
  if (!rows.length) return <div className="py-8 text-center text-sm text-slate">None found.</div>;
  return (
    <div role="img" aria-label={`${label}: ${rows.map((r) => `${r.label} ${r.value}`).join(", ")}`}>
      <ResponsiveContainer width="100%" height={rows.length * 30 + 8}>
        <BarChart data={rows} layout="vertical" margin={{ left: 4, right: 32, top: 4, bottom: 4 }} barCategoryGap={7}>
          <XAxis type="number" hide allowDecimals={false} />
          <YAxis type="category" dataKey="label" tick={AXIS} width={130} axisLine={{ stroke: "#C9CDD6" }} tickLine={false} />
          <Tooltip cursor={{ fill: "#F2F3F6" }} content={<BarTip />} />
          <Bar dataKey="value" radius={[0, 4, 4, 0]} isAnimationActive={false} minPointSize={2}>
            {rows.map((r) => <Cell key={r.label} fill={r.color} />)}
            <LabelList dataKey="value" position="right" style={{ fontSize: 12, fill: "#12161F" }} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

function BarTip({ active, payload }: { active?: boolean; payload?: { payload: BarRow }[] }) {
  const r = active ? payload?.[0]?.payload : undefined;
  if (!r) return null;
  return (
    <div className="max-w-xs rounded-md border border-line bg-surface px-3 py-2 text-xs shadow-card">
      <div className="font-semibold">{r.label}</div>
      <div>{plural(r.value, "finding")}</div>
      {r.note && <div className="mt-1 text-slate">{r.note}</div>}
    </div>
  );
}

function FixChecks({ fixes }: { fixes: FixSummary }) {
  const items: [string, number][] = [["Fix verified", fixes.verified], ["Fix incomplete", fixes.incomplete], ["Not verified", fixes.not_verified]];
  return (
    <div>
      <div className="grid grid-cols-3 gap-3">
        {items.map(([k, v]) => (
          <div key={k} className="rounded-md border border-line px-3 py-2">
            <div className="text-[11px] leading-tight text-slate">{k}</div>
            <div className="font-display text-xl font-semibold">{v}</div>
          </div>
        ))}
      </div>
      <p className="mt-3 text-xs leading-relaxed text-slate">
        Outcome of re-running the proof scripts on the {plural(fixes.patches, "proposed patch")}. Review every patch before applying it,
        starting with the incomplete ones. The outcomes are explained under "How to read this report".
      </p>
    </div>
  );
}

function Guide() {
  const Defs = ({ rows }: { rows: [ReactNode, string][] }) => (
    <dl className="grid grid-cols-[180px_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-sm">
      {rows.map(([k, v], i) => <Fragment key={i}><dt className="font-medium">{k}</dt><dd className="text-slate">{v}</dd></Fragment>)}
    </dl>
  );
  const H = ({ children }: { children: ReactNode }) => <h4 className="mb-2 mt-5 text-sm font-semibold">{children}</h4>;
  return (
    <details className="card p-5" id="report-guide">
      <summary className="cursor-pointer select-none font-display text-base font-semibold">How to read this report</summary>
      <p className="mt-3 max-w-4xl text-sm text-slate">
        Vigilo assessed the source code of this repository: it mapped the code, looked for security weaknesses, tried to demonstrate each one
        with a small proof script, and proposed patches. Related findings are reported together as one issue, as in Vigilo's own report; the
        other findings of a group are listed under "Also tracked as". Weaknesses Vigilo did not count as issues are listed under "Hardening
        recommendations".
      </p>
      <div className="grid grid-cols-1 gap-x-10 xl:grid-cols-2">
        <div>
          <H>Severity: how serious the issue is</H>
          <Defs rows={SEVERITIES.map((s) => [<SeverityChip key={s} severity={s} />, SEVERITY_MEANING[s]])} />
          <H>Confidence: how certain the finding is</H>
          <Defs rows={CONFIDENCES.map((c) => [CONFIDENCE_LABEL[c], CONFIDENCE_MEANING[c]])} />
          <H>Proof: whether the issue was reproduced</H>
          <Defs rows={Object.values(PROOF).map(([l, d]) => [l, d])} />
        </div>
        <div>
          <H>Proof scripts and fix checks</H>
          <p className="text-sm text-slate">
            For many findings, Vigilo wrote a small proof script that tries to reproduce the issue against the code. It prints{" "}
            <code className="mono text-ink">VIGILO_RESULT: VULNERABLE</code> when the issue is reproduced, or <code className="mono text-ink">NOT_VULNERABLE</code> when
            it is not. The scripts are in the proof scripts download, named after the finding (for example <span className="mono">VG-002_harness.py</span>).
          </p>
          <p className="mb-2 mt-2 text-sm text-slate">After proposing a patch, Vigilo re-runs the proof script on the patched code. There are four possible outcomes:</p>
          <Defs rows={FIX_OUTCOMES} />
          <H>The Reviewed column</H>
          <p className="text-sm text-slate">Tick "Reviewed" on the findings you have looked at, to keep track. The ticks are saved in this browser only.</p>
        </div>
      </div>
    </details>
  );
}

// ---------------------------------------------------------------- accepted risks

// The decisions the repository records in .vigilo/accepted-risks.yml, each with the
// findings of this run that matched it (or a note that none did).
function AcceptedRiskList({ risks }: { risks: AcceptedRisks }) {
  const { openFinding } = useContext(ReportCtx);
  return (
    <div className="mb-4 grid gap-3">
      <p className="text-xs text-slate">Recorded in <span className="mono">{risks.source || ".vigilo/accepted-risks.yml"}</span>.</p>
      {risks.entries.map((e) => (
        <div key={e.id} className="card p-4" id={`accepted-${e.id}`}>
          <h3 className="font-semibold">{e.title} <span className="mono text-xs font-normal text-slate">({e.id})</span></h3>
          <dl className="mt-2 grid grid-cols-[9rem_1fr] gap-x-4 gap-y-1 text-sm">
            <Fact k="Routes" v={e.routes.join(", ")} mono />
            <Fact k="Components" v={e.components.join(", ")} />
            <Fact k="Files" v={e.files.join(", ")} mono />
            <Fact k="Exposure" v={e.exposure} />
            <Fact k="Rationale" v={e.rationale} />
            <Fact k="Reference" v={e.reference} mono />
            <Fact k="Accepted" v={[e.accepted_by, e.accepted_on].filter(Boolean).join(", ")} />
            <Fact k="Review by" v={e.review_by ? `${e.review_by}${e.review_overdue ? " (the review date has passed: confirm the decision still holds)" : ""}` : ""} />
          </dl>
          {e.findings.length > 0 ? (
            <p className="mt-2 text-sm">
              <span className="text-slate">Matched in this run: </span>
              {e.findings.map((id, i) => (
                <Fragment key={id}>{i > 0 && ", "}<button type="button" className="mono text-accent hover:underline" onClick={() => openFinding(id)}>{id}</button></Fragment>
              ))}
            </p>
          ) : (
            <p className="mt-2 text-sm text-slate">No finding of this run matched this decision. The code may have changed: check whether it is still needed.</p>
          )}
        </div>
      ))}
      {risks.problems.length > 0 && (
        <div className="card p-4">
          <h3 className="font-semibold">Entries that could not be applied</h3>
          <ul className="mt-2 list-disc pl-5 text-sm">{risks.problems.map((p, i) => <li key={i}>{p}</li>)}</ul>
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- findings table

interface Column { key: string; label: string; width: string; mono?: boolean; render?: (f: ReportFinding) => ReactNode; value?: (f: ReportFinding) => string }
interface TableProps {
  findings: ReportFinding[];
  kind: "code" | "dependency" | "hardening" | "accepted";
  /** For kind "accepted": the entries, to name each finding's accepted risk. */
  risks?: AcceptedRisks;
  expanded: Set<string>;
  onToggle: (id: string) => void;
  reviewed: Set<string>;
  onReview: (id: string, on: boolean) => void;
  reveal: { id: string; n: number } | null;
}

const RANK: Record<string, number> = {
  ...Object.fromEntries(SEVERITIES.map((s, i) => [s, i])),
  ...Object.fromEntries(CONFIDENCES.map((c, i) => [c, i])),
};

function severityCell(f: ReportFinding) {
  return (
    <div className="flex flex-col items-start gap-1">
      <SeverityChip severity={f.severity} />
      {f.possible_false_positive && (
        <span className="rounded border border-severity-medium/50 px-1.5 text-[11px] leading-4 text-ink"
          title="The assessment found reasons to doubt this finding: check it before acting on it.">possible false positive</span>
      )}
    </div>
  );
}

function confidenceCell(f: ReportFinding) {
  const via = (f.demonstrated_by ?? []).filter((i) => i !== f.id);
  return (
    <div className="flex flex-col items-start gap-1">
      <span>{CONFIDENCE_LABEL[f.confidence] ?? f.confidence}</span>
      {isDemonstrated(f) && (
        <span className="rounded border border-accent/60 px-1.5 text-[11px] leading-4"
          title={`A proof script reproduced the issue against the code${via.length ? ` (through ${via.join(", ")})` : ""}.`}>demonstrated</span>
      )}
      {isPartly(f) && (
        <span className="rounded border border-line px-1.5 text-[11px] leading-4 text-slate"
          title={`A proof script ran (${(f.partial_by ?? []).join(", ")}), but it does not show the complete attack.`}>partly demonstrated</span>
      )}
    </div>
  );
}

const CODE_COLUMNS: Column[] = [
  { key: "id", label: "ID", width: "10%", mono: true },
  { key: "severity", label: "Severity", width: "12%", render: severityCell },
  { key: "title", label: "Finding", width: "33%" },
  { key: "category", label: "Category", width: "12%" },
  { key: "confidence", label: "Confidence", width: "12%", render: confidenceCell },
  { key: "location", label: "Location", width: "21%", mono: true },
];
const DEP_COLUMNS: Column[] = [
  { key: "id", label: "ID", width: "13%", mono: true },
  { key: "severity", label: "Severity", width: "12%", render: severityCell },
  { key: "title", label: "Vulnerability", width: "31%" },
  { key: "package", label: "Package", width: "18%", mono: true },
  { key: "fixed_version", label: "Fixed in", width: "9%", mono: true },
  { key: "cves", label: "CVE", width: "17%", mono: true },
];
const HARDENING_COLUMNS: Column[] = [
  { key: "id", label: "ID", width: "13%", mono: true },
  { key: "severity", label: "Severity", width: "11%", render: severityCell },
  { key: "title", label: "Recommendation", width: "38%" },
  { key: "kind", label: "Kind", width: "10%", value: (f) => (f.source === "dependency" ? "Dependency" : "Code") },
  { key: "where", label: "Package or location", width: "28%", mono: true, value: (f) => f.package || f.location },
];

const acceptedColumns = (risks?: AcceptedRisks): Column[] => {
  const title = Object.fromEntries((risks?.entries ?? []).map((e) => [e.id, e.title]));
  return [
    { key: "id", label: "ID", width: "12%", mono: true },
    { key: "severity", label: "Severity", width: "11%", render: severityCell },
    { key: "title", label: "Finding", width: "35%" },
    { key: "risk", label: "Accepted risk", width: "20%", value: (f) => title[f.accepted_risk ?? ""] || f.accepted_risk || "" },
    { key: "location", label: "Location", width: "22%", mono: true },
  ];
};

const cellText = (f: ReportFinding, c: Column) => (c.value ? c.value(f) : String((f as unknown as Record<string, unknown>)[c.key] ?? ""));

function FindingsTable({ findings, kind, risks, expanded, onToggle, reviewed, onReview, reveal }: TableProps) {
  const [severity, setSeverity] = useState("");
  const [confidence, setConfidence] = useState("");
  const [category, setCategory] = useState("");
  const [review, setReview] = useState("");
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<{ key: string; dir: 1 | -1 }>({ key: "severity", dir: 1 });
  // a link to one of this table's findings: show everything again, once per click (not
  // on later re-renders, which would undo filters the reader sets afterwards)
  const handledReveal = useRef(0);
  useEffect(() => {
    if (!reveal || reveal.n === handledReveal.current) return;
    handledReveal.current = reveal.n;
    if (!findings.some((f) => f.id === reveal.id)) return;
    setSeverity(""); setConfidence(""); setCategory(""); setReview(""); setQuery("");
  }, [reveal, findings]);
  const columns = useMemo(() => kind === "code" ? CODE_COLUMNS : kind === "dependency" ? DEP_COLUMNS
    : kind === "accepted" ? acceptedColumns(risks) : HARDENING_COLUMNS, [kind, risks]);
  const categoryOptions = useMemo(() => [...new Set(findings.map((f) => f.category))].sort(), [findings]);

  const rows = useMemo(() => {
    const term = query.trim().toLowerCase();
    const haystack = (f: ReportFinding) => [f.id, f.title, f.location, f.cwe, f.category, f.package, f.cves,
      ...(f.members ?? []).flatMap((m) => [m.id, m.title, m.location])].join(" ").toLowerCase();
    const col = columns.find((c) => c.key === sort.key);
    const value = (f: ReportFinding) => {
      const v = col ? cellText(f, col) : "";
      return sort.key === "severity" || sort.key === "confidence" ? RANK[v] ?? 99 : v.toLowerCase();
    };
    return findings
      .filter((f) => (!severity || f.severity === severity) && (!confidence || f.confidence === confidence)
        && (!category || f.category === category) && (!review || (review === "yes") === reviewed.has(f.id))
        && (!term || haystack(f).includes(term)))
      .sort((a, b) => {
        const va = value(a), vb = value(b);
        return (va > vb ? 1 : va < vb ? -1 : 0) * sort.dir;
      });
  }, [findings, columns, severity, confidence, category, review, query, sort, reviewed]);
  const done = findings.filter((f) => reviewed.has(f.id)).length;

  return (
    <div className="card overflow-hidden">
      <div className="flex flex-wrap items-center gap-2 border-b border-line px-4 py-3">
        <Select label="Severity" value={severity} onChange={setSeverity} options={SEVERITIES.map((s) => [s, SEVERITY_LABEL[s]])} />
        {kind === "code" && <>
          <Select label="Confidence" value={confidence} onChange={setConfidence} options={CONFIDENCES.map((c) => [c, CONFIDENCE_LABEL[c]])} />
          <Select label="Category" value={category} onChange={setCategory} options={categoryOptions.map((c) => [c, c])} />
        </>}
        <Select label="Review" aria="Review status" value={review} onChange={setReview} options={[["yes", "Reviewed"], ["no", "Not reviewed"]]} />
        <input type="search" className="field w-60 py-1.5" placeholder={kind === "dependency" ? "Search package, CVE…" : "Search title, file, CWE…"}
          aria-label="Search findings" value={query} onChange={(e) => setQuery(e.target.value)} />
        <span className="ml-auto text-xs text-slate">{rows.length} of {findings.length} shown · {done} of {findings.length} reviewed</span>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[820px] table-fixed text-left text-sm">
          <colgroup><col style={{ width: "76px" }} /><col style={{ width: "28px" }} />{columns.map((c) => <col key={c.key} style={{ width: c.width }} />)}</colgroup>
          <thead className="text-xs uppercase tracking-wide text-slate">
            <tr>
              <th scope="col" className="px-2 py-2 text-center font-medium" title="Tick the findings you have reviewed. Saved in this browser only.">Reviewed</th>
              <th scope="col"><span className="sr-only">Details</span></th>
              {columns.map((c) => (
                <th key={c.key} scope="col" className="px-3 py-2 font-medium"
                  aria-sort={sort.key === c.key ? (sort.dir > 0 ? "ascending" : "descending") : "none"}>
                  <button type="button" className="hover:text-ink"
                    onClick={() => setSort((s) => ({ key: c.key, dir: s.key === c.key ? (s.dir === 1 ? -1 : 1) : 1 }))}>
                    {c.label}{sort.key === c.key ? (sort.dir > 0 ? " ↑" : " ↓") : ""}
                  </button>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {!rows.length && (
              <tr><td colSpan={columns.length + 2} className="px-4 py-6 text-center text-slate">
                {findings.length ? "No matching findings." : "None found."}
              </td></tr>
            )}
            {rows.map((f) => {
              const isOpen = expanded.has(f.id), isDone = reviewed.has(f.id);
              return (
                <Fragment key={f.id}>
                  <tr id={`finding-${f.id}`} className={`scroll-mt-4 cursor-pointer border-t border-line align-top hover:bg-canvas ${isDone ? "text-ink/55" : ""}`}
                    tabIndex={0} aria-expanded={isOpen} onClick={() => onToggle(f.id)}
                    onKeyDown={(e) => { if (e.target === e.currentTarget && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); onToggle(f.id); } }}>
                    <td className="px-2 py-2.5 text-center" onClick={(e) => e.stopPropagation()}>
                      <input type="checkbox" className="h-4 w-4 cursor-pointer accent-accent" aria-label={`Mark ${f.id} as reviewed`}
                        checked={isDone} onChange={(e) => onReview(f.id, e.target.checked)} />
                    </td>
                    <td className="py-2.5 pl-1 text-slate">{isOpen ? <ChevronDownIcon className="h-4 w-4" /> : <ChevronRightIcon className="h-4 w-4" />}</td>
                    {columns.map((c) => (
                      <td key={c.key} className={`break-words px-3 py-2.5 ${c.mono ? "mono text-xs [overflow-wrap:anywhere]" : ""}`}>
                        {c.render ? c.render(f) : cellText(f, c)}
                      </td>
                    ))}
                  </tr>
                  {isOpen && (
                    <tr className="border-t border-line bg-canvas/60">
                      <td colSpan={columns.length + 2} className="px-6 py-5"><FindingDetail f={f} /></td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function Select({ label, aria, value, onChange, options }: { label: string; aria?: string; value: string; onChange: (v: string) => void; options: [string, string][] }) {
  return (
    <select className="field w-auto py-1.5" aria-label={aria ?? label} value={value} onChange={(e) => onChange(e.target.value)}>
      <option value="">{label}: all</option>
      {options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
    </select>
  );
}

// ---------------------------------------------------------------- finding detail (short facts) + pop-ups

export function partLabel(f: ReportFinding, part: Part): string {
  if (part === "exploit") return "How it can be exploited";
  if (part === "proof") return isDemonstrated(f) ? "How it was demonstrated" : "How it was checked";
  return "Remediation notes";
}

export function partAvailable(f: ReportFinding, part: Part): boolean {
  const w = f.writeup ?? {};
  if (part === "exploit") return !!(w.exploit || f.attack_path.length || f.data_flow || f.entry_point);
  if (part === "proof") return !!(w.proof || f.proof_input || f.proof_summary || f.proof_script || f.evidence);
  return !!w.remediation;
}

function PartButtons({ f }: { f: ReportFinding }) {
  const { openPart } = useContext(ReportCtx);
  const parts = (["exploit", "proof", "remediation"] as Part[]).filter((p) => partAvailable(f, p));
  if (!parts.length) return null;
  return (
    <div className="flex flex-wrap gap-2">
      {parts.map((p) => (
        <button key={p} type="button" className="btn-ghost py-1 font-semibold"
          onClick={(e) => { e.stopPropagation(); openPart(f, p, e.currentTarget); }}>{partLabel(f, p)} ›</button>
      ))}
    </div>
  );
}

function FindingDetail({ f }: { f: ReportFinding }) {
  const rows: [string, ReactNode][] = [];
  const add = (label: string, value: ReactNode | string | string[] | undefined, opts: { mono?: boolean } = {}) => {
    if (value == null || value === "" || (Array.isArray(value) && !value.length)) return;
    let node: ReactNode = value as ReactNode;
    if (Array.isArray(value)) node = value.length === 1 ? value[0] : <ul className="list-disc space-y-0.5 pl-5">{value.map((v, i) => <li key={i}>{v}</li>)}</ul>;
    rows.push([label, opts.mono ? <span className="mono text-xs">{node}</span> : node]);
  };

  if (f.source === "dependency") {
    add("Vulnerability", f.description);
    add("Package", f.package, { mono: true });
    add("Fixed in", f.fixed_version, { mono: true });
    add("CVE", f.cves, { mono: true });
    add("Declared in", f.manifest, { mono: true });
    add("Severity for this project", SEVERITY_LABEL[f.severity] ?? f.severity);
    add("Why this rating", f.rationale);
    add("Reachability", f.reachability);
    add("References", f.references.length ? (
      <ul className="space-y-0.5">{f.references.map((r) => (
        <li key={r}><a className="mono break-all text-xs text-accent hover:underline" href={r} target="_blank" rel="noopener noreferrer nofollow">{r}</a></li>
      ))}</ul>
    ) : undefined);
  } else {
    const via = (f.demonstrated_by ?? []).filter((i) => i !== f.id);
    add("What is wrong", f.description);
    add("Combines", f.combines?.length ? <span className="flex flex-wrap gap-1">{f.combines.map((id) => <FindingLink key={id} id={id} />)}</span> : undefined);
    add("Where", f.location, { mono: true });
    const cwes = cweList(f.cwe);
    add("Weakness (CWE)", cwes.length ? (
      <span>{cwes.map((c) => (
        <span key={c.id} className="block"><a className="text-accent hover:underline" href={c.url} target="_blank" rel="noopener noreferrer">{c.id}</a>{c.name ? `: ${c.name}` : ""}</span>
      ))}</span>
    ) : undefined);
    add("Also tracked as", f.members?.length ? (
      <ul className="space-y-1.5">{f.members.map((m) => (
        <li key={m.id}><span className="mono text-xs">{m.id}</span> {m.title}
          <div className="mono text-[11px] text-slate">{[m.location, proofLabel(m.proof), m.proof_script && `proof-scripts/${m.proof_script}`].filter(Boolean).join(" · ")}</div>
        </li>
      ))}</ul>
    ) : undefined);
    add("Rating", `${SEVERITY_LABEL[f.severity] ?? f.severity} · ${CONFIDENCE_LABEL[f.confidence] ?? f.confidence}`);
    add("Only if", f.conditional_on);
    add("Why this rating", f.rationale);
    add("Note", f.note);
    add("Proof", via.length && f.proof !== "confirmed"
      ? `Demonstrated through ${via.join(", ")} (grouped with this finding); ${f.id} itself: ${(proofLabel(f.proof) || "no proof").toLowerCase()}`
      : proofLabel(f.proof));
    add("Proof script", f.proof_script && `proof-scripts/${f.proof_script}`, { mono: true });
    add("Proposed fix", fixText(f));
  }

  return (
    <div className="space-y-3">
      <PartButtons f={f} />
      <dl className="grid grid-cols-[170px_minmax(0,1fr)] gap-x-6 gap-y-2.5 text-sm">
        {rows.map(([k, v]) => (
          <Fragment key={k}><dt className="font-medium text-slate">{k}</dt><dd className="min-w-0 whitespace-pre-wrap break-words">{v}</dd></Fragment>
        ))}
      </dl>
      {f.patches.map((p) => <PatchView key={p.name} patch={p} />)}
    </div>
  );
}

function PartModal({ f, part, onClose }: { f: ReportFinding; part: Part; onClose: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (!d.open && typeof d.showModal === "function") d.showModal();
    const prev = document.body.style.overflow;
    document.body.style.overflow = "hidden";       // the report behind does not scroll
    d.addEventListener("close", onClose);
    return () => { d.removeEventListener("close", onClose); document.body.style.overflow = prev; };
  }, [onClose]);
  const w = f.writeup ?? {};
  const own = !!w[part];
  const facts: [string, string | string[], boolean?][] =
    part === "exploit" ? (own ? [] : [["Entry point", f.entry_point], ["Data flow", f.data_flow, true], ["Attack steps", f.attack_path], ["Preconditions", f.preconditions]])
      : part === "proof" ? [["Proof input", f.proof_input, true], ["Proof script", f.proof_script ? `proof-scripts/${f.proof_script}` : "", true],
          ...(own ? [] : [["Summary", f.proof_summary], ["Evidence", f.evidence, true], ["Possible legitimate reason", f.legitimate_reason]] as [string, string][])]
        : [["Proposed fix", fixText(f)]];
  const shown = facts.filter(([, v]) => (Array.isArray(v) ? v.length : v));
  const via = f.demonstrated_by ?? [];
  const banner = part !== "proof" || f.source !== "code" ? null
    : isDemonstrated(f) ? <span className="rounded-md bg-accent/10 px-2 py-0.5">Demonstrated: a proof script reproduced the issue{via.some((i) => i !== f.id) ? ` (${via.join(", ")})` : ""}.</span>
      : isPartly(f) ? <span className="rounded-md bg-severity-medium/10 px-2 py-0.5">Partly demonstrated: a proof script ran, but it does not show the complete attack.</span>
        : <span className="rounded-md bg-severity-medium/10 px-2 py-0.5">{proofLabel(f.proof) || "Not demonstrated"}: the evidence below comes from reading the code; the vulnerable code was not executed.</span>;
  return (
    <dialog ref={ref} aria-labelledby="report-part-title" data-testid="report-part"
      className="m-auto max-h-[88vh] w-[min(980px,94vw)] overflow-auto rounded-xl border border-line bg-surface p-0 text-ink shadow-2xl backdrop:bg-black/45"
      onClick={(e) => { if (e.target === e.currentTarget) ref.current?.close(); }}>
      <div className="sticky top-0 z-10 flex items-start justify-between gap-4 border-b border-line bg-surface px-6 pb-3 pt-5">
        <div className="min-w-0">
          <div className="text-xs text-slate [overflow-wrap:anywhere]"><span className="mono">{f.id}</span> · {f.title}</div>
          <h3 id="report-part-title" className="mt-0.5 text-lg font-semibold">{partLabel(f, part)}</h3>
        </div>
        <button type="button" className="btn-ghost py-1" autoFocus onClick={() => ref.current?.close()}>Close</button>
      </div>
      <div className="space-y-4 px-6 pb-6 pt-3 text-sm">
        <div className="flex flex-wrap items-center gap-3">
          <SeverityChip severity={f.severity} /><span>Confidence: {CONFIDENCE_LABEL[f.confidence] ?? f.confidence}</span>{banner}
        </div>
        {shown.length > 0 && (
          <dl className="grid grid-cols-[170px_minmax(0,1fr)] gap-x-6 gap-y-2">
            {shown.map(([k, v, mono]) => (
              <Fragment key={k}><dt className="text-slate">{k}</dt>
                <dd className={`min-w-0 break-words ${mono ? "mono text-xs" : ""}`}>
                  {Array.isArray(v) ? (v.length === 1 ? v[0] : <ol className="list-decimal space-y-0.5 pl-5">{v.map((x, i) => <li key={i}>{x}</li>)}</ol>) : v}
                </dd></Fragment>
            ))}
          </dl>
        )}
        {own && (
          <div>
            <div className="mb-1 text-xs text-slate">Written by Vigilo during the assessment:</div>
            <div className="markdown [overflow-wrap:anywhere]"><ReactMarkdown remarkPlugins={[remarkGfm]} disallowedElements={NO_IMAGES}>{w[part] ?? ""}</ReactMarkdown></div>
          </div>
        )}
      </div>
    </dialog>
  );
}

function PatchView({ patch }: { patch: PatchFile }) {
  return (
    <details className="rounded-md border border-line bg-surface">
      <summary className="cursor-pointer select-none px-3 py-2 text-sm">
        Proposed patch <span className="mono text-xs">{patch.name}</span><span className="text-slate"> — review before applying</span>
      </summary>
      <pre className="mono max-h-[480px] overflow-auto border-t border-line px-3 py-2 text-xs leading-relaxed">
        {patch.diff.split("\n").map((line, i) => <div key={i} className={diffClass(line)}>{line || " "}</div>)}
        {patch.truncated && <div className="text-slate">… (truncated: download the patches for the full file)</div>}
      </pre>
    </details>
  );
}

function diffClass(line: string): string {
  if (line.startsWith("+++") || line.startsWith("---")) return "font-semibold text-ink";
  if (line.startsWith("@@")) return "text-accent";
  if (line.startsWith("+")) return "bg-emerald-50 text-emerald-900";
  if (line.startsWith("-")) return "bg-red-50 text-red-900";
  return "text-ink";
}
