// The optional pipeline stages of a job, switched one by one. The presets are
// shortcuts that set the switches; a selection that matches none is "custom".
import { useEffect, useId, useRef, useState } from "react";
import { ChevronDownIcon, InformationCircleIcon } from "@heroicons/react/24/outline";
import type { Job, Run, Stages, TraceRailConfig } from "../api/client";

export const STAGE_SWITCHES: { key: keyof Stages; label: string; hint: string }[] = [
  { key: "run_sca", label: "Supply-chain analysis", hint: "Dependencies and known vulnerable packages." },
  { key: "run_integrity", label: "Integrity analysis", hint: "Backdoors and suspicious code." },
  { key: "run_remediation", label: "Patches", hint: "Fix branches and patches for the findings." },
];

// ``short`` names the preset on its button in the picker, where the stages are listed below.
export const PRESETS: { value: string; label: string; short: string; stages: Stages }[] = [
  { value: "vuln", label: "Findings", short: "Findings", stages: { run_sca: false, run_integrity: false, run_remediation: false } },
  { value: "vuln_patch", label: "Findings + patches", short: "Findings + patches", stages: { run_sca: false, run_integrity: false, run_remediation: true } },
  { value: "full", label: "Full (adds supply-chain and integrity analysis)", short: "Full", stages: { run_sca: true, run_integrity: true, run_remediation: true } },
];

const same = (a: Stages, b: Stages) =>
  a.run_sca === b.run_sca && a.run_integrity === b.run_integrity && a.run_remediation === b.run_remediation;

/** The preset whose switches are ``s``, or "custom". */
export function presetOf(s: Stages): string {
  return PRESETS.find((p) => same(p.stages, s))?.value ?? "custom";
}

/** "Findings + patches", or for a custom selection the stages it adds. */
export function stagesLabel(s: Stages): string {
  const preset = PRESETS.find((p) => same(p.stages, s));
  if (preset) return preset.label;
  return ["Findings", ...STAGE_SWITCHES.filter((x) => s[x.key]).map((x) => x.label.toLowerCase())].join(" + ");
}

/** A run's stages: its own copy, else (a run from before runs kept one) its job's. */
export function runStagesLabel(run: Run, job: Job | undefined | null): string {
  const s = run.stages ?? job?.stages;
  return s ? stagesLabel(s) : run.stage_preset ?? job?.stage_preset ?? "—";
}

/** The rail steps a run with these stages goes through (falls back to the preset lists
 *  of an older API that does not say which switch drops which stage). */
export function stepsForStages(rail: TraceRailConfig, stages: Stages | null | undefined, preset: string): string[] {
  if (stages && rail.stages) {
    const used = new Set(
      // A switch this page does not know counts as on, as on the server.
      rail.stages.filter((st) => !st.toggle || stages[st.toggle as keyof Stages] !== false).map((st) => st.step),
    );
    return rail.steps.map((s) => s.key).filter((k) => used.has(k));
  }
  return rail.presets[preset] ?? rail.presets.full ?? [];
}

/** The Stages field: closed, it names what the job runs; open, it offers the presets as
 *  shortcuts and the optional stages as switches, each explained in a tooltip. */
export function StagePicker({ id, value, onChange, defaultOpen = false }: {
  id: string;
  value: Stages;
  onChange: (s: Stages) => void;
  defaultOpen?: boolean;
}) {
  const [open, setOpen] = useState(defaultOpen);
  const root = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const labelId = useId();
  const panelId = useId();
  const preset = presetOf(value);

  // Close on a click outside; Escape (handled below) and Tab out of the panel close it too.
  // Capture phase: the Edit drawer stops mousedown from bubbling past its panel.
  useEffect(() => {
    if (!open) return;
    function onDown(e: MouseEvent) {
      if (root.current && !root.current.contains(e.target as Node)) setOpen(false);
    }
    document.addEventListener("mousedown", onDown, true);
    return () => document.removeEventListener("mousedown", onDown, true);
  }, [open]);

  return (
    <div
      ref={root}
      className="relative"
      onKeyDown={(e) => {
        if (e.key === "Escape" && open) {
          // Only the picker closes, not a drawer around it.
          e.stopPropagation();
          setOpen(false);
          trigger.current?.focus();
        }
      }}
      onBlur={(e) => {
        if (open && !root.current?.contains(e.relatedTarget as Node | null) && e.relatedTarget) setOpen(false);
      }}
    >
      <span id={labelId} className="mb-1 block text-sm text-slate">Stages</span>
      <button
        ref={trigger}
        type="button"
        id={id}
        className="field flex items-center justify-between gap-2 text-left"
        aria-labelledby={`${labelId} ${id}`}
        aria-expanded={open}
        aria-controls={open ? panelId : undefined}
        onClick={() => setOpen((v) => !v)}
      >
        <span>{stagesLabel(value)}</span>
        <ChevronDownIcon className={`h-4 w-4 shrink-0 text-slate transition ${open ? "rotate-180" : ""}`} aria-hidden="true" />
      </button>
      {open && (
        <div
          id={panelId}
          role="group"
          aria-labelledby={labelId}
          className="absolute left-0 right-0 z-20 mt-1 rounded-md border border-line bg-surface p-3 shadow-card"
        >
          <p className="text-xs font-medium uppercase tracking-wide text-slate">Presets</p>
          <div className="mt-1.5 flex flex-wrap gap-1.5">
            {PRESETS.map((p) => (
              <button
                key={p.value}
                type="button"
                aria-pressed={preset === p.value}
                className={`rounded-full border px-2.5 py-0.5 text-xs transition ${
                  preset === p.value ? "border-accent bg-accent text-white" : "border-line text-ink hover:bg-canvas"
                }`}
                onClick={() => onChange(p.stages)}
              >
                {p.short}
              </button>
            ))}
          </div>
          <p className="mt-3 border-t border-line pt-3 text-xs font-medium uppercase tracking-wide text-slate">
            Findings always run. Add:
          </p>
          <div className="mt-1 grid gap-0.5">
            {STAGE_SWITCHES.map((s) => {
              const hintId = `${id}-${s.key}-hint`;
              return (
                <div key={s.key} className="flex items-center justify-between gap-2 rounded px-1 py-1 hover:bg-canvas">
                  <label className="flex flex-1 items-center gap-2 text-sm">
                    <input
                      type="checkbox"
                      id={`${id}-${s.key}`}
                      checked={value[s.key]}
                      aria-describedby={hintId}
                      onChange={(e) => onChange({ ...value, [s.key]: e.target.checked })}
                    />
                    {s.label}
                  </label>
                  <span className="group relative">
                    <button
                      type="button"
                      className="rounded-full text-slate hover:text-accent focus:text-accent focus:outline-none focus-visible:ring-2 focus-visible:ring-accent/40"
                      aria-label={`About ${s.label}`}
                      aria-describedby={hintId}
                    >
                      <InformationCircleIcon className="h-4 w-4" aria-hidden="true" />
                    </button>
                    {/* The padding bridges the gap to the icon, so the pointer can move onto the tooltip. */}
                    <span className="absolute bottom-full right-0 z-30 hidden w-56 pb-1 group-focus-within:block group-hover:block">
                      <span id={hintId} role="tooltip" className="block rounded bg-ink px-2 py-1 text-xs text-white">
                        {s.hint}
                      </span>
                    </span>
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
