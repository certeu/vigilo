// The optional pipeline stages of a job, switched one by one. The presets are
// shortcuts that set the switches; a selection that matches none is "custom".
import type { Job, Run, Stages, TraceRailConfig } from "../api/client";

export const STAGE_SWITCHES: { key: keyof Stages; label: string; hint: string }[] = [
  { key: "run_sca", label: "Supply-chain analysis", hint: "dependencies and known vulnerable packages" },
  { key: "run_integrity", label: "Integrity analysis", hint: "backdoors and suspicious code" },
  { key: "run_remediation", label: "Patches", hint: "fix branches and patches for the findings" },
];

export const PRESETS: { value: string; label: string; stages: Stages }[] = [
  { value: "vuln", label: "Findings", stages: { run_sca: false, run_integrity: false, run_remediation: false } },
  { value: "vuln_patch", label: "Findings + patches", stages: { run_sca: false, run_integrity: false, run_remediation: true } },
  { value: "full", label: "Full (adds supply-chain and integrity analysis)", stages: { run_sca: true, run_integrity: true, run_remediation: true } },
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

export function StagePicker({ id, value, onChange }: { id: string; value: Stages; onChange: (s: Stages) => void }) {
  const preset = presetOf(value);
  return (
    <div>
      <label htmlFor={id} className="mb-1 block text-sm text-slate">Stages</label>
      <select
        id={id}
        className="field"
        value={preset}
        onChange={(e) => {
          const p = PRESETS.find((x) => x.value === e.target.value);
          if (p) onChange(p.stages);
        }}
      >
        {PRESETS.map((p) => (
          <option key={p.value} value={p.value}>{p.label}</option>
        ))}
        {preset === "custom" && <option value="custom">Custom</option>}
      </select>
      <div className="mt-2 grid gap-1">
        {STAGE_SWITCHES.map((s) => (
          <label key={s.key} className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              id={`${id}-${s.key}`}
              checked={value[s.key]}
              onChange={(e) => onChange({ ...value, [s.key]: e.target.checked })}
            />
            {s.label}
            <span className="text-xs text-slate">({s.hint})</span>
          </label>
        ))}
      </div>
    </div>
  );
}
