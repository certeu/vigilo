// Stage switches per job (#30): presets are shortcuts, any selection can be saved.
import { describe, expect, it } from "vitest";
import { createElement } from "react";
import { renderToString } from "react-dom/server";
import type { Run, TraceRailConfig } from "../api/client";
import { StagePicker, presetOf, runStagesLabel, stagesLabel, stepsForStages } from "./jobStages";

const none = { run_sca: false, run_integrity: false, run_remediation: false };
const scaOnly = { ...none, run_sca: true };

describe("job stages", () => {
  it("names the preset a selection matches, else custom", () => {
    expect(presetOf(none)).toBe("vuln");
    expect(presetOf({ ...none, run_remediation: true })).toBe("vuln_patch");
    expect(presetOf({ run_sca: true, run_integrity: true, run_remediation: true })).toBe("full");
    expect(presetOf(scaOnly)).toBe("custom");
    expect(stagesLabel(scaOnly)).toBe("Findings + supply-chain analysis");
  });

  it("names a custom selection closed, without calling it custom", () => {
    const html = renderToString(createElement(StagePicker, { id: "p", value: scaOnly, onChange: () => {} }));
    expect(html).toMatch(/id="p"[^>]*aria-expanded="false"/);
    expect(html).toContain("Findings + supply-chain analysis");
    expect(html).not.toContain("Custom");
    // Closed, the switches are not rendered.
    expect(html).not.toContain('id="p-run_sca"');
  });

  it("opens to the presets and the switches, each with a tooltip", () => {
    const html = renderToString(createElement(StagePicker, { id: "p", value: scaOnly, onChange: () => {}, defaultOpen: true }));
    expect(html).toMatch(/id="p"[^>]*aria-expanded="true"/);
    // No preset matches, so none is pressed.
    expect(html).not.toContain('aria-pressed="true"');
    expect(html).toMatch(/aria-pressed="false"[^>]*>Full<\/button>/);
    expect(html).toContain("Findings always run. Add:");
    expect(html).toMatch(/id="p-run_sca"[^>]*checked=""/);
    expect(html).not.toMatch(/id="p-run_integrity"[^>]*checked=""/);
    // The description sits in a tooltip the checkbox and the info button point to.
    expect(html).toMatch(/id="p-run_integrity"[^>]*aria-describedby="p-run_integrity-hint"/);
    expect(html).toMatch(/id="p-run_integrity-hint" role="tooltip"[^>]*>Backdoors and suspicious code\.<\/span>/);
    expect(html).not.toContain("(backdoors");
  });

  it("marks the preset a selection matches", () => {
    const html = renderToString(createElement(StagePicker, {
      id: "p", value: { ...none, run_remediation: true }, onChange: () => {}, defaultOpen: true }));
    expect(html).toMatch(/aria-pressed="true"[^>]*>Findings \+ patches<\/button>/);
  });

  it("works out a run's rail steps from its stages", () => {
    const rail = {
      steps: [{ key: "survey", label: "" }, { key: "hunt", label: "" }, { key: "remediation", label: "" }],
      presets: { full: ["survey", "hunt", "remediation"] },
      stages: [
        { key: "survey", step: "survey", toggle: null },
        { key: "supply-chain", step: "survey", toggle: "run_sca" },
        { key: "plan", step: "hunt", toggle: null },
        { key: "remediation", step: "remediation", toggle: "run_remediation" },
      ],
      phase_to_step: {}, agent_to_step: {},
    } as TraceRailConfig;
    expect(stepsForStages(rail, scaOnly, "custom")).toEqual(["survey", "hunt"]);
    expect(stepsForStages(rail, null, "full")).toEqual(["survey", "hunt", "remediation"]);
    // A switch the page does not know counts as on, as on the server.
    const newer = { ...rail, stages: [...rail.stages!, { key: "x", step: "remediation", toggle: "run_x" }] };
    expect(stepsForStages(newer, none, "vuln")).toEqual(["survey", "hunt", "remediation"]);
  });

  it("labels a run by its own stages, not its job's", () => {
    const run = { stages: scaOnly, stage_preset: "custom" } as Run;
    expect(runStagesLabel(run, { stages: none, stage_preset: "vuln" } as never)).toBe("Findings + supply-chain analysis");
  });
});
