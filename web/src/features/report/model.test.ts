import { describe, expect, it } from "vitest";
import { countBy, fixText, proofLabel, type ReportFinding } from "./model";

describe("fixText", () => {
  it("is empty without a proposed fix", () => {
    expect(fixText({ has_fix: false, fix_status: "", fix_method: "", proof_script: "" })).toBe("");
  });
  it("explains each outcome in plain words", () => {
    expect(fixText({ has_fix: true, fix_status: "pass", fix_method: "harness", proof_script: "VG-1_harness.py" })).toMatch(/^Fix verified/);
    expect(fixText({ has_fix: true, fix_status: "fail", fix_method: "harness", proof_script: "VG-1_harness.py" })).toMatch(/^Fix incomplete/);
    expect(fixText({ has_fix: true, fix_status: "not_tested", fix_method: "harness_error", proof_script: "VG-1_harness.py" })).toMatch(/could not run/);
    // a shared patch whose other finding's proof failed: this finding has no proof script
    expect(fixText({ has_fix: true, fix_status: "not_tested", fix_method: "harness_error", proof_script: "" })).toMatch(/no proof script/);
    expect(fixText({ has_fix: true, fix_status: "not_tested", fix_method: "build", proof_script: "" })).toMatch(/no proof script/);
  });
  it("never shows raw pipeline values", () => {
    for (const m of ["harness_error", "build", "harness"])
      for (const s of ["pass", "fail", "not_tested"])
        expect(fixText({ has_fix: true, fix_status: s, fix_method: m, proof_script: "x" })).not.toMatch(/harness_error|not_tested/);
  });
});

describe("proofLabel / countBy", () => {
  it("translates proof results", () => {
    expect(proofLabel("not_testable")).toBe("Not demonstrated");
    expect(proofLabel("something-else")).toBe("");
  });
  it("counts per value in the given order", () => {
    const f = (severity: string) => ({ severity }) as ReportFinding;
    expect(countBy([f("high"), f("high"), f("low")], "severity", ["critical", "high", "low"])).toEqual([
      { key: "critical", value: 0 }, { key: "high", value: 2 }, { key: "low", value: 1 },
    ]);
  });
});

import { cweList, isDemonstrated, isHardening, isPartly, isReported, lines, loadReviewed, saveReviewed } from "./model";

describe("alignment with the markdown report", () => {
  const f = (extra: Partial<ReportFinding>) => ({ id: "VG-1", proof: "", ...extra }) as ReportFinding;
  it("separates reported issues, grouped findings and hardening items", () => {
    expect(isReported(f({}))).toBe(true);
    expect(isReported(f({ member_of: "VG-2" }))).toBe(false);
    expect(isHardening(f({ hardening: true }))).toBe(true);
    expect(isHardening(f({ hardening: true, member_of: "VG-2" }))).toBe(false);
  });
  it("demonstrated at group level, partly only when nothing was fully demonstrated", () => {
    expect(isDemonstrated(f({ demonstrated_by: ["VG-3"] }))).toBe(true);
    expect(isDemonstrated(f({ proof: "confirmed" }))).toBe(true);           // older views without group data
    expect(isPartly(f({ demonstrated_by: [], partial_by: ["VG-1"] }))).toBe(true);
    expect(isPartly(f({ demonstrated_by: ["VG-3"], partial_by: ["VG-1"] }))).toBe(false);
  });
});

describe("cweList / lines / reviewed", () => {
  it("names CWEs and links them", () => {
    expect(cweList("CWE-613")).toEqual([{ id: "CWE-613", name: "Insufficient Session Expiration", url: "https://cwe.mitre.org/data/definitions/613.html" }]);
    expect(cweList("CWE-99999")[0].name).toBe("");
    expect(cweList("")).toEqual([]);
  });
  it("accepts scan context as text or list", () => {
    expect(lines("a\n\n b ")).toEqual(["a", "b"]);
    expect(lines(["a", " "])).toEqual(["a"]);
    expect(lines(undefined)).toEqual([]);
  });
  it("keeps reviewed ticks per run", () => {
    const store = new Map<string, string>();
    Object.defineProperty(globalThis, "localStorage", { configurable: true, value: {
      getItem: (k: string) => store.get(k) ?? null, setItem: (k: string, v: string) => store.set(k, v) } });
    saveReviewed("run-a", new Set(["VG-1"]));
    expect([...loadReviewed("run-a")]).toEqual(["VG-1"]);
    expect([...loadReviewed("run-b")]).toEqual([]);
  });
});
