// No DOM environment: server-render the edit drawer and test the pure helpers.
import { describe, expect, it, vi } from "vitest";
import { createElement, type ReactNode } from "react";
import { renderToString } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import type { Credential, Job } from "../api/client";
import { EditJobDrawer, cookieAfterTargetChange, editBody, originOf } from "./Jobs";

// The real Drawer portals into document.body, which a server render does not have.
vi.mock("../components/ui", () => ({
  Drawer: ({ title, children, footer }: { title: ReactNode; children: ReactNode; footer?: ReactNode }) =>
    createElement("section", null, createElement("h2", null, title), children, footer),
}));

const job = {
  id: "j1", name: "nightly", repository_id: "r1", stage_preset: "vuln_patch",
  stages: { run_sca: false, run_integrity: false, run_remediation: true },
  target_url: "https://app.example/start", target_credential_id: "c1", notify_email: true,
} as unknown as Job;
const cookies = [{ id: "c1", label: "staging session", kind: "cookie_header" }] as unknown as Credential[];

describe("job editing", () => {
  it("compares targets by origin", () => {
    expect(originOf("https://app.example/a")).toBe(originOf("https://app.example/b?x=1"));
    expect(originOf("https://app.example")).not.toBe(originOf("https://other.example"));
    expect(originOf("http://app.example")).not.toBe(originOf("https://app.example"));
    expect(originOf("  ")).toBe("");
  });

  it("prefills the drawer and names the fixed repository", () => {
    const html = renderToString(createElement(MemoryRouter, null,
      createElement(EditJobDrawer, { job, repoName: "acme-api", cookies, isOwner: true, onClose: () => {}, onSaved: () => {} })));
    expect(html).toContain("Edit job");
    expect(html).toContain("acme-api");
    expect(html).toContain('value="nightly"');
    expect(html).toContain('value="https://app.example/start"');
    expect(html).toMatch(/<option value="c1" selected="">staging session<\/option>/);
    expect(html).toMatch(/<option value="vuln_patch" selected="">/);
  });

  it("starts from the job's preset when an older API sends no stages", () => {
    const old = { ...job, stage_preset: "full", stages: undefined } as unknown as Job;
    const html = renderToString(createElement(MemoryRouter, null,
      createElement(EditJobDrawer, { job: old, repoName: "acme-api", cookies, isOwner: true, onClose: () => {}, onSaved: () => {} })));
    expect(html).toMatch(/id="edit-job-preset-run_sca" checked=""/);
    expect(html).toMatch(/<option value="full" selected="">/);
  });

  it("offers someone else's job only the owner's cookie or none", () => {
    const html = renderToString(createElement(MemoryRouter, null,
      createElement(EditJobDrawer, { job, repoName: "acme-api", cookies, isOwner: false, onClose: () => {}, onSaved: () => {} })));
    expect(html).toMatch(/<option value="c1" selected="">The owner(&#x27;|')s session cookie<\/option>/);
    expect(html).not.toContain("staging session");
    expect(html).toContain("Only the job&#x27;s owner can select a session cookie");
  });

  it("sends the target only when changed, and the cookie with every changed target", () => {
    const f = { name: "nightly", stages: job.stages, targetUrl: "https://app.example/start", credentialId: "c1", notifyEmail: true };
    expect(editBody(job, f)).toEqual({ name: "nightly", stages: job.stages, notify_email: true });
    // Same cookie selected again after a host change: it must be sent, or the API drops it.
    expect(editBody(job, { ...f, targetUrl: "https://new.example" })).toMatchObject(
      { target_url: "https://new.example", target_credential_id: "c1" });
    // A changed target always carries the cookie: the API decides "same origin" with its
    // own parser, and the page must not show a cookie the API dropped.
    expect(editBody(job, { ...f, targetUrl: "https://app.example/other" })).toMatchObject(
      { target_url: "https://app.example/other", target_credential_id: "c1" });
    expect(editBody(job, { ...f, targetUrl: " " })).toMatchObject({ target_url: null, target_credential_id: null });
    expect(editBody(job, { ...f, credentialId: "" })).toMatchObject({ target_credential_id: null });
  });

  it("keeps the owner's cookie when the target is edited back to the job's origin", () => {
    // Typing through another host and back: compared with the saved target each time.
    let c = "c1", t = job.target_url as string;
    for (const next of ["https://app.exampl", "https://app.example", "https://app.example/other"]) {
      c = cookieAfterTargetChange(job, t, next, c);
      t = next;
    }
    expect(c).toBe("c1");
    expect(cookieAfterTargetChange(job, job.target_url as string, "https://new.example", "c1")).toBe("");
    // A cookie picked for the new host stays while the host is edited further.
    expect(cookieAfterTargetChange(job, "https://new.example", "https://new.example/x", "c2")).toBe("c2");
    expect(cookieAfterTargetChange(job, "https://new.example", "https://app.example", "c2")).toBe("c2");
    // "None" chosen in the select stays "None" on the way back.
    expect(cookieAfterTargetChange(job, "https://new.example", "https://app.example", "", true)).toBe("");
  });
});
