import { useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import { PencilSquareIcon, TrashIcon } from "@heroicons/react/24/outline";
import { api, type Credential, type Job, type Repository } from "../api/client";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { Drawer } from "../components/ui";
import { useAuth } from "../auth/AuthContext";

const PRESETS = [
  { value: "vuln", label: "Findings" },
  { value: "vuln_patch", label: "Findings + patches" },
  { value: "full", label: "Full (adds supply-chain and integrity analysis)" },
];

// Optional per-job tuning, sent as pipeline_overrides (empty = server default).
// Bounds mirror PipelineConfig.BOUNDS (src/types/config.py); the API rejects values outside them.
const TUNING = [
  { key: "max_concurrent_pipelines", label: "Max parallel agents", min: 1, max: 32 },
  { key: "leads_per_investigator", label: "Leads per investigator", min: 1, max: 25 },
  { key: "findings_per_prover", label: "Findings per prover", min: 1, max: 25 },
  { key: "investigation_followup_rounds", label: "Follow-up investigation rounds", min: 0, max: 5 },
] as const;

// Scheme and host of a target URL ("" when empty or not a URL). A session cookie
// chosen for one origin is not carried over to another (the API drops it too).
export function originOf(url: string): string {
  try {
    return url.trim() ? new URL(url.trim()).origin : "";
  } catch {
    return url.trim();
  }
}

// An upload repository with nothing uploaded cannot be scanned yet.
function noSource(r: Repository): boolean {
  return r.source_type === "upload" && !r.upload_ready;
}

export function Jobs() {
  const navigate = useNavigate();
  const { user } = useAuth();
  const [jobs, setJobs] = useState<Job[]>([]);
  const [repos, setRepos] = useState<Repository[]>([]);
  const [repositoryId, setRepositoryId] = useState("");
  const [name, setName] = useState("");
  const [preset, setPreset] = useState("vuln");
  const [targetUrl, setTargetUrl] = useState("");
  const [cookies, setCookies] = useState<Credential[]>([]);
  const [credentialId, setCredentialId] = useState("");
  const [notifyEmail, setNotifyEmail] = useState(false);
  const [tuning, setTuning] = useState<Record<string, string>>({});
  const [retryPreset, setRetryPreset] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [starting, setStarting] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<Job | null>(null);
  const [editing, setEditing] = useState<Job | null>(null);
  const repoName = (id: string) => repos.find((r) => r.id === id)?.name ?? "unknown repository";
  const cookieLabel = (id?: string | null) => cookies.find((c) => c.id === id)?.label;

  async function load() {
    try {
      const [j, r, c] = await Promise.all([
        api.jobs(),
        api.repositories(),
        api.credentials().catch(() => [] as Credential[]),
      ]);
      setJobs(j);
      setRepos(r);
      setCookies(c.filter((x) => x.kind === "cookie_header"));
      if (!repositoryId && r[0]) setRepositoryId(r[0].id);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load jobs");
    }
  }
  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function create(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const overrides: Record<string, number | string> = {};
    for (const t of TUNING) {
      const v = tuning[t.key];
      if (v !== undefined && v !== "") overrides[t.key] = Number(v);
    }
    if (retryPreset) overrides.retry_preset = retryPreset;
    try {
      await api.createJob({
        repository_id: repositoryId,
        name,
        stage_preset: preset,
        target_url: targetUrl || null,
        target_credential_id: targetUrl && credentialId ? credentialId : null,
        notify_email: notifyEmail,
        pipeline_overrides: overrides,
      });
      setName("");
      setCredentialId("");
      setTuning({});
      setRetryPreset("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed");
    }
  }

  async function run(jobId: string) {
    setError(null);
    setStarting(jobId);
    try {
      const r = await api.runJob(jobId);
      navigate(`/runs/${r.id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to start the run");
    } finally {
      setStarting(null);
    }
  }

  async function remove(job: Job) {
    await api.deleteJob(job.id);
    setConfirm(null);
    await load();
  }

  return (
    <div>
      <h1 className="mb-6 text-xl font-semibold">Jobs</h1>
      <form onSubmit={create} className="card mb-8 grid max-w-3xl grid-cols-2 gap-4 p-6">
        <div>
          <label htmlFor="job-repo" className="mb-1 block text-sm text-slate">Repository</label>
          <select id="job-repo" className="field" value={repositoryId} onChange={(e) => setRepositoryId(e.target.value)} required>
            {repos.map((r) => (
              <option key={r.id} value={r.id}>
                {r.name}{noSource(r) ? " (no source uploaded)" : ""}
              </option>
            ))}
          </select>
          {repos.some((r) => r.id === repositoryId && noSource(r)) && (
            <p className="mt-1 text-xs text-slate">
              This repository has no uploaded code yet: upload an archive to it under
              Repositories before running the job, or its scan will fail.
            </p>
          )}
        </div>
        <div>
          <label htmlFor="job-name" className="mb-1 block text-sm text-slate">Name</label>
          <input id="job-name" className="field" value={name} onChange={(e) => setName(e.target.value)} required />
        </div>
        <div>
          <label htmlFor="job-preset" className="mb-1 block text-sm text-slate">Stages</label>
          <select id="job-preset" className="field" value={preset} onChange={(e) => setPreset(e.target.value)}>
            {PRESETS.map((p) => (
              <option key={p.value} value={p.value}>{p.label}</option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="job-target" className="mb-1 block text-sm text-slate">
            Live target URL (optional)
          </label>
          <input
            id="job-target"
            className="field"
            value={targetUrl}
            onChange={(e) => setTargetUrl(e.target.value)}
            placeholder="Leave empty for source-only (code) analysis"
          />
          <p className="mt-1 text-xs text-slate">
            Supplements the repository analysis — the live app is used for reachability + agent
            context. This is <b>not</b> a standalone black-box (URL-only) analysis; a repository
            is always required.
          </p>
        </div>
        <div className="col-span-2">
          <label htmlFor="job-cookie" className="mb-1 block text-sm text-slate">
            Logged-in testing (optional)
          </label>
          <select
            id="job-cookie"
            className="field"
            value={targetUrl ? credentialId : ""}
            onChange={(e) => setCredentialId(e.target.value)}
            disabled={!targetUrl}
          >
            <option value="">None: test the live app unauthenticated</option>
            {cookies.map((c) => (
              <option key={c.id} value={c.id}>{c.label}</option>
            ))}
          </select>
          <p className="mt-1 text-xs text-slate">
            {targetUrl
              ? cookies.length === 0
                ? <>You have no session cookies yet. <Link to="/settings/credentials" className="text-accent hover:underline">Add one under Credentials</Link>.</>
                : "The agents that test the live app (not the planner) receive this session cookie in their prompt, " +
                  "so SSO and 2FA logins work. It is stored encrypted, never written to disk or to the run logs, and " +
                  "is masked in saved prompts and logs. Use a low-privilege test session."
              : "Needs a live target URL: a cookie only applies to a running app."}
          </p>
        </div>
        <label className="col-span-2 flex items-center gap-2 text-sm text-slate">
          <input type="checkbox" checked={notifyEmail} onChange={(e) => setNotifyEmail(e.target.checked)} />
          Email me the report when this job finishes
        </label>
        <details className="col-span-2">
          <summary className="cursor-pointer text-sm text-slate">Advanced</summary>
          <div className="mt-3 grid grid-cols-2 gap-4">
            {TUNING.map((t) => (
              <div key={t.key}>
                <label htmlFor={`job-${t.key}`} className="mb-1 block text-sm text-slate">{t.label}</label>
                <input
                  id={`job-${t.key}`}
                  className="field"
                  type="number"
                  min={t.min}
                  max={t.max}
                  placeholder="Default"
                  value={tuning[t.key] ?? ""}
                  onChange={(e) => setTuning({ ...tuning, [t.key]: e.target.value })}
                />
              </div>
            ))}
            <div>
              <label htmlFor="job-retry" className="mb-1 block text-sm text-slate">Retry policy</label>
              <select id="job-retry" className="field" value={retryPreset} onChange={(e) => setRetryPreset(e.target.value)}>
                <option value="">Default</option>
                <option value="production">Production</option>
                <option value="subscription">Subscription (long back-off)</option>
              </select>
            </div>
          </div>
        </details>
        {error && <p className="col-span-2 text-sm text-severity-critical">{error}</p>}
        <div className="col-span-2">
          <button className="btn-primary" disabled={!repositoryId}>Create job</button>
        </div>
      </form>

      <div className="card divide-y divide-line">
        {jobs.map((j) => (
          <div key={j.id} className="flex items-center justify-between px-4 py-3">
            <div>
              <div className="font-medium">
                {j.name}
                <span className="ml-2 text-sm font-normal text-slate">
                  on <Link to={`/repos/${j.repository_id}`} className="hover:underline">{repoName(j.repository_id)}</Link>
                </span>
              </div>
              <div className="mono text-xs text-slate">
                {PRESETS.find((p) => p.value === j.stage_preset)?.label ?? j.stage_preset}
                {j.target_url ? ` · ${j.target_url}` : " · source-only"}
                {j.target_url
                  ? j.target_credential_id
                    ? ` · logged in as “${cookieLabel(j.target_credential_id) ?? "session cookie"}”`
                    : " · unauthenticated"
                  : ""}
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button className="btn-ghost" title="Edit job" aria-label={`Edit job ${j.name}`}
                      onClick={() => setEditing(j)}>
                <PencilSquareIcon className="h-4 w-4" /> Edit
              </button>
              <button className="btn-ghost" onClick={() => void run(j.id)}
                      disabled={starting !== null}>
                {starting === j.id ? "Starting…" : "Run"}
              </button>
              <button
                className="text-slate hover:text-severity-critical"
                title="Delete job"
                onClick={() => setConfirm(j)}
              >
                <TrashIcon className="h-4 w-4" />
              </button>
            </div>
          </div>
        ))}
        {jobs.length === 0 && <div className="px-4 py-8 text-center text-slate">No jobs yet.</div>}
      </div>

      {editing && (
        <EditJobDrawer
          job={editing}
          repoName={repoName(editing.repository_id)}
          cookies={cookies}
          isOwner={editing.created_by === user?.id}
          onClose={() => setEditing(null)}
          onSaved={async () => { setEditing(null); await load(); }}
        />
      )}

      {confirm && (
        <ConfirmDialog
          title="Delete job"
          body={
            <>
              Delete job <b>{confirm.name}</b> and all of its runs, reports, and logs?
              This cannot be undone.
            </>
          }
          onConfirm={() => remove(confirm)}
          onCancel={() => setConfirm(null)}
        />
      )}
    </div>
  );
}

// The PATCH body for the drawer's fields. The target URL goes only when changed (a
// value stored before targets were validated must not block renaming the job). The
// cookie goes when changed and whenever the target does: the API drops the cookie on
// a new origin unless the request selects it again, and it decides that with its own
// URL parser, which need not agree with the browser's.
export function editBody(
  job: Job,
  f: { name: string; preset: string; targetUrl: string; credentialId: string; notifyEmail: boolean },
): Record<string, unknown> {
  const target = f.targetUrl.trim() || null;
  const cookie = target && f.credentialId ? f.credentialId : null;
  const body: Record<string, unknown> = {
    name: f.name.trim(),
    stage_preset: f.preset,
    notify_email: f.notifyEmail,
  };
  if (target !== (job.target_url ?? null)) body.target_url = target;
  if (cookie !== (job.target_credential_id ?? null) || "target_url" in body)
    body.target_credential_id = cookie;
  return body;
}

// The drawer's cookie selection after the target changes from ``prev`` to ``next``.
// Leaving the job's saved origin clears it; coming back offers the job's cookie again,
// unless the user chose in the select meanwhile (``picked``: "None" stays "None").
// Compared with the saved target, not with the previous keystroke, so editing the
// URL back and forth keeps the owner's cookie.
export function cookieAfterTargetChange(
  job: Job, prev: string, next: string, current: string, picked = false,
): string {
  const saved = originOf(job.target_url ?? "");
  const was = originOf(prev) === saved;
  const is = originOf(next) === saved;
  if (was && !is) return "";
  if (!was && is && current === "" && !picked) return job.target_credential_id ?? "";
  return current;
}

// Edits a job's name, stages, live target, session cookie and report email. The
// repository stays fixed: the job's earlier runs and reports belong to it.
export function EditJobDrawer({
  job,
  repoName,
  cookies,
  isOwner,
  onClose,
  onSaved,
}: {
  job: Job;
  repoName: string;
  // Cookies are the caller's own: only the job's owner can pick one (the API
  // takes the owner's credentials only), others can keep or drop the owner's.
  cookies: Credential[];
  isOwner: boolean;
  onClose: () => void;
  onSaved: () => void | Promise<void>;
}) {
  const [name, setName] = useState(job.name);
  const [preset, setPreset] = useState(job.stage_preset);
  const [targetUrl, setTargetUrl] = useState(job.target_url ?? "");
  const [credentialId, setCredentialId] = useState(job.target_credential_id ?? "");
  const [picked, setPicked] = useState(false);
  const [notifyEmail, setNotifyEmail] = useState(job.notify_email);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const hasTarget = targetUrl.trim() !== "";
  const sameOrigin = originOf(targetUrl) === originOf(job.target_url ?? "");

  function changeTarget(value: string) {
    setCredentialId(cookieAfterTargetChange(job, targetUrl, value, credentialId, picked));
    setTargetUrl(value);
  }

  async function save(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      await api.patchJob(job.id, editBody(job, { name, preset, targetUrl, credentialId, notifyEmail }));
      await onSaved();
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "Failed to save the job");
      setBusy(false);
    }
  }

  return (
    <Drawer
      title="Edit job"
      onClose={onClose}
      footer={
        <div className="flex justify-end gap-3">
          <button type="button" className="btn-ghost" onClick={onClose} disabled={busy}>Cancel</button>
          <button type="submit" form="edit-job-form" className="btn-primary disabled:opacity-60"
                  disabled={busy || !name.trim()}>
            {busy ? "Saving…" : "Save"}
          </button>
        </div>
      }
    >
      <form id="edit-job-form" onSubmit={save} className="grid gap-4">
        <p className="text-sm text-slate">
          Repository: <b>{repoName}</b>. It cannot be changed: the job's earlier runs and reports belong to it.
        </p>
        <div>
          <label htmlFor="edit-job-name" className="mb-1 block text-sm text-slate">Name</label>
          <input id="edit-job-name" className="field" value={name} data-autofocus
                 onChange={(e) => setName(e.target.value)} required />
        </div>
        <div>
          <label htmlFor="edit-job-preset" className="mb-1 block text-sm text-slate">Stages</label>
          <select id="edit-job-preset" className="field" value={preset} onChange={(e) => setPreset(e.target.value)}>
            {PRESETS.map((p) => (
              <option key={p.value} value={p.value}>{p.label}</option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="edit-job-target" className="mb-1 block text-sm text-slate">Live target URL</label>
          <input id="edit-job-target" className="field" value={targetUrl}
                 onChange={(e) => changeTarget(e.target.value)} placeholder="Empty: source-only analysis" />
        </div>
        <div>
          <label htmlFor="edit-job-cookie" className="mb-1 block text-sm text-slate">Session cookie</label>
          <select id="edit-job-cookie" className="field" value={hasTarget ? credentialId : ""}
                  onChange={(e) => { setCredentialId(e.target.value); setPicked(true); }} disabled={!hasTarget}>
            <option value="">None: test the live app unauthenticated</option>
            {isOwner
              ? cookies.map((c) => (
                  <option key={c.id} value={c.id}>{c.label}</option>
                ))
              : job.target_credential_id && sameOrigin && (
                  <option value={job.target_credential_id}>The owner's session cookie</option>
                )}
          </select>
          <p className="mt-1 text-xs text-slate">
            {!isOwner
              ? "Only the job's owner can select a session cookie. You can keep or remove the owner's; it is removed when the host changes."
              : hasTarget
              ? <>Session cookies are managed under <Link to="/settings/credentials" className="text-accent hover:underline">Credentials</Link>. A cookie is not carried over to a different host: select it again after changing the host.</>
              : "Needs a live target URL: a cookie only applies to a running app."}
          </p>
        </div>
        <label className="flex items-center gap-2 text-sm text-slate">
          <input type="checkbox" checked={notifyEmail} onChange={(e) => setNotifyEmail(e.target.checked)} />
          Email me the report when this job finishes
        </label>
        {err && <p className="text-sm text-severity-critical" role="alert">{err}</p>}
      </form>
    </Drawer>
  );
}
