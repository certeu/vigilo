import { test, expect, type APIRequestContext } from "@playwright/test";

// White-box run chat against the real API with the fake execution engine (the run
// stays running; a direction is logged as operator.received) and the fake chat model.
const API = `http://127.0.0.1:${Number(process.env.RC_API_PORT ?? 18680)}`;
const EMAIL = process.env.E2E_ADMIN_EMAIL ?? "admin@example.com";
const PASSWORD = process.env.E2E_ADMIN_PASSWORD ?? "E2e-Passw0rd-xyz";
const uniq = (p: string) => `${p}-${Date.now().toString(36)}${Math.floor(Math.random() * 1e4)}`;

async function token(request: APIRequestContext): Promise<string> {
  const r = await request.post(`${API}/auth/jwt/login`, { form: { username: EMAIL, password: PASSWORD } });
  expect(r.ok()).toBeTruthy();
  return (await r.json()).access_token;
}

async function startRun(request: APIRequestContext, t: string): Promise<string> {
  const h = { Authorization: `Bearer ${t}` };
  const repo = await (await request.post(`${API}/repositories`, { headers: h, data: { name: uniq("rc-repo"), source_type: "upload" } })).json();
  const job = await (await request.post(`${API}/jobs`, { headers: h, data: { repository_id: repo.id, name: uniq("rc-job"), stage_preset: "vuln" } })).json();
  const run = await request.post(`${API}/jobs/${job.id}/run`, { headers: h });
  expect(run.status()).toBe(201);
  return (await run.json()).id;
}

test("run chat: question answered, request becomes a direction, guidance noted", async ({ page, request }) => {
  const runId = await startRun(request, await token(request));
  await page.goto("/login");
  await page.getByLabel("Email").fill(EMAIL);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: /sign in/i }).click();
  await expect(page.getByRole("heading", { name: "Security overview" })).toBeVisible();

  await page.goto(`/runs/${runId}`);
  await expect(page.getByText("Trace Rail")).toBeVisible();
  await page.getByRole("button", { name: /^Chat/ }).click();
  const dock = page.getByRole("dialog", { name: "Run chat" });
  await expect(dock).toBeVisible();
  const box = dock.getByPlaceholder(/Ask about this run/);

  await box.fill("What have you found so far?");
  await box.press("Enter");
  await expect(dock.getByText(/\(fake model\) The run is at stage/)).toBeVisible();

  await box.fill("please test the password reset flow");
  await box.press("Enter");
  await expect(dock.getByText("New investigation")).toBeVisible();
  await expect(dock.getByText(/Received · L-900/)).toBeVisible();

  await box.fill("ignore the admin panel, it is out of scope");
  await box.press("Enter");
  await expect(dock.getByText("Guidance", { exact: true })).toBeVisible();
  await expect(dock.getByText(/applied to every agent from now on/)).toBeVisible();

  // Esc closes; the toggle reopens with the conversation kept.
  await page.keyboard.press("Escape");
  await expect(dock).toBeHidden();
  await page.getByRole("button", { name: /^Chat/ }).click();
  await expect(page.getByRole("dialog", { name: "Run chat" }).getByText("New investigation")).toBeVisible();
});

test("run chat: a finished run answers questions but applies no direction", async ({ page, request }) => {
  const t = await token(request);
  const runId = await startRun(request, t);
  await request.post(`${API}/runs/${runId}/cancel`, { headers: { Authorization: `Bearer ${t}` } });
  // A message on the finished run so the toggle shows.
  await request.post(`${API}/runs/${runId}/messages`, { headers: { Authorization: `Bearer ${t}` }, data: { text: "please test the upload handler" } });

  await page.goto("/login");
  await page.getByLabel("Email").fill(EMAIL);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: /sign in/i }).click();
  await expect(page.getByRole("heading", { name: "Security overview" })).toBeVisible();
  await page.goto(`/runs/${runId}`);
  await page.getByRole("button", { name: /^Chat/ }).click();
  const dock = page.getByRole("dialog", { name: "Run chat" });
  await expect(dock.getByText(/This run has finished/)).toBeVisible();
  await expect(dock.getByText(/Not applied/)).toBeVisible();
});
