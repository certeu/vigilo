import { test, expect, type APIRequestContext, type Page } from "@playwright/test";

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

async function login(page: Page) {
  await page.goto("/login");
  await page.getByLabel("Email").fill(EMAIL);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: /sign in/i }).click();
  await expect(page.getByRole("heading", { name: "Security overview" })).toBeVisible();
}

// 1x1 PNG.
const PNG = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==", "base64");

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
  await login(page);

  await page.goto(`/runs/${runId}`);
  await expect(page.getByText("Trace Rail")).toBeVisible();
  await page.getByRole("button", { name: /^Chat/ }).click();
  const dock = page.getByRole("complementary", { name: "Run chat" });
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

  // The analyst's own markdown renders (a fenced block is code, not raw backticks).
  await box.fill("What is this about?\n\n```\nhel;o\n```");
  await box.press("Enter");
  await expect(dock.locator("pre code", { hasText: "hel;o" })).toBeVisible();
  await expect(dock.getByText("```")).toHaveCount(0);

  // Esc closes; the toggle reopens with the conversation kept.
  await page.keyboard.press("Escape");
  await expect(dock).toBeHidden();
  await page.getByRole("button", { name: /^Chat/ }).click();
  await expect(page.getByRole("complementary", { name: "Run chat" }).getByText("New investigation")).toBeVisible();
});

test("run chat: a message the model did not send can be sent to the agents by its author", async ({ page, request }) => {
  const runId = await startRun(request, await token(request));
  await login(page);
  await page.goto(`/runs/${runId}`);
  await page.getByRole("button", { name: /^Chat/ }).click();
  const dock = page.getByRole("complementary", { name: "Run chat" });
  const box = dock.getByPlaceholder(/Ask about this run/);
  await box.fill("The session cookie looks weak to me.");
  await box.press("Enter");
  await expect(dock.getByText(/\(fake model\) The run is at stage/)).toBeVisible();
  // A quiet action on the analyst's own message, not a call to action.
  const send = dock.getByRole("button", { name: "Send to the agents", exact: true });
  await expect(send).toBeVisible();
  await send.click();
  await expect(dock.getByText("New investigation")).toBeVisible();
  await expect(dock.getByText(/Received · L-900/)).toBeVisible();
  await expect(send).toHaveCount(0);
});

test("run chat: a finished run answers questions but applies no direction", async ({ page, request }) => {
  const t = await token(request);
  const runId = await startRun(request, t);
  await request.post(`${API}/runs/${runId}/cancel`, { headers: { Authorization: `Bearer ${t}` } });
  // A message on the finished run so the toggle shows.
  await request.post(`${API}/runs/${runId}/messages`, { headers: { Authorization: `Bearer ${t}` }, data: { text: "please test the upload handler" } });

  await login(page);
  await page.goto(`/runs/${runId}`);
  await page.getByRole("button", { name: /^Chat/ }).click();
  const dock = page.getByRole("complementary", { name: "Run chat" });
  await expect(dock.getByText(/This run has finished/)).toBeVisible();
  await expect(dock.getByText(/Not applied/)).toBeVisible();
});

test("run chat layout: the chat column pushes the page, the nav collapses and stays collapsed", async ({ page, request }) => {
  const runId = await startRun(request, await token(request));
  await page.setViewportSize({ width: 1440, height: 900 });
  await login(page);
  await page.evaluate(() => localStorage.removeItem("vigilo.nav.collapsed"));
  await page.goto(`/runs/${runId}`);
  await expect(page.getByText("Trace Rail")).toBeVisible();

  const main = page.locator("main");
  const before = (await main.boundingBox())!;
  await page.getByRole("button", { name: /^Chat/ }).click();
  const panel = page.getByRole("complementary", { name: "Run chat" });
  await expect(panel).toBeVisible();
  // Docked, not floating: main shrinks by the panel width and the panel sits to its right,
  // full height under the 56 px header.
  const after = (await main.boundingBox())!;
  const box = (await panel.boundingBox())!;
  expect(after.width).toBeLessThan(before.width - 300);
  expect(box.x).toBeGreaterThanOrEqual(after.x + after.width - 1);
  expect(Math.round(box.y)).toBe(56);
  expect(Math.round(box.height)).toBe(900 - 56);

  // Collapse the nav: icon rail, persisted across a reload.
  const nav = page.getByRole("navigation", { name: "Main" });
  const navWide = (await nav.boundingBox())!.width;
  await page.getByRole("button", { name: "Collapse navigation" }).click();
  await expect(page.getByRole("button", { name: "Expand navigation" })).toBeVisible();
  expect((await nav.boundingBox())!.width).toBeLessThan(navWide);
  expect(Math.round((await nav.boundingBox())!.width)).toBe(64);
  await expect(nav.getByRole("link", { name: "New analysis" })).toBeVisible();
  await expect(nav.getByRole("link", { name: "Repositories" })).toHaveAttribute("title", "Repositories");
  await page.reload();
  await expect(page.getByRole("button", { name: "Expand navigation" })).toBeVisible();
  expect(Math.round((await page.getByRole("navigation", { name: "Main" }).boundingBox())!.width)).toBe(64);
  await page.getByRole("button", { name: "Expand navigation" }).click();
  await expect(page.getByRole("button", { name: "Collapse navigation" })).toBeVisible();
});

test("run chat layout: a long conversation scrolls inside the chat, never stretches the page", async ({ page, request }) => {
  const t = await token(request);
  const runId = await startRun(request, t);
  for (let i = 0; i < 8; i++) {
    const r = await request.post(`${API}/runs/${runId}/messages`, {
      headers: { Authorization: `Bearer ${t}` }, data: { text: `What is the status of stage ${i}?` },
    });
    expect(r.status()).toBe(202);
  }
  await page.setViewportSize({ width: 1440, height: 900 });
  await login(page);
  await page.goto(`/runs/${runId}`);
  await page.getByRole("button", { name: /^Chat/ }).click();
  const panel = page.getByRole("complementary", { name: "Run chat" });
  await expect(panel.getByRole("list", { name: "Messages" }).getByRole("listitem")).not.toHaveCount(0);
  await expect.poll(() => panel.evaluate((el) => el.querySelectorAll("li").length)).toBeGreaterThan(15);
  // The history is taller than the window: it scrolls in the message list. Nothing in
  // it (e.g. screen-reader-only text, absolutely positioned) may overflow the panel,
  // which would make the page scroll past its end onto an empty band.
  const list = panel.getByRole("list", { name: "Messages" }).locator("..");
  expect(await list.evaluate((el) => el.scrollHeight > el.clientHeight)).toBe(true);
  expect(await panel.evaluate((el) => el.scrollHeight - el.clientHeight)).toBeLessThanOrEqual(1);
});

test("run chat images: an attached screenshot is uploaded, sent and shown in the conversation", async ({ page, request }) => {
  const runId = await startRun(request, await token(request));
  await login(page);
  await page.goto(`/runs/${runId}`);
  await page.getByRole("button", { name: /^Chat/ }).click();
  const panel = page.getByRole("complementary", { name: "Run chat" });
  const box = panel.getByPlaceholder(/Ask about this run/);

  // Client-side checks: a non-image is refused with a message, nothing is attached.
  const picker = panel.locator('input[type="file"]');
  await picker.setInputFiles({ name: "notes.txt", mimeType: "text/plain", buffer: Buffer.from("hello") });
  await expect(panel.getByRole("alert")).toContainText("only PNG, JPEG, WebP or GIF");
  await expect(panel.getByRole("list", { name: "Images to send" })).toHaveCount(0);

  await picker.setInputFiles({ name: "login.png", mimeType: "image/png", buffer: PNG });
  await expect(panel.getByRole("list", { name: "Images to send" }).getByRole("button", { name: "Preview login.png" })).toBeVisible();
  await box.fill("What is on this page?");
  await box.press("Enter");

  // The draft clears; the message shows the image (fetched with the token) and the fake
  // model says it saw it.
  await expect(panel.getByRole("list", { name: "Images to send" })).toHaveCount(0);
  const sent = panel.getByRole("list", { name: "Attached images" }).first();
  await expect(sent.getByRole("img", { name: "login.png" })).toBeVisible();
  await expect(sent.getByRole("img", { name: "login.png" })).toHaveAttribute("src", /^blob:/);
  await expect(panel.getByText(/I can see 1 image/)).toBeVisible();

  // Thumbnail → lightbox; Escape closes the lightbox only.
  await sent.getByRole("button", { name: "Open login.png" }).click();
  await expect(page.getByRole("dialog", { name: "Image: login.png" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog", { name: "Image: login.png" })).toBeHidden();
  await expect(panel).toBeVisible();
});
