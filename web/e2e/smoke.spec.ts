import { expect, test } from "@playwright/test";

// The real stack through nginx. The journey grows with each milestone.
// Required env: E2E_EMAIL / E2E_PASSWORD (owner of a workspace), E2E_MEMBER_EMAIL (another user).
const EMAIL = requireEnv("E2E_EMAIL");
const PASSWORD = requireEnv("E2E_PASSWORD");
const MEMBER_EMAIL = requireEnv("E2E_MEMBER_EMAIL");

function requireEnv(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} must be set for the e2e smoke test`);
  return value;
}

test("sign in, manage a member with preview and typed confirmation, read the audit trail", async ({
  page,
}) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Sign in to CloudScope" })).toBeVisible();
  await page.getByLabel(/Email/).fill(EMAIL);
  await page.getByLabel(/Password/).fill("definitely-not-the-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toHaveText(/Email or password is incorrect/);
  await page.getByLabel(/Password/).fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();

  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  await expect(page.getByText("Read-only · Synthetic data")).toBeVisible();
  const status = page.getByRole("region", { name: "System status" });
  await expect(status.getByText("Available")).toHaveCount(1);

  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Settings" })).toBeVisible();
  const form = page.getByRole("form", { name: "Add member" });
  await form.getByLabel(/Member email/).fill(MEMBER_EMAIL);
  await form.getByLabel("Role").selectOption("analyst");
  await form.getByRole("button", { name: "Add member" }).click();
  const memberRow = page.getByRole("row").filter({ hasText: MEMBER_EMAIL });
  await expect(memberRow).toBeVisible();

  // Destructive-action protocol: the preview shows the impact; confirm needs the typed email.
  await memberRow.getByRole("button", { name: /^Remove / }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("will immediately lose access");
  await expect(dialog).toContainText("analyst");
  const confirm = dialog.getByRole("button", { name: "Remove member" });
  await expect(confirm).toBeDisabled();
  await dialog.getByLabel(/to confirm/).fill(MEMBER_EMAIL);
  await confirm.click();
  await expect(memberRow).toHaveCount(0);

  const audit = page.getByRole("region", { name: "Audit trail" });
  await page.reload();
  await expect(audit.getByText("member.add").first()).toBeVisible();
  await expect(audit.getByText("member.delete_previewed").first()).toBeVisible();
  await expect(audit.getByText("member.remove", { exact: true }).first()).toBeVisible();

  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByText("You have signed out.")).toBeVisible();
});

test("security headers are present on the app and the API", async ({ request }) => {
  const page = await request.get("/");
  expect(page.headers()["content-security-policy"]).toContain("default-src 'self'");
  expect(page.headers()["x-frame-options"]).toBe("DENY");
  const api = await request.get("/api/healthz");
  expect(api.headers()["x-content-type-options"]).toBe("nosniff");
  expect(api.headers()["x-request-id"]).toBeTruthy();
});

test("anonymous API calls are refused; cross-origin login is refused", async ({ request }) => {
  expect((await request.get("/api/workspaces")).status()).toBe(401);
  const login = await request.post("/api/auth/login", {
    data: { email: EMAIL, password: PASSWORD },
    headers: { Origin: "https://evil.example" },
  });
  expect(login.status()).toBe(403);
});

test("the deployment reports read-only with AWS mode disabled", async ({ request }) => {
  const caps = await (await request.get("/api/capabilities")).json();
  expect(caps).toEqual({ read_only: true, default_mode: "fixture", aws_mode: "disabled" });
});

async function signIn(page: import("@playwright/test").Page) {
  await page.goto("/");
  await page.getByLabel(/Email/).fill(EMAIL);
  await page.getByLabel(/Password/).fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
}

async function analyse(page: import("@playwright/test").Page, scenario: string, label: string) {
  await page.getByRole("link", { name: "Accounts", exact: true }).click();
  const form = page.getByRole("form", { name: "Register account" });
  await form.getByLabel(/Label/).fill(label);
  await form.getByLabel("Scenario").selectOption({ value: `scenario:${scenario}` });
  await form.getByRole("button", { name: "Register account" }).click();
  const card = page
    .getByRole("listitem")
    .filter({ has: page.getByRole("heading", { name: label }) });
  await expect(card.getByText("Preflight needed")).toBeVisible();

  // Identity before collection: preflight, then the typed account ID.
  await card.getByRole("button", { name: "Analyse…" }).click();
  await card.getByRole("button", { name: "Run preflight" }).click();
  const start = card.getByRole("form", { name: "Start read-only analysis" });
  await expect(start.getByText("Identity confirmed")).toBeVisible();
  await expect(start.getByText("arn:aws:iam::111122223333:role/CloudScopeReadOnly")).toBeVisible();
  await expect(start.getByRole("button", { name: "Start analysis" })).toBeDisabled();
  await start.getByLabel(/to start a read-only analysis/).fill("111122223333");
  await start.getByRole("button", { name: "Start analysis" }).click();
  await card.getByRole("link", { name: "Follow its progress" }).click();
}

test("register a synthetic account, preflight, run, and browse the inventory", async ({ page }) => {
  await signIn(page);
  const label = `s1-${Date.now().toString(36)}`;
  await analyse(page, "s1-passrole-escalation", label);
  // The in-process worker picks the run up; reload until it finishes.
  await expect(async () => {
    await page.reload();
    await expect(page.getByText("Completed").first()).toBeVisible({ timeout: 1_000 });
  }).toPass({ timeout: 30_000 });
  await expect(page.getByText("Fixture (synthetic, offline)")).toBeVisible();
  await expect(page.getByText(/25 of 25 calls answered/)).toBeVisible();

  await page.getByRole("link", { name: "user: 2" }).click();
  await expect(page.getByRole("heading", { name: "Inventory" })).toBeVisible();
  await page.getByRole("button", { name: "dev-alice" }).click();
  const detail = page.getByRole("region", { name: "Details of dev-alice" });
  await expect(detail.getByText("lambda-deploy")).toBeVisible();
});

test("a partial run lists denied and throttled calls instead of passing them", async ({ page }) => {
  await signIn(page);
  await analyse(page, "s5-partial-coverage", `s5-${Date.now().toString(36)}`);
  await expect(async () => {
    await page.reload();
    await expect(page.getByText("Partial: coverage gaps")).toBeVisible({ timeout: 1_000 });
  }).toPass({ timeout: 30_000 });
  const gaps = page.getByRole("table", { name: /Collection errors/ });
  await expect(gaps.getByText("AccessDenied").first()).toBeVisible();
  await expect(gaps.getByText("Throttling")).toBeVisible();
});

test("s1 findings explain the PassRole escalation; s4 detects the bucket and trail", async ({
  page,
}) => {
  await signIn(page);
  await analyse(page, "s1-passrole-escalation", `f1-${Date.now().toString(36)}`);
  await expect(async () => {
    await page.reload();
    await expect(page.getByText("Completed").first()).toBeVisible({ timeout: 1_000 });
  }).toPass({ timeout: 30_000 });
  await expect(page.getByText(/1 critical/)).toBeVisible();
  await page.getByRole("link", { name: /View findings of run/ }).click();
  const table = page.getByRole("table", { name: "2 findings" });
  await expect(table.getByText("Critical")).toBeVisible();
  await table.getByRole("link", { name: /dev-alice can escalate to ops-automation/ }).click();
  await expect(page.getByRole("heading", { name: "Observed evidence" })).toBeVisible();
  const evidence = page.getByRole("region", { name: "Observed evidence" });
  await expect(evidence.getByText(/iam:GetAccountAuthorizationDetails/).first()).toBeVisible();
  const inference = page.getByRole("region", { name: "Inference and assumptions" });
  await expect(inference.getByText(/Assumes:/).first()).toBeVisible();

  await analyse(page, "s4-public-bucket-no-trail", `f4-${Date.now().toString(36)}`);
  await expect(async () => {
    await page.reload();
    await expect(page.getByText("Completed").first()).toBeVisible({ timeout: 1_000 });
  }).toPass({ timeout: 30_000 });
  await page.getByRole("link", { name: /View findings of run/ }).click();
  await expect(
    page.getByRole("link", { name: "marketing-assets is publicly accessible" }),
  ).toBeVisible();
  await expect(
    page.getByRole("link", { name: "No trail records all management activity across regions" }),
  ).toBeVisible();
});

test("s5 shows the denied bucket as not assessed, never as passed", async ({ page }) => {
  await signIn(page);
  await analyse(page, "s5-partial-coverage", `f5-${Date.now().toString(36)}`);
  await expect(async () => {
    await page.reload();
    await expect(page.getByText("Partial: coverage gaps")).toBeVisible({ timeout: 1_000 });
  }).toPass({ timeout: 30_000 });
  await page.getByRole("link", { name: /View findings of run/ }).click();
  const notAssessed = page.getByRole("region", { name: /Not assessed/ });
  await expect(notAssessed.getByText("customer-exports")).toBeVisible();
  await expect(notAssessed.getByText(/They are not passes/)).toBeVisible();
});

test("s3 attack path: step list with provenance, then the graph view under the CSP", async ({
  page,
}) => {
  const cspErrors: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() === "error" && /Content Security Policy/i.test(msg.text())) {
      cspErrors.push(msg.text());
    }
  });
  await signIn(page);
  await analyse(page, "s3-group-wildcard-stale-key", `p3-${Date.now().toString(36)}`);
  await expect(async () => {
    await page.reload();
    await expect(page.getByText("Completed").first()).toBeVisible({ timeout: 1_000 });
  }).toPass({ timeout: 30_000 });
  await page.getByRole("link", { name: /View attack paths of run/ }).click();
  await expect(page.getByRole("heading", { name: "Attack Paths", level: 1 })).toBeVisible();
  await page
    .getByRole("button", { name: "ci-legacy → Account administrator (111122223333)" })
    .click();
  const steps = page.getByRole("list", { name: "Steps" });
  await expect(steps.getByText(/^\W*Observed$/)).toBeVisible();
  await expect(steps.getByText("Inferred by CS-IAM-001")).toBeVisible();
  await expect(steps.getByText("ci-legacy is a member of group legacy-admins.")).toBeVisible();

  await page.getByRole("button", { name: "Show graph view" }).click();
  const figure = page.getByRole("figure");
  await expect(figure.getByText(/MEMBER_OF · observed/)).toBeVisible();
  await expect(figure.getByText(/ADMIN_EQUIVALENT · inferred/)).toBeVisible();
  expect(cspErrors).toEqual([]);
});

async function shot(page: import("@playwright/test").Page, name: string) {
  // Documentation screenshots (docs/screenshots/), taken only when asked for.
  const dir = process.env.E2E_SCREENSHOTS;
  if (dir) await page.screenshot({ path: `${dir}/${name}.png`, fullPage: true });
}

async function waitFor(page: import("@playwright/test").Page, text: string) {
  await expect(async () => {
    await page.reload();
    await expect(page.getByText(text).first()).toBeVisible({ timeout: 1_000 });
  }).toPass({ timeout: 30_000 });
}

test("full journey: account, preflight, run, finding, attack path, compare, export", async ({
  page,
}) => {
  await signIn(page);
  const s1 = `j1-${Date.now().toString(36)}`;
  await analyse(page, "s1-passrole-escalation", s1);
  await waitFor(page, "Completed");
  await shot(page, "run-detail");

  // Finding detail: observed evidence apart from inference.
  await page.getByRole("link", { name: /View findings of run/ }).click();
  await expect(page.getByRole("table", { name: "2 findings" })).toBeVisible();
  await shot(page, "findings");
  await page.getByRole("link", { name: /dev-alice can escalate to ops-automation/ }).click();
  await expect(page.getByRole("region", { name: "Observed evidence" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Inference and assumptions" })).toBeVisible();
  await shot(page, "finding-detail");

  // Attack path for the same run, with the graph view.
  await page.getByRole("link", { name: "Attack Paths", exact: true }).click();
  await page
    .getByRole("button", { name: "dev-alice → Account administrator (111122223333)" })
    .click();
  const steps = page.getByRole("list", { name: "Steps" });
  await expect(steps.getByText("Inferred by CS-IAM-002")).toBeVisible();
  await page.getByRole("button", { name: "Show graph view" }).click();
  await expect(page.getByRole("figure").getByText(/CAN_PASS_ROLE_TO · inferred/)).toBeVisible();
  await shot(page, "attack-path");

  // Re-analyse the remediated account, then compare it with the s1 run.
  await analyse(page, "s6-remediated", `j6-${Date.now().toString(36)}`);
  await waitFor(page, "Completed");
  await page.getByRole("link", { name: "Reports", exact: true }).click();
  const base = page.getByLabel(/Compare with/);
  const s1Value = await base
    .locator("option", { hasText: new RegExp(`^#\\d+ ${s1} `) })
    .getAttribute("value");
  await base.selectOption(s1Value ?? "");
  const comparison = page.getByRole("region", { name: /compared with run/ });
  const resolved = comparison.getByRole("region", { name: /^Resolved/ });
  await expect(resolved.getByText(/dev-alice can escalate to ops-automation/)).toBeVisible();
  await expect(comparison.getByText(/Resolved: dev-alice → CAN_PASS_ROLE_TO/)).toBeVisible();
  await shot(page, "comparison");

  // Export: Markdown report and the finding-exchange v1 document.
  const fs = await import("node:fs/promises");
  const mdDownload = page.waitForEvent("download");
  await page.getByRole("link", { name: "Download report.md" }).click();
  const md = await fs.readFile(await (await mdDownload).path(), "utf8");
  expect(md).toContain("SYNTHETIC DATA: not a real AWS account");
  expect(md).toContain("## Limitations");
  expect(md).toMatch(/## Comparison with run \d+/);
  const fxDownload = page.waitForEvent("download");
  await page.getByRole("link", { name: /Download findings \(finding-exchange v1\)/ }).click();
  const exchange = await fxDownload;
  expect(exchange.suggestedFilename()).toMatch(/^cloudscope-run-\d+-findings\.json$/);
  const doc = JSON.parse(await fs.readFile(await exchange.path(), "utf8")) as {
    format: string;
    source: { is_demo: boolean };
    findings: { rule_id: string; status: string }[];
  };
  expect(doc.format).toBe("finding-exchange");
  expect(doc.source.is_demo).toBe(true);
  expect(doc.findings).toContainEqual(
    expect.objectContaining({ rule_id: "CS-IAM-002", status: "resolved" }),
  );
});
