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
