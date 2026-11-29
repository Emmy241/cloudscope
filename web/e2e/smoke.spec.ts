import { expect, test } from "@playwright/test";

// M0 smoke: the real stack through nginx. The journey grows with each milestone.
test("shell loads, states read-only, and reports database status", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  await expect(page.getByText("Read-only · Synthetic data")).toBeVisible();
  const status = page.getByRole("region", { name: "System status" });
  await expect(status.getByText("Database")).toBeVisible();
  await expect(status.getByText("Available")).toHaveCount(1);
});

test("security headers are present on the app and the API", async ({ request }) => {
  const page = await request.get("/");
  expect(page.headers()["content-security-policy"]).toContain("default-src 'self'");
  expect(page.headers()["x-frame-options"]).toBe("DENY");
  const api = await request.get("/api/healthz");
  expect(api.headers()["x-content-type-options"]).toBe("nosniff");
  expect(api.headers()["x-request-id"]).toBeTruthy();
});

test("the deployment reports read-only with AWS mode disabled", async ({ request }) => {
  const caps = await (await request.get("/api/capabilities")).json();
  expect(caps).toEqual({ read_only: true, default_mode: "fixture", aws_mode: "disabled" });
});
