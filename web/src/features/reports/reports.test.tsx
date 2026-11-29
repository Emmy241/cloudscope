import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../../app/App";

type Reply = { status: number; body?: unknown };

const WS = {
  id: "w1",
  name: "Demo: Acme Corp",
  slug: "acme",
  is_demo: true,
  created_at: "2026-11-29T09:00:00Z",
  my_role: "viewer",
  my_permissions: ["workspace.read"],
};

function run(id: string, number: number, label: string, extra: Record<string, unknown> = {}) {
  return {
    id,
    account_id: `a-${id}`,
    account_label: label,
    number,
    status: "completed",
    mode: "fixture",
    scope: { aws_account_id: "111122223333", synthetic: true, regions: ["eu-west-1"] },
    requested_at: "2026-11-29T10:01:00Z",
    started_at: "2026-11-29T10:01:01Z",
    finished_at: "2026-11-29T10:01:02Z",
    collector_version: "1.0.0",
    coverage: { calls: 25, by_outcome: { ok: 25 }, complete: true, gaps: [] },
    failure_reason: null,
    inventory_counts: { user: 2 },
    collected_at: "2026-11-29T00:00:00Z",
    rule_pack_version: "1.0.0",
    rule_pack_hash: "b".repeat(64),
    findings_by_severity: { critical: 1, high: 1 },
    path_search: { paths: 3 },
    ...extra,
  };
}

const S6 = run("r6", 2, "acme-s6", {
  findings_by_severity: { high: 1 },
  path_search: { paths: 2 },
});
const S1 = run("r1", 1, "acme-s1");
const COMPARISON = {
  base: { run_id: "r1", number: 1, collected_at: "2026-11-29T00:00:00Z" },
  current: { run_id: "r6", number: 2, collected_at: "2026-11-29T00:00:00Z" },
  warnings: ["Different data sources: s1-passrole-escalation and s6-remediated."],
  findings: {
    new: [],
    persisting: [{ rule_id: "CS-IAM-001", title: "ops-automation is admin-equivalent" }],
    resolved: [
      {
        rule_id: "CS-IAM-002",
        title: "dev-alice can escalate to ops-automation through lambda.amazonaws.com",
        why: "The current run assessed this and it passed.",
        fingerprint: "f2",
      },
    ],
    not_reassessed: [
      {
        rule_id: "CS-S3-001",
        subject: "customer-exports",
        base_outcome: "passed",
        why: "Block Public Access settings were not collected (account and bucket).",
      },
    ],
  },
  inventory: {
    principals_added: [],
    principals_removed: [],
    principals_changed: [],
    policies_changed: [
      { kind: "inline_policy", key: "k", name: "lambda-deploy", fields: ["document"] },
    ],
    policies_added: [],
    policies_removed: [],
  },
  paths: {
    new: [],
    persisting: [],
    resolved: [
      {
        summary: "dev-alice → CAN_PASS_ROLE_TO → ops-automation → ADMIN_EQUIVALENT → admin",
        fingerprint: "p1",
      },
    ],
  },
  counts: {
    findings: { new: 0, persisting: 1, resolved: 1, not_reassessed: 1 },
    inventory: { policies_changed: 1 },
    paths: { new: 0, persisting: 0, resolved: 1 },
  },
};

let routes: Record<string, () => Reply>;
const requested: string[] = [];

beforeEach(() => {
  requested.length = 0;
  routes = {
    "GET /api/auth/session": () => ({
      status: 200,
      body: {
        user: { id: "u1", email: "erin@x", display_name: "Erin" },
        csrf_token: "csrf",
        expires_at: "2026-11-29T18:00:00Z",
      },
    }),
    "GET /api/capabilities": () => ({
      status: 200,
      body: { read_only: true, default_mode: "fixture", aws_mode: "disabled" },
    }),
    "GET /api/readyz": () => ({
      status: 200,
      body: { status: "ready", checks: { database: "ok" } },
    }),
    "GET /api/workspaces": () => ({ status: 200, body: [WS] }),
    "GET /api/workspaces/w1/runs": () => ({ status: 200, body: [S6, S1] }),
    "GET /api/workspaces/w1/runs/r6/compare?base=r1": () => ({ status: 200, body: COMPARISON }),
    "GET /api/workspaces/w1/runs/r6/rule-results?outcome=not_assessed": () => ({
      status: 200,
      body: { items: [], summary: {} },
    }),
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit = {}) => {
      const key = `${init.method ?? "GET"} ${url}`;
      requested.push(key);
      const r = routes[key]?.() ?? { status: 404, body: { detail: "Not found" } };
      return new Response(JSON.stringify(r.body ?? null), {
        status: r.status,
        headers: { "content-type": "application/json", "x-request-id": "req-1" },
      });
    }),
  );
});

afterEach(() => vi.unstubAllGlobals());

function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
}

describe("reports", () => {
  it("offers both report formats as downloads from the API", async () => {
    renderAt("/reports");
    const json = await screen.findByRole("link", { name: "Download report.json" });
    expect(json).toHaveAttribute("href", "/api/workspaces/w1/runs/r6/report?format=json");
    expect(json).toHaveAttribute("download");
    expect(screen.getByRole("link", { name: "Download report.md" })).toHaveAttribute(
      "href",
      "/api/workspaces/w1/runs/r6/report?format=md",
    );
  });

  it("compares with another run of the same account and lists lost coverage separately", async () => {
    renderAt("/reports");
    const user = userEvent.setup();
    await user.selectOptions(await screen.findByLabelText(/Compare with/), "r1");
    const section = await screen.findByRole("region", {
      name: "Run #2 of acme-s6 compared with run #1 of acme-s1",
    });
    expect(within(section).getByRole("list", { name: "Comparison warnings" })).toHaveTextContent(
      "Different data sources",
    );
    const resolved = within(section).getByRole("region", { name: "Resolved (1)" });
    expect(within(resolved).getByText(/dev-alice can escalate/)).toBeInTheDocument();
    const lost = within(section).getByRole("region", { name: "Not re-assessed (1)" });
    expect(within(lost).getByText(/unknown, not resolved/)).toBeInTheDocument();
    expect(within(lost).getByText(/customer-exports/)).toBeInTheDocument();
    expect(within(section).getByText(/Resolved: dev-alice → CAN_PASS_ROLE_TO/)).toBeInTheDocument();
    expect(
      within(section).getByText(/policies changed: inline policy lambda-deploy/),
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Download report.md" })).toHaveAttribute(
      "href",
      "/api/workspaces/w1/runs/r6/report?format=md&compare_to=r1",
    );
  });

  it("has no detectable accessibility violations", async () => {
    const { container } = renderAt("/reports?run=r6&base=r1");
    await screen.findByRole("region", {
      name: "Run #2 of acme-s6 compared with run #1 of acme-s1",
    });
    const results = await axe.run(container, { rules: { "color-contrast": { enabled: false } } });
    expect(results.violations.map((v) => `${v.id}: ${v.help}`)).toEqual([]);
  });
});

describe("overview", () => {
  it("shows the latest run's metrics, each linking to its records, with the demo label", async () => {
    renderAt("/");
    const latest = await screen.findByRole("region", { name: /Latest analysis/ });
    const findings = await within(latest).findByRole("link", { name: /Findings\s*1/ });
    expect(within(latest).getByText("Demo data")).toBeInTheDocument();
    expect(latest).toHaveTextContent("(synthetic data)");
    expect(findings).toHaveAttribute("href", "/findings?run=r6");
    expect(within(latest).getByRole("link", { name: /Attack paths\s*2/ })).toHaveAttribute(
      "href",
      "/attack-paths?run=r6",
    );
    expect(
      await within(latest).findByRole("link", { name: /Not assessed\s*0/ }),
    ).toBeInTheDocument();
    expect(
      within(latest).getByText(/No findings does not mean the account is secure/),
    ).toBeInTheDocument();
  });
});
