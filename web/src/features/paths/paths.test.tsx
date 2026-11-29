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
const SEARCH = {
  paths: 2,
  edges_visited: 4,
  stopped_by: null,
  max_depth: 6,
  max_paths: 50,
  max_edges_visited: 20000,
  nodes: 16,
  edges: 12,
};
const RUN = {
  id: "r1",
  account_id: "a1",
  account_label: "acme-s3",
  number: 1,
  status: "completed",
  mode: "fixture",
  scope: {},
  requested_at: "2026-11-29T10:01:00Z",
  started_at: "2026-11-29T10:01:01Z",
  finished_at: "2026-11-29T10:01:02Z",
  collector_version: "1.0.0",
  coverage: { calls: 26, by_outcome: { ok: 26 }, complete: true, gaps: [] },
  failure_reason: null,
  inventory_counts: { user: 3 },
  collected_at: "2026-11-29T00:00:00Z",
  rule_pack_version: "1.0.0",
  rule_pack_hash: "b".repeat(64),
  findings_by_severity: { high: 1 },
  path_search: SEARCH,
};
const CI = { key: "arn:aws:iam::111122223333:user/ci-legacy", kind: "user", label: "ci-legacy" };
const GROUP = {
  key: "arn:aws:iam::111122223333:group/legacy-admins",
  kind: "group",
  label: "legacy-admins",
};
const ADMIN = {
  key: "account_admin",
  kind: "account_admin",
  label: "Account administrator (111122223333)",
};
const BOB = { key: "arn:aws:iam::111122223333:user/ops-bob", kind: "user", label: "ops-bob" };
const BUCKET = { key: "customer-exports", kind: "bucket", label: "customer-exports" };
const PATH = {
  id: "p1",
  entry: CI,
  target: ADMIN,
  entry_basis: "active access key",
  length: 2,
  confidence: "high",
  fingerprint: "c".repeat(64),
  nodes: [CI, GROUP, ADMIN],
  steps: [
    {
      index: 1,
      text: "ci-legacy is a member of group legacy-admins.",
      edge: {
        key: "e1",
        source: CI.key,
        target: GROUP.key,
        kind: "MEMBER_OF",
        provenance: "observed",
        confidence: "high",
        rule_id: null,
        label: "",
        evidence: [
          {
            item: CI.key,
            kind: "user",
            pointer: "/groups/0",
            source_operation: "iam:GetAccountAuthorizationDetails",
            collected_at: "2026-11-29T00:00:00+00:00",
          },
        ],
        assumptions: [],
      },
    },
    {
      index: 2,
      text: "legacy-admins has administrator-equivalent permissions.",
      edge: {
        key: "e2",
        source: GROUP.key,
        target: ADMIN.key,
        kind: "ADMIN_EQUIVALENT",
        provenance: "inferred",
        confidence: "high",
        rule_id: "CS-IAM-001",
        label: "",
        evidence: [
          {
            item: `${GROUP.key}#everything`,
            kind: "inline_policy",
            pointer: "/document/Statement/0",
            source_operation: "iam:GetAccountAuthorizationDetails",
          },
        ],
        assumptions: ["Service control policies and resource control policies are not evaluated."],
      },
    },
  ],
};
const OTHER = {
  id: "p2",
  entry: BOB,
  target: BUCKET,
  entry_basis: "active access key",
  length: 1,
  confidence: "high",
  fingerprint: "d".repeat(64),
};

let routes: Record<string, () => Reply>;

beforeEach(() => {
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
    "GET /api/workspaces": () => ({ status: 200, body: [WS] }),
    "GET /api/workspaces/w1/runs": () => ({ status: 200, body: [RUN] }),
    "GET /api/workspaces/w1/runs/r1/attack-paths": () => ({
      status: 200,
      body: { items: [PATH, OTHER], search: SEARCH },
    }),
    "GET /api/workspaces/w1/runs/r1/attack-paths/p1": () => ({ status: 200, body: PATH }),
    "GET /api/workspaces/w1/runs/r1/attack-paths/p2": () => ({
      status: 200,
      body: {
        ...OTHER,
        nodes: [BOB, BUCKET],
        steps: [
          {
            index: 1,
            text: "ops-bob can read objects in customer-exports.",
            edge: {
              ...(PATH.steps[1]?.edge ?? {}),
              key: "e3",
              source: BOB.key,
              target: BUCKET.key,
              kind: "CAN_READ",
              rule_id: "evaluator",
            },
          },
        ],
      },
    }),
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit = {}) => {
      const r = routes[`${init.method ?? "GET"} ${url}`]?.() ?? {
        status: 404,
        body: { detail: "Not found" },
      };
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

describe("attack paths", () => {
  it("renders the legend with provenance as text, not colour alone", async () => {
    renderAt("/attack-paths");
    const legend = await screen.findByRole("region", { name: "Legend" });
    expect(
      within(legend).getByText(/Observed: read from a collected document/),
    ).toBeInTheDocument();
    expect(
      within(legend).getByText(/Inferred: produced by a rule, with assumptions/),
    ).toBeInTheDocument();
  });

  it("lists paths and shows the first path's steps with provenance per step", async () => {
    renderAt("/attack-paths");
    const table = await screen.findByRole("table", { name: "2 attack paths" });
    expect(
      within(table).getByRole("button", {
        name: "ci-legacy → Account administrator (111122223333)",
      }),
    ).toHaveAttribute("aria-pressed", "true");
    const steps = await screen.findByRole("list", { name: "Steps" });
    const [member, admin] = within(steps)
      .getAllByRole("listitem")
      .filter((li) => li.parentElement === steps);
    expect(member).toBeDefined();
    expect(admin).toBeDefined();
    if (!member || !admin) return;
    expect(within(member).getByText("Observed")).toBeInTheDocument();
    expect(within(member).getByText(/MEMBER_OF/)).toBeInTheDocument();
    expect(within(member).queryByText(/Assumes:/)).not.toBeInTheDocument();
    expect(within(admin).getByText("Inferred by CS-IAM-001")).toBeInTheDocument();
    expect(within(admin).getByText(/Assumes: Service control policies/)).toBeInTheDocument();
    expect(
      within(admin).getByText("legacy-admins has administrator-equivalent permissions."),
    ).toBeInTheDocument();
  });

  it("selects another path", async () => {
    renderAt("/attack-paths");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "ops-bob → customer-exports" }));
    expect(
      await screen.findByText("ops-bob can read objects in customer-exports."),
    ).toBeInTheDocument();
    expect(screen.getByText("Inferred by evaluator")).toBeInTheDocument();
  });

  it("says when the search stopped at a bound", async () => {
    routes["GET /api/workspaces/w1/runs/r1/attack-paths"] = () => ({
      status: 200,
      body: { items: [PATH], search: { ...SEARCH, paths: 50, stopped_by: "max_paths" } },
    });
    renderAt("/attack-paths");
    expect(
      await screen.findByText(/Search stopped at the path limit; more paths may exist/),
    ).toBeInTheDocument();
  });

  it("has no detectable accessibility violations", async () => {
    const { container } = renderAt("/attack-paths");
    await screen.findByRole("list", { name: "Steps" });
    const results = await axe.run(container, { rules: { "color-contrast": { enabled: false } } });
    expect(results.violations.map((v) => `${v.id}: ${v.help}`)).toEqual([]);
  });
});
