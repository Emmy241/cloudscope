import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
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
const RUN = {
  id: "r1",
  account_id: "a1",
  account_label: "acme-s5",
  number: 1,
  status: "partial",
  mode: "fixture",
  scope: {},
  requested_at: "2026-11-29T10:01:00Z",
  started_at: "2026-11-29T10:01:01Z",
  finished_at: "2026-11-29T10:01:02Z",
  collector_version: "1.0.0",
  coverage: {
    calls: 25,
    by_outcome: { ok: 20, denied: 4, throttled: 1 },
    complete: false,
    gaps: [],
  },
  failure_reason: null,
  inventory_counts: { bucket: 2 },
  collected_at: "2026-11-29T00:00:00Z",
  rule_pack_version: "1.0.0",
  rule_pack_hash: "b789aa0429024be30cccc2f83d3b0da2a0d5dbd2606422799b016789575887c7",
  findings_by_severity: { critical: 1, high: 1 },
};
const SUMMARY = {
  id: "f2",
  rule_id: "CS-IAM-002",
  rule_version: "1.0",
  severity: "critical",
  confidence: "high",
  principal_arn: "arn:aws:iam::111122223333:user/dev-alice",
  resource_arn: "arn:aws:iam::111122223333:role/ops-automation",
  title: "dev-alice can escalate to ops-automation through lambda.amazonaws.com",
  fingerprint: "a".repeat(64),
};
const OTHER = {
  ...SUMMARY,
  id: "f1",
  rule_id: "CS-IAM-001",
  severity: "high",
  principal_arn: "arn:aws:iam::111122223333:role/ops-automation",
  resource_arn: "arn:aws:iam::111122223333:root",
  title: "ops-automation is admin-equivalent",
};
const DETAIL = {
  ...SUMMARY,
  run_id: "r1",
  rationale: "iam:PassRole together with permission to launch compute lets a principal run code.",
  facts: [
    {
      text: "arn:aws:iam::111122223333:user/dev-alice#lambda-deploy statement /Statement/0 allows iam:PassRole (via dev-alice).",
      evidence: {
        item: "arn:aws:iam::111122223333:user/dev-alice#lambda-deploy",
        kind: "inline_policy",
        pointer: "/document/Statement/0",
        source_operation: "iam:GetAccountAuthorizationDetails",
        collected_at: "2026-11-29T00:00:00+00:00",
      },
    },
  ],
  inferences: [
    {
      text: "dev-alice can create a lambda resource running as ops-automation.",
      assumptions: ["Service control policies and resource control policies are not evaluated."],
    },
  ],
  remediation: "Scope iam:PassRole to the specific roles the principal must pass.",
  example: { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "iam:PassRole" }] },
  verification: "Re-run the analysis: CS-IAM-002 should pass and the attack path disappear.",
  collected_at: "2026-11-29T00:00:00Z",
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
    "GET /api/workspaces": () => ({ status: 200, body: [WS] }),
    "GET /api/workspaces/w1/runs": () => ({ status: 200, body: [RUN] }),
    "GET /api/workspaces/w1/runs/r1/findings": () => ({
      status: 200,
      body: {
        items: [SUMMARY, OTHER],
        total: 2,
        by_severity: { critical: 1, high: 1 },
        rule_pack_version: "1.0.0",
        rule_pack_hash: RUN.rule_pack_hash,
      },
    }),
    "GET /api/workspaces/w1/runs/r1/findings?severity=critical": () => ({
      status: 200,
      body: {
        items: [SUMMARY],
        total: 1,
        by_severity: { critical: 1, high: 1 },
        rule_pack_version: "1.0.0",
        rule_pack_hash: RUN.rule_pack_hash,
      },
    }),
    "GET /api/workspaces/w1/runs/r1/rule-results?outcome=not_assessed": () => ({
      status: 200,
      body: {
        items: [
          {
            rule_id: "CS-S3-001",
            subject_key: "customer-exports",
            outcome: "not_assessed",
            reason: "Block Public Access settings were not collected (account and bucket).",
            finding_id: null,
          },
        ],
        summary: {},
      },
    }),
    "GET /api/workspaces/w1/runs/r1/rule-results?outcome=error": () => ({
      status: 200,
      body: { items: [], summary: {} },
    }),
    "GET /api/workspaces/w1/runs/r1/findings/f2": () => ({ status: 200, body: DETAIL }),
    "GET /api/workspaces/w1/rules": () => ({
      status: 200,
      body: {
        version: "1.0.0",
        hash: RUN.rule_pack_hash,
        rules: [
          {
            id: "CS-S3-001",
            version: "1.0",
            title: "S3 bucket can be reached by anyone",
            severity: "high",
            rationale: "S3 Block Public Access overrides public bucket policies and ACLs.",
            evidence_fields: ["account and bucket Block Public Access flags"],
            remediation: "Turn on all four settings.",
            verification: "Re-run.",
          },
        ],
      },
    }),
    "GET /api/workspaces/w1/members": () => ({ status: 200, body: [] }),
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

describe("findings", () => {
  it("lists findings with text severity labels and the rule pack", async () => {
    renderAt("/findings");
    const table = await screen.findByRole("table", { name: "2 findings" });
    const [, first, second] = within(table).getAllByRole("row");
    if (!first || !second) throw new Error("expected two finding rows");
    expect(within(first).getByText("Critical")).toBeInTheDocument();
    expect(within(second).getByText("High")).toBeInTheDocument();
    expect(within(first).getByText("CS-IAM-002 v1.0")).toBeInTheDocument();
    expect(screen.getByText(/Rule pack 1\.0\.0/)).toBeInTheDocument();
  });

  it("lists not-assessed checks separately and never as passed", async () => {
    renderAt("/findings");
    const section = await screen.findByRole("region", { name: "Not assessed (1)" });
    expect(within(section).getByText("customer-exports")).toBeInTheDocument();
    expect(
      within(section).getByText(/Block Public Access settings were not collected/),
    ).toBeInTheDocument();
    expect(within(section).getByText(/They are not passes/)).toBeInTheDocument();
  });

  it("filters by severity through the API", async () => {
    renderAt("/findings");
    await screen.findByRole("table", { name: "2 findings" });
    await userEvent.setup().selectOptions(screen.getByLabelText("Severity"), "critical");
    expect(await screen.findByRole("table", { name: "1 findings" })).toBeInTheDocument();
    expect(requested).toContain("GET /api/workspaces/w1/runs/r1/findings?severity=critical");
  });

  it("shows a finding with observed evidence apart from inference", async () => {
    renderAt("/runs/r1/findings/f2");
    expect(
      await screen.findByRole("heading", { level: 1, name: SUMMARY.title }),
    ).toBeInTheDocument();
    for (const name of [
      "What happened",
      "Why it matters",
      "Observed evidence",
      "Inference and assumptions",
      "Remediation",
      "Verification",
    ]) {
      expect(screen.getByRole("heading", { name })).toBeInTheDocument();
    }
    const evidence = screen.getByRole("region", { name: "Observed evidence" });
    expect(within(evidence).getByText("Observed")).toBeInTheDocument();
    expect(within(evidence).getByText(/iam:GetAccountAuthorizationDetails/)).toBeInTheDocument();
    expect(within(evidence).queryByText(/Assumes:/)).not.toBeInTheDocument();
    const inference = screen.getByRole("region", { name: "Inference and assumptions" });
    expect(within(inference).getByText("Inferred")).toBeInTheDocument();
    expect(within(inference).getByText(/Assumes: Service control policies/)).toBeInTheDocument();
    expect(screen.getByText(/CloudScope never changes your account/)).toBeInTheDocument();
    expect(screen.getByText("Critical")).toBeInTheDocument();
  });

  it("lists the rules with ID, version, rationale and evidence under Settings", async () => {
    renderAt("/settings");
    const rules = await screen.findByRole("region", { name: "Rules" });
    expect(await within(rules).findByText("CS-S3-001 v1.0")).toBeInTheDocument();
    expect(within(rules).getByText(/Block Public Access overrides/)).toBeInTheDocument();
    expect(within(rules).getByText(/Evidence: account and bucket/)).toBeInTheDocument();
  });

  it("enables the Findings navigation item", async () => {
    renderAt("/");
    expect(await screen.findByRole("link", { name: "Findings" })).toHaveAttribute(
      "href",
      "/findings",
    );
  });
});
