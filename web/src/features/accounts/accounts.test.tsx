import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../../app/App";

type Reply = { status: number; body?: unknown };
type Handler = (init: RequestInit) => Reply;

const CSRF = "csrf-test";
const WS = {
  id: "w1",
  name: "Demo: Acme Corp",
  slug: "acme",
  is_demo: true,
  created_at: "2026-11-29T09:00:00Z",
  my_role: "owner",
  my_permissions: ["analysis.run", "audit.read", "data.delete", "members.manage", "workspace.read"],
};
const ACCOUNT = {
  id: "a1",
  label: "acme-s1",
  mode: "fixture",
  aws_account_id: "111122223333",
  role_arn: "arn:aws:iam::111122223333:role/CloudScopeReadOnly",
  regions: ["eu-west-1"],
  source: "s1-passrole-escalation",
  created_at: "2026-11-29T09:00:00Z",
  health: "preflight_required",
  preflight: null,
  latest_run: null,
};
const PREFLIGHT: Record<string, unknown> & { caller_arn: string } = {
  id: "p1",
  status: "ok",
  caller_account_id: "111122223333",
  caller_arn: "arn:aws:iam::111122223333:role/CloudScopeReadOnly",
  alias: "acme-s1",
  regions: ["eu-west-1"],
  synthetic: true,
  checked_at: "2026-11-29T10:00:00Z",
  expires_at: "2026-11-29T10:10:00Z",
};
const RUN = {
  id: "r1",
  account_id: "a1",
  account_label: "acme-s1",
  number: 1,
  status: "partial",
  mode: "fixture",
  scope: {
    aws_account_id: "111122223333",
    role_arn: PREFLIGHT.caller_arn,
    regions: ["eu-west-1"],
    alias: "acme-s1",
    synthetic: true,
  },
  requested_at: "2026-11-29T10:01:00Z",
  started_at: "2026-11-29T10:01:01Z",
  finished_at: "2026-11-29T10:01:02Z",
  collector_version: "1.0.0",
  coverage: {
    calls: 3,
    by_outcome: { ok: 1, denied: 1, throttled: 1 },
    complete: false,
    gaps: [],
  },
  failure_reason: null,
  inventory_counts: { bucket: 2, user: 2 },
  collected_at: "2026-11-29T10:01:01Z",
};
const CALLS = [
  {
    position: 0,
    operation: "s3:ListBuckets",
    target: null,
    region: null,
    outcome: "ok",
    pages: 1,
    items: 2,
    error_code: null,
    absent: false,
  },
  {
    position: 1,
    operation: "s3:GetBucketPolicy",
    target: "customer-exports",
    region: null,
    outcome: "denied",
    pages: 0,
    items: 0,
    error_code: "AccessDenied",
    absent: false,
  },
  {
    position: 2,
    operation: "cloudtrail:GetEventSelectors",
    target: "arn:aws:cloudtrail:eu-west-1:111122223333:trail/org-trail",
    region: "eu-west-1",
    outcome: "throttled",
    pages: 0,
    items: 0,
    error_code: "Throttling",
    absent: false,
  },
];

let routes: Record<string, Handler>;
const calls: { key: string; init: RequestInit }[] = [];

beforeEach(() => {
  calls.length = 0;
  routes = {
    "GET /api/auth/session": () => ({
      status: 200,
      body: {
        user: { id: "u1", email: "alice@x", display_name: "Alice" },
        csrf_token: CSRF,
        expires_at: "2026-11-29T18:00:00Z",
      },
    }),
    "GET /api/capabilities": () => ({
      status: 200,
      body: { read_only: true, default_mode: "fixture", aws_mode: "disabled" },
    }),
    "GET /api/workspaces": () => ({ status: 200, body: [WS] }),
    "GET /api/workspaces/w1/accounts": () => ({ status: 200, body: [ACCOUNT] }),
    "GET /api/workspaces/w1/scenarios": () => ({
      status: 200,
      body: [
        {
          key: "s1-passrole-escalation",
          title: "PassRole escalation",
          description: "",
          account_id: "111122223333",
          regions: ["eu-west-1"],
          synthetic: true,
        },
      ],
    }),
    "GET /api/workspaces/w1/fixture-bundles": () => ({ status: 200, body: [] }),
    "GET /api/workspaces/w1/runs": () => ({ status: 200, body: [RUN] }),
    "GET /api/workspaces/w1/runs/r1": () => ({ status: 200, body: { ...RUN, calls: CALLS } }),
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit = {}) => {
      const key = `${init.method ?? "GET"} ${url}`;
      calls.push({ key, init });
      const r = routes[key]?.(init) ?? { status: 404, body: { detail: "Not found" } };
      return new Response(r.status === 204 ? null : JSON.stringify(r.body ?? null), {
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

function sent(key: string): unknown {
  const call = calls.find((c) => c.key === key);
  return call?.init.body ? JSON.parse(call.init.body as string) : undefined;
}

describe("accounts", () => {
  it("shows identity, mode and role before anything is collected", async () => {
    renderAt("/accounts");
    expect(await screen.findByRole("heading", { name: "acme-s1" })).toBeInTheDocument();
    expect(screen.getByText("Synthetic")).toBeInTheDocument();
    expect(screen.getByText("111122223333")).toBeInTheDocument();
    expect(screen.getByText(ACCOUNT.role_arn)).toBeInTheDocument();
    expect(screen.getByText("Preflight needed")).toBeInTheDocument();
  });

  it("starts a run only after preflight and the typed account ID", async () => {
    routes["POST /api/workspaces/w1/accounts/a1/preflight"] = () => ({
      status: 200,
      body: PREFLIGHT,
    });
    routes["POST /api/workspaces/w1/accounts/a1/runs"] = () => ({
      status: 201,
      body: { ...RUN, status: "queued" },
    });
    renderAt("/accounts");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Analyse…" }));
    expect(calls.some((c) => c.key.includes("/runs") && c.init.method === "POST")).toBe(false);
    await user.click(screen.getByRole("button", { name: "Run preflight" }));
    const form = within(await screen.findByRole("form", { name: "Start read-only analysis" }));
    expect(form.getByText("Identity confirmed")).toBeInTheDocument();
    expect(form.getByText(PREFLIGHT.caller_arn)).toBeInTheDocument();
    const startButton = form.getByRole("button", { name: "Start analysis" });
    expect(startButton).toBeDisabled();
    await user.type(form.getByLabelText(/Type 111122223333 to start/), "444455556666");
    expect(startButton).toBeDisabled();
    await user.clear(form.getByLabelText(/Type 111122223333 to start/));
    await user.type(form.getByLabelText(/Type 111122223333 to start/), "111122223333");
    await user.click(startButton);
    expect(await screen.findByText(/Run #1 queued/)).toBeInTheDocument();
    expect(sent("POST /api/workspaces/w1/accounts/a1/runs")).toEqual({
      confirm_account_id: "111122223333",
    });
  });

  it("deletes an account only through the previewed impact and typed account ID", async () => {
    routes["POST /api/workspaces/w1/accounts/a1/delete-preview"] = () => ({
      status: 200,
      body: {
        impact: {
          analysis_runs: 2,
          snapshots: 2,
          inventory_items: 40,
          collection_calls: 50,
          preflight_checks: 3,
        },
        confirm_token: "1." + "a".repeat(64),
        expires_at: "2026-11-29T10:05:00Z",
        confirm_with: "111122223333",
      },
    });
    routes["DELETE /api/workspaces/w1/accounts/a1"] = () => ({ status: 204 });
    renderAt("/accounts");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Delete acme-s1" }));
    const dialog = within(await screen.findByRole("dialog"));
    expect(dialog.getByText("40")).toBeInTheDocument();
    expect(dialog.getByText(/Nothing changes in any cloud account/)).toBeInTheDocument();
    const confirm = dialog.getByRole("button", { name: "Delete account and its data" });
    expect(confirm).toBeDisabled();
    await user.type(dialog.getByLabelText(/Type 111122223333 to confirm/), "111122223333");
    await user.click(confirm);
    await waitFor(() =>
      expect(sent("DELETE /api/workspaces/w1/accounts/a1")).toEqual({
        confirm_token: "1." + "a".repeat(64),
        confirm: "111122223333",
      }),
    );
  });

  it("uploads a bundle as raw text", async () => {
    routes["POST /api/workspaces/w1/fixture-bundles"] = () => ({
      status: 201,
      body: {
        id: "b1",
        scenario: "mine",
        title: "My scenario",
        account_id: "111122223333",
        sha256: "x",
        size_bytes: 10,
        created_at: "2026-11-29T10:00:00Z",
      },
    });
    renderAt("/accounts");
    const user = userEvent.setup();
    const raw = '{"schema_version": "1.0", "scenario": "mine"}';
    const file = new File([raw], "bundle.json", { type: "application/json" });
    await user.upload(await screen.findByLabelText(/Upload a synthetic bundle/), file);
    expect(await screen.findByText(/Uploaded "My scenario"/)).toBeInTheDocument();
    const call = calls.find((c) => c.key === "POST /api/workspaces/w1/fixture-bundles");
    expect(call?.init.body).toBe(raw);
    expect((call?.init.headers as Record<string, string>)["X-CSRF-Token"]).toBe(CSRF);
  });

  it("hides analysis controls from viewers", async () => {
    routes["GET /api/workspaces"] = () => ({
      status: 200,
      body: [{ ...WS, my_role: "viewer", my_permissions: ["workspace.read"] }],
    });
    renderAt("/accounts");
    await screen.findByRole("heading", { name: "acme-s1" });
    expect(screen.queryByRole("button", { name: "Analyse…" })).toBeNull();
    expect(screen.queryByRole("form", { name: "Register account" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Delete acme-s1" })).toBeNull();
  });
});

describe("runs", () => {
  it("shows a partial run as partial, with gaps and codes, never as a pass", async () => {
    renderAt("/runs/r1");
    expect(await screen.findByText("Partial: coverage gaps")).toBeInTheDocument();
    expect(screen.getByText(/unknown, not passed/)).toBeInTheDocument();
    const gaps = within(screen.getByRole("table", { name: /Collection errors/ }));
    expect(gaps.getByText("s3:GetBucketPolicy")).toBeInTheDocument();
    expect(gaps.getByText("AccessDenied")).toBeInTheDocument();
    expect(gaps.getByText("Throttled")).toBeInTheDocument();
    expect(screen.getByText("Fixture (synthetic, offline)")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "bucket: 2" })).toHaveAttribute(
      "href",
      "/inventory?run=r1&kind=bucket",
    );
  });
});

describe("inventory", () => {
  it("lists items and marks uncollected settings as unknown, not absent", async () => {
    routes["GET /api/workspaces/w1/runs/r1/inventory?kind=bucket"] = () => ({
      status: 200,
      body: {
        total: 1,
        counts: { bucket: 1 },
        items: [
          {
            id: "i1",
            kind: "bucket",
            natural_key: "customer-exports",
            arn: "arn:aws:s3:::customer-exports",
            name: "customer-exports",
            attributes: {
              policy: null,
              policy_is_public: null,
              sensitive: true,
              gaps: ["s3:GetBucketPolicy"],
            },
          },
        ],
      },
    });
    renderAt("/inventory?run=r1&kind=bucket");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "customer-exports" }));
    const detail = within(screen.getByRole("region", { name: "Details of customer-exports" }));
    expect(detail.getByText(/unknown, not absent/)).toBeInTheDocument();
    expect(detail.getAllByText("unknown").length).toBeGreaterThan(0);
  });
});

describe("aws mode", () => {
  it("explains that the operator has disabled AWS mode", async () => {
    renderAt("/accounts");
    expect(await screen.findByText(/AWS mode is disabled by the operator/)).toBeInTheDocument();
    expect(screen.queryByRole("form", { name: "Register AWS account" })).toBeNull();
  });

  it("registers an AWS role and shows the ExternalId and trust policy once", async () => {
    routes["GET /api/capabilities"] = () => ({
      status: 200,
      body: { read_only: true, default_mode: "fixture", aws_mode: "enabled" },
    });
    const externalId = "cloudscope-" + "a".repeat(48);
    routes["POST /api/workspaces/w1/accounts"] = () => ({
      status: 201,
      body: {
        ...ACCOUNT,
        id: "a2",
        label: "prod-read",
        mode: "aws",
        source: "aws",
        external_id_last4: "aaaa",
        external_id: externalId,
        trust_policy: {
          Statement: [{ Condition: { StringEquals: { "sts:ExternalId": externalId } } }],
        },
      },
    });
    renderAt("/accounts");
    const user = userEvent.setup();
    const form = within(await screen.findByRole("form", { name: "Register AWS account" }));
    await user.type(form.getByLabelText(/Label/), "prod-read");
    await user.type(form.getByLabelText(/Role ARN/), ACCOUNT.role_arn);
    await user.click(form.getByRole("button", { name: "Register AWS account" }));
    const shown = within(
      await screen.findByRole("region", { name: "Trust policy for the new role" }),
    );
    expect(shown.getByText(/shown once/)).toBeInTheDocument();
    expect(shown.getByText(externalId)).toBeInTheDocument();
    expect(sent("POST /api/workspaces/w1/accounts")).toEqual({
      label: "prod-read",
      mode: "aws",
      role_arn: ACCOUNT.role_arn,
      regions: ["eu-west-1"],
    });
    await user.click(shown.getByRole("button", { name: "I have copied it" }));
    expect(screen.queryByText(externalId)).toBeNull();
  });

  it("shows a failed preflight with its AWS error code", async () => {
    routes["POST /api/workspaces/w1/accounts/a1/preflight"] = () => ({
      status: 200,
      body: { ...PREFLIGHT, status: "failed", synthetic: false, error_code: "AccessDenied" },
    });
    renderAt("/accounts");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Analyse…" }));
    await user.click(screen.getByRole("button", { name: "Run preflight" }));
    const form = within(await screen.findByRole("form", { name: "Start read-only analysis" }));
    expect(form.getByText("Preflight failed")).toBeInTheDocument();
    expect(form.getByText("(AccessDenied)")).toBeInTheDocument();
    expect(form.queryByRole("button", { name: "Start analysis" })).toBeNull();
  });
});
