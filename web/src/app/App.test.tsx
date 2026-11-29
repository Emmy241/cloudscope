import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";

type Handler = (init: RequestInit) => {
  status: number;
  body?: unknown;
  headers?: Record<string, string>;
};

const CSRF = "csrf-test-token";
const ALICE = { id: "u-alice", email: "alice@demo.cloudscope.local", display_name: "Alice" };
const SESSION = { user: ALICE, csrf_token: CSRF, expires_at: "2026-11-28T08:00:00Z" };
const OWNER_PERMS = [
  "analysis.run",
  "audit.read",
  "data.delete",
  "members.manage",
  "workspace.read",
];
const ACME = {
  id: "t-acme",
  name: "Demo: Acme Corp",
  slug: "acme",
  is_demo: true,
  created_at: "2026-11-28T10:00:00Z",
  my_role: "owner",
  my_permissions: OWNER_PERMS,
};
const GLOBEX = {
  ...ACME,
  id: "t-globex",
  name: "Demo: Globex",
  slug: "globex",
  my_role: "viewer",
  my_permissions: ["workspace.read"],
};
const MEMBERS = [
  {
    user_id: "u-alice",
    email: ALICE.email,
    display_name: "Alice",
    role: "owner",
    added_at: "2026-11-28T10:00:00Z",
  },
  {
    user_id: "u-erin",
    email: "erin@demo.cloudscope.local",
    display_name: "Erin",
    role: "viewer",
    added_at: "2026-11-28T10:00:00Z",
  },
];
const READY = { status: "ready", checks: { database: "ok" } };
const CAPABILITIES = { read_only: true, default_mode: "fixture", aws_mode: "disabled" };

let routes: Record<string, Handler>;
const calls: { key: string; init: RequestInit }[] = [];

function key(method: string, url: string) {
  return `${method} ${url}`;
}

beforeEach(() => {
  calls.length = 0;
  try {
    window.localStorage.clear();
  } catch {
    // ignore
  }
  routes = {
    [key("GET", "/api/auth/session")]: () => ({ status: 200, body: SESSION }),
    [key("GET", "/api/readyz")]: () => ({ status: 200, body: READY }),
    [key("GET", "/api/capabilities")]: () => ({ status: 200, body: CAPABILITIES }),
    [key("GET", "/api/workspaces")]: () => ({ status: 200, body: [ACME, GLOBEX] }),
    [key("GET", "/api/workspaces/t-acme/members")]: () => ({ status: 200, body: MEMBERS }),
    [key("GET", "/api/workspaces/t-acme/audit")]: () => ({
      status: 200,
      body: [
        {
          id: "e1",
          occurred_at: "2026-11-28T10:00:00Z",
          actor_type: "system",
          actor_id: null,
          action: "workspace.create",
          outcome: "success",
          resource_type: "workspace",
          resource_id: "t-acme",
          correlation_id: null,
          details: {},
        },
      ],
    }),
    [key("GET", "/api/workspaces/t-globex/members")]: () => ({ status: 200, body: [MEMBERS[0]] }),
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit = {}) => {
      const k = key(init.method ?? "GET", url);
      calls.push({ key: k, init });
      const handler = routes[k];
      const result = handler ? handler(init) : { status: 404, body: { detail: "Not found" } };
      return new Response(result.status === 204 ? null : JSON.stringify(result.body ?? null), {
        status: result.status,
        headers: {
          "content-type": "application/json",
          "x-request-id": "req-test-0001",
          ...result.headers,
        },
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

describe("sign-in", () => {
  it("shows the sign-in page when there is no session", async () => {
    routes[key("GET", "/api/auth/session")] = () => ({ status: 401, body: { detail: "x" } });
    renderAt("/");
    expect(
      await screen.findByRole("heading", { name: "Sign in to CloudScope" }),
    ).toBeInTheDocument();
  });

  it("uses one generic message for failed sign-in", async () => {
    routes[key("GET", "/api/auth/session")] = () => ({ status: 401, body: { detail: "x" } });
    routes[key("POST", "/api/auth/login")] = () => ({ status: 401, body: { detail: "x" } });
    renderAt("/");
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText(/Email/), "alice@demo.cloudscope.local");
    await user.type(screen.getByLabelText(/Password/), "wrong-password");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Email or password is incorrect.");
  });

  it("explains the rate limit with the retry time", async () => {
    routes[key("GET", "/api/auth/session")] = () => ({ status: 401, body: { detail: "x" } });
    routes[key("POST", "/api/auth/login")] = () => ({
      status: 429,
      body: { detail: "x" },
      headers: { "retry-after": "42" },
    });
    renderAt("/");
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText(/Email/), "alice@demo.cloudscope.local");
    await user.type(screen.getByLabelText(/Password/), "pw");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("42 seconds");
  });
});

describe("shell", () => {
  it("renders SPEC navigation with unbuilt sections disabled", async () => {
    renderAt("/");
    const nav = within(await screen.findByRole("complementary", { name: "Primary" }));
    expect(nav.getByRole("link", { name: "Overview" })).toHaveAttribute("aria-current", "page");
    expect(nav.getByRole("link", { name: "Settings" })).toBeInTheDocument();
    for (const label of ["Accounts", "Inventory", "Findings", "Analysis Runs"]) {
      expect(nav.getByRole("link", { name: label })).toBeInTheDocument();
    }
    for (const label of ["Attack Paths", "Reports"]) {
      expect(nav.getByText(label).closest("[aria-disabled]")).not.toBeNull();
    }
    expect(await screen.findByText("Available")).toBeInTheDocument();
  });

  it("shows the workspace switcher with role and demo label", async () => {
    renderAt("/");
    const switcher = await screen.findByLabelText("Workspace");
    expect(switcher).toHaveValue("t-acme");
    const header = within(screen.getByRole("banner"));
    expect(header.getByText("Owner")).toBeInTheDocument();
    expect(header.getByText("Demo data")).toBeInTheDocument();
  });

  it("states read-only and synthetic data in the top bar", async () => {
    renderAt("/");
    const header = within(await screen.findByRole("banner"));
    expect(await header.findByText("Read-only · Synthetic data")).toBeInTheDocument();
  });

  it("says when the operator has enabled AWS mode, and is still read-only", async () => {
    routes[key("GET", "/api/capabilities")] = () => ({
      status: 200,
      body: { ...CAPABILITIES, aws_mode: "enabled" },
    });
    renderAt("/");
    expect(await screen.findByText("Read-only · AWS mode enabled by operator")).toBeInTheDocument();
  });

  it("shows the database as unavailable, with text not colour alone", async () => {
    routes[key("GET", "/api/readyz")] = () => ({
      status: 503,
      body: { status: "unavailable", checks: { database: "fail" } },
    });
    renderAt("/");
    expect(await screen.findByText("Unavailable")).toBeInTheDocument();
  });

  it("signs out and sends the CSRF token", async () => {
    routes[key("POST", "/api/auth/logout")] = () => ({ status: 204 });
    renderAt("/");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Sign out" }));
    expect(await screen.findByText("You have signed out.")).toBeInTheDocument();
    const logout = calls.find((c) => c.key === "POST /api/auth/logout");
    expect((logout?.init.headers as Record<string, string>)["X-CSRF-Token"]).toBe(CSRF);
  });
});

describe("settings", () => {
  it("lets owners manage members and see the audit trail", async () => {
    renderAt("/settings");
    expect(await screen.findByRole("form", { name: "Add member" })).toBeInTheDocument();
    expect(await screen.findByLabelText("Role for Erin")).toHaveValue("viewer");
    expect(await screen.findByText("workspace.create")).toBeInTheDocument();
  });

  it("hides management and audit from a viewer after switching workspace", async () => {
    renderAt("/settings");
    const user = userEvent.setup();
    await user.selectOptions(await screen.findByLabelText("Workspace"), "t-globex");
    await screen.findByRole("heading", { name: "Demo: Globex" });
    expect(screen.queryByRole("form", { name: "Add member" })).toBeNull();
    expect(screen.queryByRole("heading", { name: "Audit trail" })).toBeNull();
    expect(calls.some((c) => c.key === "GET /api/workspaces/t-globex/audit")).toBe(false);
  });

  it("adds a member with CSRF and shows server errors", async () => {
    routes[key("POST", "/api/workspaces/t-acme/members")] = () => ({
      status: 404,
      body: { detail: "No active user with that email" },
    });
    renderAt("/settings");
    const user = userEvent.setup();
    const form = within(await screen.findByRole("form", { name: "Add member" }));
    await user.type(form.getByLabelText(/Member email/), "nobody@demo.cloudscope.local");
    await user.click(form.getByRole("button", { name: "Add member" }));
    expect(await form.findByText("No active user with that email")).toBeInTheDocument();
    const post = calls.find((c) => c.key === "POST /api/workspaces/t-acme/members");
    expect((post?.init.headers as Record<string, string>)["X-CSRF-Token"]).toBe(CSRF);
    expect(JSON.parse(post?.init.body as string)).toEqual({
      email: "nobody@demo.cloudscope.local",
      role: "viewer",
    });
  });

  it("previews the impact, then removes only with the token and the typed email", async () => {
    const PREVIEW = {
      impact: { email: "erin@demo.cloudscope.local", role: "viewer", memberships_removed: 1 },
      confirm_token: "1764417900." + "a".repeat(64),
      expires_at: "2026-11-29T12:05:00Z",
      confirm_with: "erin@demo.cloudscope.local",
    };
    routes[key("POST", "/api/workspaces/t-acme/members/u-erin/delete-preview")] = () => ({
      status: 200,
      body: PREVIEW,
    });
    routes[key("DELETE", "/api/workspaces/t-acme/members/u-erin")] = () => ({ status: 204 });
    renderAt("/settings");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Remove Erin" }));
    const dialog = within(await screen.findByRole("dialog"));
    expect(calls.some((c) => c.key.startsWith("DELETE"))).toBe(false);
    expect(dialog.getByText(/will immediately lose access/)).toBeInTheDocument();
    expect(dialog.getByText("viewer")).toBeInTheDocument();
    const confirm = dialog.getByRole("button", { name: "Remove member" });
    expect(confirm).toBeDisabled();
    await user.type(dialog.getByLabelText(/Type erin@demo.cloudscope.local to confirm/), "erin@");
    expect(confirm).toBeDisabled();
    await user.type(
      dialog.getByLabelText(/Type erin@demo.cloudscope.local to confirm/),
      "demo.cloudscope.local",
    );
    await user.click(confirm);
    await waitFor(() =>
      expect(calls.some((c) => c.key === "DELETE /api/workspaces/t-acme/members/u-erin")).toBe(
        true,
      ),
    );
    const del = calls.find((c) => c.key === "DELETE /api/workspaces/t-acme/members/u-erin");
    expect(JSON.parse(del?.init.body as string)).toEqual({
      confirm_token: PREVIEW.confirm_token,
      confirm: "erin@demo.cloudscope.local",
    });
    expect((del?.init.headers as Record<string, string>)["X-CSRF-Token"]).toBe(CSRF);
  });

  it("explains when the preview is no longer valid", async () => {
    routes[key("POST", "/api/workspaces/t-acme/members/u-erin/delete-preview")] = () => ({
      status: 200,
      body: {
        impact: { role: "viewer", memberships_removed: 1 },
        confirm_token: "1." + "a".repeat(64),
        expires_at: "2026-11-29T12:05:00Z",
        confirm_with: "erin@demo.cloudscope.local",
      },
    });
    routes[key("DELETE", "/api/workspaces/t-acme/members/u-erin")] = () => ({
      status: 409,
      body: { detail: "The confirmation is invalid, expired or the impact has changed." },
    });
    renderAt("/settings");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Remove Erin" }));
    const dialog = within(await screen.findByRole("dialog"));
    await user.type(dialog.getByLabelText(/to confirm/), "erin@demo.cloudscope.local");
    await user.click(dialog.getByRole("button", { name: "Remove member" }));
    expect(await screen.findByText(/impact has changed/)).toBeInTheDocument();
  });

  it("shows an empty state when the user belongs to no workspace", async () => {
    routes[key("GET", "/api/workspaces")] = () => ({ status: 200, body: [] });
    renderAt("/settings");
    expect(await screen.findByText("You are not a member of any workspace")).toBeInTheDocument();
  });
});
