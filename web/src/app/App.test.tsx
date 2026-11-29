import { render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";

type Reply = { status: number; body: unknown };

function mockApi(routes: Record<string, Reply>) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string) => {
      const r = routes[url] ?? { status: 404, body: { detail: "Not found" } };
      return new Response(JSON.stringify(r.body), {
        status: r.status,
        headers: { "content-type": "application/json", "x-request-id": "req-test-0001" },
      });
    }),
  );
}

const READY: Reply = { status: 200, body: { status: "ready", checks: { database: "ok" } } };
const FIXTURE_ONLY: Reply = {
  status: 200,
  body: { read_only: true, default_mode: "fixture", aws_mode: "disabled" },
};

afterEach(() => vi.unstubAllGlobals());

describe("App shell", () => {
  it("renders the SPEC navigation with unbuilt sections disabled", async () => {
    mockApi({ "/api/readyz": READY, "/api/capabilities": FIXTURE_ONLY });
    render(<App />);
    expect(screen.getByRole("link", { name: "Overview" })).toHaveAttribute("aria-current", "page");
    const nav = within(screen.getByRole("complementary", { name: "Primary" }));
    for (const label of [
      "Accounts",
      "Inventory",
      "Findings",
      "Attack Paths",
      "Analysis Runs",
      "Reports",
      "Settings",
    ]) {
      expect(nav.getByText(label).closest("[aria-disabled]")).not.toBeNull();
    }
    expect(await screen.findByText("Available")).toBeInTheDocument();
  });

  it("states read-only and synthetic data in the top bar", async () => {
    mockApi({ "/api/readyz": READY, "/api/capabilities": FIXTURE_ONLY });
    render(<App />);
    expect(await screen.findByText("Read-only · Synthetic data")).toBeInTheDocument();
  });

  it("says when the operator has enabled AWS mode, and is still read-only", async () => {
    mockApi({
      "/api/readyz": READY,
      "/api/capabilities": {
        status: 200,
        body: { read_only: true, default_mode: "fixture", aws_mode: "enabled" },
      },
    });
    render(<App />);
    expect(await screen.findByText("Read-only · AWS mode enabled by operator")).toBeInTheDocument();
  });

  it("shows the database as unavailable, with text not colour alone", async () => {
    mockApi({
      "/api/readyz": { status: 503, body: { status: "unavailable", checks: { database: "fail" } } },
      "/api/capabilities": FIXTURE_ONLY,
    });
    render(<App />);
    expect(await screen.findByText("Unavailable")).toBeInTheDocument();
    expect(screen.getByText("Database")).toBeInTheDocument();
  });

  it("shows an error with request reference when the API fails", async () => {
    mockApi({
      "/api/readyz": { status: 500, body: { detail: "Internal server error" } },
      "/api/capabilities": FIXTURE_ONLY,
    });
    render(<App />);
    expect(
      await screen.findByText(/could not be reached \(reference req-test-0001\)/),
    ).toBeInTheDocument();
  });

  it("sends same-origin credentials only", async () => {
    mockApi({ "/api/readyz": READY, "/api/capabilities": FIXTURE_ONLY });
    render(<App />);
    await screen.findByText("Available");
    for (const call of vi.mocked(fetch).mock.calls) {
      expect(call[1]?.credentials).toBe("same-origin");
    }
  });
});
