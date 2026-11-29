import { useEffect, useId, useState } from "react";
import { NavLink, Route, Routes, useLocation } from "react-router";
import { apiGet, type Capabilities } from "../api/client";
import { Button } from "../components/Button";
import { DemoBadge, RoleBadge } from "../components/RoleBadge";
import { EmptyState } from "../components/States";
import { AuthProvider, useAuth } from "../features/auth/AuthProvider";
import { LoginPage } from "../features/auth/LoginPage";
import { AccountsPage } from "../features/accounts/AccountsPage";
import { FindingDetailPage, FindingsPage } from "../features/findings/FindingsPage";
import { InventoryPage } from "../features/inventory/InventoryPage";
import { AttackPathsPage } from "../features/paths/AttackPathsPage";
import { ReportsPage } from "../features/reports/ReportsPage";
import { Overview } from "../features/overview/Overview";
import { RunDetailPage, RunsPage } from "../features/runs/RunsPage";
import { SettingsPage } from "../features/settings/SettingsPage";
import { WorkspaceProvider, useWorkspace } from "../features/workspaces/WorkspaceProvider";
import { NAV_ITEMS } from "./navigation";

export function App() {
  return (
    <AuthProvider>
      <AuthGate />
    </AuthProvider>
  );
}

function AuthGate() {
  const { state } = useAuth();
  if (state.status === "loading") {
    return (
      <div role="status" className="p-6 text-sm text-muted">
        Checking your session…
      </div>
    );
  }
  if (state.status === "anonymous") return <LoginPage reason={state.reason} />;
  return (
    <WorkspaceProvider>
      <Shell />
    </WorkspaceProvider>
  );
}

function crumbFor(pathname: string): string {
  if (pathname.startsWith("/settings")) return "Settings";
  if (pathname.startsWith("/accounts")) return "Accounts";
  if (pathname.startsWith("/findings") || /^\/runs\/[^/]+\/findings/.test(pathname))
    return "Findings";
  if (pathname.startsWith("/attack-paths")) return "Attack Paths";
  if (pathname.startsWith("/reports")) return "Reports";
  if (pathname.startsWith("/runs")) return "Analysis Runs";
  if (pathname.startsWith("/inventory")) return "Inventory";
  if (pathname === "/") return "Overview";
  return "Not found";
}

function WorkspaceSwitcher() {
  const id = useId();
  const { workspaces, current, select } = useWorkspace();
  if (workspaces.kind !== "ok" || !current) return null;
  return (
    <div className="flex items-center gap-2">
      <label htmlFor={id} className="sr-only">
        Workspace
      </label>
      {workspaces.data.length > 1 ? (
        <select
          id={id}
          value={current.id}
          onChange={(e) => select(e.target.value)}
          className="rounded-sm border border-border bg-surface px-2 py-1 text-sm"
        >
          {workspaces.data.map((t) => (
            <option key={t.id} value={t.id}>
              {t.name}
            </option>
          ))}
        </select>
      ) : (
        <span id={id} className="text-sm font-medium">
          {current.name}
        </span>
      )}
      <RoleBadge role={current.my_role} />
      {current.is_demo && <DemoBadge />}
    </div>
  );
}

/** CloudScope only reads; the badge says so before the API answers, then adds the mode. */
function ReadOnlyBadge() {
  const [capabilities, setCapabilities] = useState<Capabilities | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    apiGet<Capabilities>("/api/capabilities", controller.signal)
      .then(setCapabilities)
      .catch(() => setCapabilities(null));
    return () => controller.abort();
  }, []);
  const mode =
    capabilities?.aws_mode === "enabled" ? "AWS mode enabled by operator" : "Synthetic data";
  return (
    <span className="rounded-sm border border-border bg-surface-muted px-2 py-0.5 text-xs font-medium text-ink">
      Read-only · {mode}
    </span>
  );
}

function Shell() {
  const { state, logout } = useAuth();
  const location = useLocation();
  const [navOpen, setNavOpen] = useState(false);
  const user = state.status === "authenticated" ? state.user : null;

  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[240px_1fr]">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:z-50 focus:rounded-sm focus:bg-surface focus:px-3 focus:py-2"
      >
        Skip to content
      </a>

      <aside
        id="primary-nav"
        className={`${navOpen ? "block" : "hidden"} bg-nav text-white lg:block`}
        aria-label="Primary"
      >
        <div className="px-5 py-5 text-lg font-semibold tracking-tight">CloudScope</div>
        <nav>
          <ul className="space-y-0.5 px-2 pb-4">
            {NAV_ITEMS.map((item) => (
              <li key={item.label}>
                {item.to ? (
                  <NavLink
                    to={item.to}
                    end={item.to === "/"}
                    onClick={() => setNavOpen(false)}
                    className={({ isActive }) =>
                      `block rounded-sm px-3 py-2 text-sm ${isActive ? "bg-nav-hover font-medium text-white" : "text-white/80 hover:bg-nav-hover hover:text-white"}`
                    }
                  >
                    {item.label}
                  </NavLink>
                ) : (
                  <span
                    aria-disabled="true"
                    className="flex items-center justify-between rounded-sm px-3 py-2 text-sm text-white/60"
                  >
                    {item.label}
                    <span className="text-xs">Planned · {item.milestone}</span>
                  </span>
                )}
              </li>
            ))}
          </ul>
        </nav>
      </aside>

      <div className="flex min-w-0 flex-col">
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-border bg-surface px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              className="rounded-sm border border-border px-2 py-1 text-sm lg:hidden"
              aria-expanded={navOpen}
              aria-controls="primary-nav"
              onClick={() => setNavOpen((open) => !open)}
            >
              Menu
            </button>
            <nav aria-label="Breadcrumb" className="text-sm text-muted">
              CloudScope / <span className="text-ink">{crumbFor(location.pathname)}</span>
            </nav>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <WorkspaceSwitcher />
            <ReadOnlyBadge />
            <span className="rounded-sm border border-accent/40 bg-accent-soft px-2 py-0.5 text-xs font-medium text-warning">
              Local environment
            </span>
            {user && (
              <span className="hidden text-sm sm:inline" title={user.email}>
                {user.display_name}
              </span>
            )}
            <Button variant="secondary" onClick={() => void logout()}>
              Sign out
            </Button>
          </div>
        </header>

        <main id="main" className="mx-auto w-full max-w-5xl px-4 py-6 sm:px-6">
          <Routes>
            <Route path="/" element={<Overview />} />
            <Route path="/accounts" element={<AccountsPage />} />
            <Route path="/runs" element={<RunsPage />} />
            <Route path="/runs/:runId" element={<RunDetailPage />} />
            <Route path="/runs/:runId/findings/:findingId" element={<FindingDetailPage />} />
            <Route path="/findings" element={<FindingsPage />} />
            <Route path="/attack-paths" element={<AttackPathsPage />} />
            <Route path="/reports" element={<ReportsPage />} />
            <Route path="/inventory" element={<InventoryPage />} />
            <Route path="/settings" element={<SettingsPage />} />
            <Route path="*" element={<EmptyState title="Page not found" />} />
          </Routes>
        </main>
      </div>
    </div>
  );
}
