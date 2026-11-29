import { useEffect, useState } from "react";
import { Link } from "react-router";
import {
  ApiError,
  apiGet,
  formatTimestamp,
  type Readiness,
  type Run,
  type RuleResults,
  type Workspace,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { DemoBadge } from "../../components/RoleBadge";
import { StatusBadge } from "../../components/StatusBadge";
import { useWorkspace } from "../workspaces/WorkspaceProvider";

type State =
  | { kind: "loading" }
  | { kind: "loaded"; data: Readiness; checkedAt: string }
  | { kind: "error"; message: string };

const CHECK_LABELS: Record<string, string> = {
  database: "Database",
};

export function Overview() {
  const [state, setState] = useState<State>({ kind: "loading" });

  useEffect(() => {
    const controller = new AbortController();
    apiGet<Readiness>("/api/readyz", controller.signal)
      .then((data) => setState({ kind: "loaded", data, checkedAt: new Date().toISOString() }))
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        const ref = err instanceof ApiError && err.requestId ? ` (reference ${err.requestId})` : "";
        setState({ kind: "error", message: `The API could not be reached${ref}.` });
      });
    return () => controller.abort();
  }, []);

  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Overview</h1>
      <p className="mt-1 text-sm text-muted">
        The latest analysis of this workspace and the platform status. CloudScope only reads: it has
        no operation that changes a cloud account.
      </p>

      <LatestAnalysis />

      <section
        aria-labelledby="status-heading"
        className="mt-6 rounded-md border border-border bg-surface p-5"
      >
        <h2 id="status-heading" className="text-base font-semibold">
          System status
        </h2>
        <div className="mt-3" aria-live="polite">
          {state.kind === "loading" && (
            <div
              className="h-5 w-48 animate-pulse rounded-sm bg-surface-muted"
              role="status"
              aria-label="Checking system status"
            />
          )}
          {state.kind === "error" && <StatusBadge tone="danger" label={state.message} />}
          {state.kind === "loaded" && (
            <dl className="space-y-2 text-sm">
              {Object.entries(state.data.checks).map(([name, result]) => (
                <div key={name} className="flex items-center gap-3">
                  <dt className="w-32 text-muted">{CHECK_LABELS[name] ?? name}</dt>
                  <dd>
                    <StatusBadge
                      tone={result === "ok" ? "success" : "danger"}
                      label={result === "ok" ? "Available" : "Unavailable"}
                    />
                  </dd>
                </div>
              ))}
              <div className="pt-1 text-xs text-muted">
                Checked {formatTimestamp(state.checkedAt)}
              </div>
            </dl>
          )}
        </div>
      </section>
    </>
  );
}

function LatestAnalysis() {
  const { current } = useWorkspace();
  if (!current) return null;
  return <LatestForWorkspace key={current.id} workspace={current} />;
}

function LatestForWorkspace({ workspace }: { workspace: Workspace }) {
  const [runs] = useResource<Run[]>(`/api/workspaces/${workspace.id}/runs`);
  const latest = runs.kind === "ok" ? runs.data.find((r) => r.rule_pack_version) : undefined;
  return (
    <section
      aria-labelledby="latest-heading"
      className="mt-6 rounded-md border border-border bg-surface p-5"
    >
      <div className="flex flex-wrap items-center gap-2">
        <h2 id="latest-heading" className="text-base font-semibold">
          Latest analysis
        </h2>
        {workspace.is_demo && <DemoBadge />}
      </div>
      {runs.kind === "loading" && (
        <div role="status" className="mt-2 text-sm text-muted">
          Loading the latest run…
        </div>
      )}
      {runs.kind === "error" && (
        <p className="mt-2 text-sm text-danger">The runs could not be loaded.</p>
      )}
      {runs.kind === "ok" && !latest && (
        <p className="mt-2 text-sm text-muted">
          No analysis yet.{" "}
          <Link to="/accounts" className="underline">
            Register an account
          </Link>{" "}
          and run one.
        </p>
      )}
      {latest && <LatestTiles workspace={workspace} run={latest} />}
    </section>
  );
}

function LatestTiles({ workspace, run }: { workspace: Workspace; run: Run }) {
  const [notAssessed] = useResource<RuleResults>(
    `/api/workspaces/${workspace.id}/runs/${run.id}/rule-results?outcome=not_assessed`,
  );
  const severity = run.findings_by_severity ?? {};
  const total = Object.values(severity).reduce((a, b) => a + b, 0);
  const urgent = (severity.critical ?? 0) + (severity.high ?? 0);
  const coverage = run.coverage;
  const tiles: { label: string; value: string; to: string }[] = [
    { label: "Findings", value: String(total), to: `/findings?run=${run.id}` },
    {
      label: "Critical or high",
      value: String(urgent),
      to: `/findings?run=${run.id}&sort=severity`,
    },
    {
      label: "Attack paths",
      value: String(run.path_search?.paths ?? 0),
      to: `/attack-paths?run=${run.id}`,
    },
    {
      label: "Not assessed",
      value: notAssessed.kind === "ok" ? String(notAssessed.data.items.length) : "…",
      to: `/findings?run=${run.id}`,
    },
  ];
  return (
    <>
      <p className="mt-1 text-sm text-muted">
        Run #{run.number} of {run.account_label}
        {run.scope.synthetic ? " (synthetic data)" : ""} · collected{" "}
        {run.collected_at ? formatTimestamp(run.collected_at) : "unknown"} · rule pack{" "}
        {run.rule_pack_version} ·{" "}
        <Link to={`/runs/${run.id}`} className="underline">
          coverage{" "}
          {coverage ? `${coverage.by_outcome.ok ?? 0} of ${coverage.calls} calls` : "unknown"}
        </Link>
      </p>
      <ul className="mt-3 grid grid-cols-2 gap-3 sm:grid-cols-4">
        {tiles.map((t) => (
          <li key={t.label}>
            <Link
              to={t.to}
              className="block rounded-md border border-border p-3 hover:bg-surface-muted"
            >
              <span className="block text-xs text-muted">{t.label}</span>
              <span className="block text-2xl font-semibold">{t.value}</span>
            </Link>
          </li>
        ))}
      </ul>
      {run.status === "partial" && (
        <p className="mt-3 text-sm text-warning">
          <span aria-hidden="true">! </span>Coverage was partial: some checks could not be assessed.
        </p>
      )}
      <p className="mt-3 text-xs text-muted">
        No findings does not mean the account is secure. See the limitations in any report.
      </p>
    </>
  );
}
