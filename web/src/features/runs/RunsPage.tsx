import { Link, useParams } from "react-router";
import { formatTimestamp, type Run, type RunDetail, type Workspace } from "../../api/client";
import { useResource } from "../../api/useResource";
import { Alert } from "../../components/Alert";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { StatusBadge } from "../../components/StatusBadge";
import { NoWorkspace } from "../settings/SettingsPage";
import { useWorkspace } from "../workspaces/WorkspaceProvider";
import { RunStatusBadge, SyntheticBadge } from "./RunStatus";

function WithWorkspace({ children }: { children: (w: Workspace) => React.ReactNode }) {
  const { workspaces, current } = useWorkspace();
  if (workspaces.kind === "loading") return <LoadingRows label="Loading workspace" />;
  if (workspaces.kind === "error") return <ErrorState error={workspaces.error} />;
  if (!current) return <NoWorkspace />;
  return <>{children(current)}</>;
}

export function RunsPage() {
  return <WithWorkspace>{(w) => <RunList key={w.id} workspace={w} />}</WithWorkspace>;
}

export function RunDetailPage() {
  const { runId = "" } = useParams();
  return (
    <WithWorkspace>
      {(w) => <RunView key={`${w.id}-${runId}`} workspace={w} runId={runId} />}
    </WithWorkspace>
  );
}

function RunList({ workspace }: { workspace: Workspace }) {
  const [runs] = useResource<Run[]>(`/api/workspaces/${workspace.id}/runs`);
  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Analysis Runs</h1>
      <p className="mt-1 text-sm text-muted">
        Each run is one read-only collection: its scope, time, coverage and every call that did not
        answer.
      </p>
      <section aria-labelledby="runs-heading" className="mt-6">
        <h2 id="runs-heading" className="sr-only">
          Runs
        </h2>
        {runs.kind === "loading" && <LoadingRows label="Loading runs" />}
        {runs.kind === "error" && <ErrorState error={runs.error} />}
        {runs.kind === "ok" && runs.data.length === 0 && (
          <EmptyState title="No runs yet">Start one from Accounts after a preflight.</EmptyState>
        )}
        {runs.kind === "ok" && runs.data.length > 0 && (
          <div className="overflow-x-auto rounded-md border border-border bg-surface">
            <table className="w-full text-left text-sm">
              <caption className="sr-only">Analysis runs, newest first</caption>
              <thead className="border-b border-border bg-surface-muted text-xs text-muted">
                <tr>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Run
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Account
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Status
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Coverage
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Requested
                  </th>
                </tr>
              </thead>
              <tbody>
                {runs.data.map((r) => (
                  <tr key={r.id} className="border-b border-border last:border-0">
                    <td className="px-3 py-2">
                      <Link to={`/runs/${r.id}`} className="underline">
                        #{r.number}
                      </Link>
                    </td>
                    <td className="px-3 py-2">
                      {r.account_label}{" "}
                      <span className="font-mono text-xs text-muted">
                        {String(r.scope.aws_account_id ?? "")}
                      </span>
                    </td>
                    <td className="px-3 py-2">
                      <RunStatusBadge status={r.status} />
                    </td>
                    <td className="px-3 py-2 text-xs">
                      {r.coverage
                        ? `${r.coverage.by_outcome.ok ?? 0} of ${r.coverage.calls} calls answered`
                        : "Not collected yet"}
                    </td>
                    <td className="px-3 py-2 text-xs">{formatTimestamp(r.requested_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}

const OUTCOME_LABEL: Record<string, string> = {
  ok: "Answered",
  denied: "Denied",
  throttled: "Throttled",
  truncated: "Truncated",
  error: "Error",
};

function RunView({ workspace, runId }: { workspace: Workspace; runId: string }) {
  const [run] = useResource<RunDetail>(`/api/workspaces/${workspace.id}/runs/${runId}`);
  if (run.kind === "loading") return <LoadingRows label="Loading run" />;
  if (run.kind === "error") return <ErrorState error={run.error} />;
  const r = run.data;
  const gaps = r.calls.filter((c) => c.outcome !== "ok");
  return (
    <>
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">
          Run #{r.number}: {r.account_label}
        </h1>
        <RunStatusBadge status={r.status} />
        {Boolean(r.scope.synthetic) && <SyntheticBadge />}
      </div>
      {r.status === "partial" && (
        <Alert tone="warning" className="mt-4">
          Some calls did not answer. Anything that depends on them is unknown, not passed.
        </Alert>
      )}
      {r.status === "failed" && (
        <Alert tone="danger" className="mt-4">
          The run failed ({r.failure_reason ?? "unknown reason"}). Nothing from it is reported.
        </Alert>
      )}
      <section
        aria-labelledby="scope-heading"
        className="mt-6 rounded-md border border-border bg-surface p-4"
      >
        <h2 id="scope-heading" className="text-base font-semibold">
          Scope
        </h2>
        <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
          <dt className="text-muted">Account</dt>
          <dd className="font-mono text-xs">
            {r.scope.alias ? `${String(r.scope.alias)} / ` : ""}
            {String(r.scope.aws_account_id ?? "")}
          </dd>
          <dt className="text-muted">Role</dt>
          <dd className="font-mono text-xs break-all">{String(r.scope.role_arn ?? "")}</dd>
          <dt className="text-muted">Regions</dt>
          <dd className="text-xs">{(r.scope.regions as string[] | undefined)?.join(", ")}</dd>
          <dt className="text-muted">Mode</dt>
          <dd className="text-xs">
            {r.mode === "fixture" ? "Fixture (synthetic, offline)" : r.mode}
          </dd>
          <dt className="text-muted">Requested</dt>
          <dd className="text-xs">{formatTimestamp(r.requested_at)}</dd>
          <dt className="text-muted">Collected</dt>
          <dd className="text-xs">
            {r.collected_at ? formatTimestamp(r.collected_at) : "not yet"}
          </dd>
          <dt className="text-muted">Finished</dt>
          <dd className="text-xs">{r.finished_at ? formatTimestamp(r.finished_at) : "not yet"}</dd>
          <dt className="text-muted">Collector</dt>
          <dd className="text-xs">{r.collector_version ?? "not yet"}</dd>
        </dl>
      </section>
      {r.coverage && (
        <section aria-labelledby="coverage-heading" className="mt-6">
          <h2 id="coverage-heading" className="text-base font-semibold">
            Coverage
          </h2>
          <p className="mt-1 text-sm">
            {r.coverage.by_outcome.ok ?? 0} of {r.coverage.calls} calls answered.
          </p>
          <ul className="mt-2 flex flex-wrap gap-2">
            {Object.entries(r.coverage.by_outcome).map(([outcome, n]) => (
              <li key={outcome}>
                <StatusBadge
                  tone={outcome === "ok" ? "success" : "warning"}
                  label={`${OUTCOME_LABEL[outcome] ?? outcome}: ${n}`}
                />
              </li>
            ))}
          </ul>
          {gaps.length > 0 && (
            <div className="mt-3 overflow-x-auto rounded-md border border-border bg-surface">
              <table className="w-full text-left text-sm">
                <caption className="px-3 py-2 text-left text-sm font-medium">
                  Collection errors (codes only; messages are never kept)
                </caption>
                <thead className="border-b border-border bg-surface-muted text-xs text-muted">
                  <tr>
                    <th scope="col" className="px-3 py-2 font-medium">
                      Operation
                    </th>
                    <th scope="col" className="px-3 py-2 font-medium">
                      Target
                    </th>
                    <th scope="col" className="px-3 py-2 font-medium">
                      Outcome
                    </th>
                    <th scope="col" className="px-3 py-2 font-medium">
                      Code
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {gaps.map((c) => (
                    <tr key={c.position} className="border-b border-border last:border-0">
                      <td className="px-3 py-2 font-mono text-xs">{c.operation}</td>
                      <td className="px-3 py-2 font-mono text-xs break-all">
                        {c.target ?? "account"}
                      </td>
                      <td className="px-3 py-2">{OUTCOME_LABEL[c.outcome]}</td>
                      <td className="px-3 py-2 font-mono text-xs">{c.error_code}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <details className="mt-3 text-sm">
            <summary className="cursor-pointer underline">All {r.calls.length} calls</summary>
            <ul className="mt-2 space-y-0.5 font-mono text-xs">
              {r.calls.map((c) => (
                <li key={c.position}>
                  {c.operation} {c.target ?? ""}: {OUTCOME_LABEL[c.outcome]}
                  {c.absent ? " (not configured)" : ""}
                  {c.items ? `, ${c.items} items` : ""}
                </li>
              ))}
            </ul>
          </details>
        </section>
      )}
      {r.inventory_counts && (
        <section aria-labelledby="inventory-heading" className="mt-6">
          <h2 id="inventory-heading" className="text-base font-semibold">
            Inventory
          </h2>
          <ul className="mt-2 flex flex-wrap gap-2 text-sm">
            {Object.entries(r.inventory_counts).map(([kind, n]) => (
              <li key={kind}>
                <Link
                  to={`/inventory?run=${r.id}&kind=${kind}`}
                  className="rounded-sm border border-border bg-surface px-2 py-1 hover:bg-surface-muted"
                >
                  {kind.replace("_", " ")}: {n}
                </Link>
              </li>
            ))}
          </ul>
        </section>
      )}
      {r.rule_pack_version && (
        <section aria-labelledby="findings-heading" className="mt-6">
          <h2 id="findings-heading" className="text-base font-semibold">
            Findings
          </h2>
          <p className="mt-1 text-sm text-muted">
            Analysed with rule pack {r.rule_pack_version}.{" "}
            {Object.keys(r.findings_by_severity ?? {}).length === 0
              ? "No findings."
              : Object.entries(r.findings_by_severity ?? {})
                  .map(([severity, n]) => `${n} ${severity}`)
                  .join(", ") + "."}
          </p>
          <Link to={`/findings?run=${r.id}`} className="mt-2 inline-block text-sm underline">
            View findings of run #{r.number}
          </Link>
        </section>
      )}
      {r.path_search && (
        <section aria-labelledby="paths-heading" className="mt-6">
          <h2 id="paths-heading" className="text-base font-semibold">
            Attack paths
          </h2>
          <p className="mt-1 text-sm text-muted">
            {r.path_search.paths} path{r.path_search.paths === 1 ? "" : "s"} found
            {r.path_search.stopped_by ? " (search stopped at a limit; more may exist)" : ""}.
          </p>
          <Link to={`/attack-paths?run=${r.id}`} className="mt-2 inline-block text-sm underline">
            View attack paths of run #{r.number}
          </Link>
        </section>
      )}
    </>
  );
}
