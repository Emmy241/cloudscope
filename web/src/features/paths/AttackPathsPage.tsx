import { lazy, Suspense, useId, useState } from "react";
import { useSearchParams } from "react-router";
import {
  formatTimestamp,
  type AttackPath,
  type AttackPathsPage as Page,
  type GraphEdge,
  type PathSearch,
  type Run,
  type Workspace,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { Button } from "../../components/Button";
import { ConfidenceLabel } from "../../components/SeverityBadge";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { RunStatusBadge } from "../runs/RunStatus";
import { NoWorkspace } from "../settings/SettingsPage";
import { useWorkspace } from "../workspaces/WorkspaceProvider";

const PathGraph = lazy(() => import("./PathGraph"));

export function AttackPathsPage() {
  const { workspaces, current } = useWorkspace();
  if (workspaces.kind === "loading") return <LoadingRows label="Loading workspace" />;
  if (workspaces.kind === "error") return <ErrorState error={workspaces.error} />;
  if (!current) return <NoWorkspace />;
  return <PathsForWorkspace key={current.id} workspace={current} />;
}

function PathsForWorkspace({ workspace }: { workspace: Workspace }) {
  const runSelectId = useId();
  const [params, setParams] = useSearchParams();
  const [runs] = useResource<Run[]>(`/api/workspaces/${workspace.id}/runs`);
  const analysed = runs.kind === "ok" ? runs.data.filter((r) => r.path_search) : [];
  const runId = params.get("run") ?? analysed[0]?.id ?? "";
  const run = analysed.find((r) => r.id === runId);

  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Attack Paths</h1>
      <p className="mt-1 text-sm text-muted">
        How an entry point (a user, an external account or anyone) could reach an administrator or a
        sensitive or public bucket. Every step says whether it was observed in collected data or
        inferred by a rule.
      </p>
      {runs.kind === "loading" && <LoadingRows label="Loading runs" />}
      {runs.kind === "error" && <ErrorState error={runs.error} />}
      {runs.kind === "ok" && analysed.length === 0 && (
        <EmptyState title="No analysed runs yet">Run an analysis from Accounts first.</EmptyState>
      )}
      {analysed.length > 0 && (
        <>
          <div className="mt-4 flex flex-wrap items-end gap-3">
            <div>
              <label htmlFor={runSelectId} className="block text-sm font-medium">
                Run
              </label>
              <select
                id={runSelectId}
                value={runId}
                onChange={(e) => setParams({ run: e.target.value })}
                className="mt-1 rounded-sm border border-border bg-surface px-2 py-1 text-sm"
              >
                {analysed.map((r) => (
                  <option key={r.id} value={r.id}>
                    #{r.number} {r.account_label} ({r.status})
                  </option>
                ))}
              </select>
            </div>
            {run && <RunStatusBadge status={run.status} />}
          </div>
          <Legend />
          {run && (
            <PathList
              key={run.id}
              workspace={workspace}
              run={run}
              selected={params.get("path")}
              onSelect={(id) => setParams({ run: run.id, path: id })}
            />
          )}
        </>
      )}
    </>
  );
}

/** The legend never relies on colour: line style, an icon and a text label. */
export function Legend() {
  return (
    <section aria-labelledby="legend-heading" className="mt-4 rounded-md border border-border p-3">
      <h2 id="legend-heading" className="text-sm font-semibold">
        Legend
      </h2>
      <ul className="mt-1 flex flex-wrap gap-x-6 gap-y-1 text-sm">
        <li className="flex items-center gap-2">
          <svg width="40" height="8" aria-hidden="true">
            <line x1="0" y1="4" x2="40" y2="4" stroke="currentColor" strokeWidth="2" />
          </svg>
          <span>
            <span aria-hidden="true">● </span>Observed: read from a collected document
          </span>
        </li>
        <li className="flex items-center gap-2">
          <svg width="40" height="8" aria-hidden="true">
            <line
              x1="0"
              y1="4"
              x2="40"
              y2="4"
              stroke="currentColor"
              strokeWidth="2"
              strokeDasharray="6 4"
            />
          </svg>
          <span>
            <span aria-hidden="true">◇ </span>Inferred: produced by a rule, with assumptions
          </span>
        </li>
      </ul>
    </section>
  );
}

function SearchNote({ search }: { search: PathSearch | null }) {
  if (!search) return null;
  return (
    <p className="mt-4 text-xs text-muted">
      {search.paths} path{search.paths === 1 ? "" : "s"} · searched {search.nodes} nodes and{" "}
      {search.edges} edges (bounds: depth {search.max_depth}, {search.max_paths} paths,{" "}
      {search.max_edges_visited.toLocaleString()} edges visited)
      {search.stopped_by && (
        <strong className="ml-1 text-warning">
          · Search stopped at the {search.stopped_by === "max_paths" ? "path" : "edge"} limit; more
          paths may exist.
        </strong>
      )}
    </p>
  );
}

function PathList({
  workspace,
  run,
  selected,
  onSelect,
}: {
  workspace: Workspace;
  run: Run;
  selected: string | null;
  onSelect: (id: string) => void;
}) {
  const [page] = useResource<Page>(`/api/workspaces/${workspace.id}/runs/${run.id}/attack-paths`);
  if (page.kind === "loading") return <LoadingRows label="Loading attack paths" />;
  if (page.kind === "error") return <ErrorState error={page.error} />;
  const items = page.data.items;
  const current = selected ?? items[0]?.id ?? null;
  return (
    <>
      <SearchNote search={page.data.search} />
      {items.length === 0 ? (
        <EmptyState title="No attack paths found">
          No entry point reaches an administrator or a sensitive or public bucket within the search
          bounds. Checks that could not be assessed are listed under Findings.
        </EmptyState>
      ) : (
        <div className="mt-2 overflow-x-auto rounded-md border border-border bg-surface">
          <table className="w-full text-left text-sm">
            <caption className="sr-only">{items.length} attack paths</caption>
            <thead className="border-b border-border bg-surface-muted text-xs text-muted">
              <tr>
                <th scope="col" className="px-3 py-2 font-medium">
                  Entry → Target
                </th>
                <th scope="col" className="px-3 py-2 font-medium">
                  Steps
                </th>
                <th scope="col" className="px-3 py-2 font-medium">
                  Confidence
                </th>
              </tr>
            </thead>
            <tbody>
              {items.map((p) => (
                <tr key={p.id} className="border-b border-border last:border-0 align-top">
                  <td className="px-3 py-2">
                    <button
                      type="button"
                      className="text-left underline"
                      aria-pressed={p.id === current}
                      onClick={() => onSelect(p.id)}
                    >
                      {p.entry.label} → {p.target.label}
                    </button>
                    <div className="text-xs text-muted">Entry: {p.entry_basis}</div>
                  </td>
                  <td className="px-3 py-2">{p.length}</td>
                  <td className="px-3 py-2">
                    <ConfidenceLabel confidence={p.confidence} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {current && (
        <PathDetail key={current} workspace={workspace} runId={run.id} pathId={current} />
      )}
    </>
  );
}

function PathDetail({
  workspace,
  runId,
  pathId,
}: {
  workspace: Workspace;
  runId: string;
  pathId: string;
}) {
  const [path] = useResource<AttackPath>(
    `/api/workspaces/${workspace.id}/runs/${runId}/attack-paths/${pathId}`,
  );
  const [showGraph, setShowGraph] = useState(false);
  if (path.kind === "loading") return <LoadingRows label="Loading path" />;
  if (path.kind === "error") return <ErrorState error={path.error} />;
  const p = path.data;
  const labels = Object.fromEntries(p.nodes.map((n) => [n.key, n.label]));
  return (
    <section aria-labelledby="path-heading" className="mt-6">
      <h2 id="path-heading" className="text-base font-semibold">
        {p.entry.label} → {p.target.label}
      </h2>
      <p className="text-sm text-muted">
        Entry point: {p.entry_basis}. Path confidence is the lowest of its steps:{" "}
        <ConfidenceLabel confidence={p.confidence} />.
      </p>
      <ol aria-label="Steps" className="mt-3 space-y-3">
        {p.steps.map((step) => (
          <Step
            key={step.index}
            index={step.index}
            text={step.text}
            edge={step.edge}
            labels={labels}
          />
        ))}
      </ol>
      <div className="mt-4">
        <Button
          variant="secondary"
          onClick={() => setShowGraph((v) => !v)}
          aria-expanded={showGraph}
        >
          {showGraph ? "Hide graph view" : "Show graph view"}
        </Button>
      </div>
      {showGraph && (
        <Suspense fallback={<LoadingRows label="Loading graph view" />}>
          <PathGraph path={p} />
        </Suspense>
      )}
    </section>
  );
}

function Step({
  index,
  text,
  edge,
  labels,
}: {
  index: number;
  text: string;
  edge: GraphEdge;
  labels: Record<string, string>;
}) {
  const observed = edge.provenance === "observed";
  return (
    <li
      className={`rounded-sm border bg-surface p-3 text-sm ${observed ? "border-solid border-border" : "border-dashed border-ink/40"}`}
    >
      <p className="font-mono text-xs break-all">
        {index}. {labels[edge.source] ?? edge.source} ── {edge.kind}
        {edge.label ? ` (${edge.label})` : ""} ──▶ {labels[edge.target] ?? edge.target}
      </p>
      <p className="mt-1 flex flex-wrap items-center gap-2">
        <span className={`text-xs font-semibold ${observed ? "text-success" : "text-info"}`}>
          <span aria-hidden="true">{observed ? "● " : "◇ "}</span>
          {observed ? "Observed" : `Inferred by ${edge.rule_id}`}
        </span>
        <ConfidenceLabel confidence={edge.confidence} />
      </p>
      <p className="mt-1">{text}</p>
      <details className="mt-2">
        <summary className="cursor-pointer text-xs underline">
          Evidence ({edge.evidence.length})
          {edge.assumptions.length > 0 && ` and assumptions (${edge.assumptions.length})`}
        </summary>
        <ul className="mt-1 space-y-1 font-mono text-xs break-all text-muted">
          {edge.evidence.map((ref, i) => (
            <li key={i}>
              {ref.source_operation} · {ref.item}
              {ref.pointer ?? ""}
              {ref.collected_at ? ` · ${formatTimestamp(ref.collected_at)}` : ""}
            </li>
          ))}
        </ul>
        {edge.assumptions.length > 0 && (
          <ul className="mt-1 list-disc pl-5 text-xs text-muted">
            {edge.assumptions.map((a) => (
              <li key={a}>Assumes: {a}</li>
            ))}
          </ul>
        )}
      </details>
    </li>
  );
}
