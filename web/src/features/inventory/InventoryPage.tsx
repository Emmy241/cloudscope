import { useId, useState } from "react";
import { useSearchParams } from "react-router";
import {
  formatTimestamp,
  type InventoryItem,
  type InventoryPage as Page,
  type Run,
  type Workspace,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { RunStatusBadge } from "../runs/RunStatus";
import { NoWorkspace } from "../settings/SettingsPage";
import { useWorkspace } from "../workspaces/WorkspaceProvider";

const KINDS = [
  "user",
  "group",
  "role",
  "managed_policy",
  "inline_policy",
  "access_key",
  "password_policy",
  "bucket",
  "account_bpa",
  "trail",
] as const;

export function InventoryPage() {
  const { workspaces, current } = useWorkspace();
  if (workspaces.kind === "loading") return <LoadingRows label="Loading workspace" />;
  if (workspaces.kind === "error") return <ErrorState error={workspaces.error} />;
  if (!current) return <NoWorkspace />;
  return <InventoryForWorkspace key={current.id} workspace={current} />;
}

function InventoryForWorkspace({ workspace }: { workspace: Workspace }) {
  const runId = useId();
  const kindId = useId();
  const searchId = useId();
  const [params, setParams] = useSearchParams();
  const [runs] = useResource<Run[]>(`/api/workspaces/${workspace.id}/runs`);
  const collected = runs.kind === "ok" ? runs.data.filter((r) => r.inventory_counts !== null) : [];
  const selectedRun = params.get("run") ?? collected[0]?.id ?? "";
  const kind = params.get("kind") ?? "";
  const q = params.get("q") ?? "";

  function update(key: string, value: string) {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    if (key === "run") next.delete("kind");
    setParams(next);
  }

  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Inventory</h1>
      <p className="mt-1 text-sm text-muted">
        Identities, policies and resource settings as collected by one run. Everything here is
        observed data; nothing is inferred yet.
      </p>
      {runs.kind === "loading" && <LoadingRows label="Loading runs" />}
      {runs.kind === "error" && <ErrorState error={runs.error} />}
      {runs.kind === "ok" && collected.length === 0 && (
        <EmptyState title="No collected runs yet">Run an analysis from Accounts first.</EmptyState>
      )}
      {collected.length > 0 && (
        <>
          <div className="mt-4 flex flex-wrap items-end gap-3">
            <div>
              <label htmlFor={runId} className="block text-sm font-medium">
                Run
              </label>
              <select
                id={runId}
                value={selectedRun}
                onChange={(e) => update("run", e.target.value)}
                className="mt-1 rounded-sm border border-border bg-surface px-2 py-1 text-sm"
              >
                {collected.map((r) => (
                  <option key={r.id} value={r.id}>
                    #{r.number} {r.account_label} ({r.status}),{" "}
                    {r.collected_at ? formatTimestamp(r.collected_at) : ""}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor={kindId} className="block text-sm font-medium">
                Kind
              </label>
              <select
                id={kindId}
                value={kind}
                onChange={(e) => update("kind", e.target.value)}
                className="mt-1 rounded-sm border border-border bg-surface px-2 py-1 text-sm"
              >
                <option value="">All kinds</option>
                {KINDS.map((k) => (
                  <option key={k} value={k}>
                    {k.replace("_", " ")}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor={searchId} className="block text-sm font-medium">
                Search name or ARN
              </label>
              <input
                id={searchId}
                type="search"
                defaultValue={q}
                maxLength={100}
                onKeyDown={(e) => {
                  if (e.key === "Enter") update("q", e.currentTarget.value);
                }}
                className="mt-1 rounded-sm border border-border bg-surface px-2 py-1 text-sm"
              />
            </div>
            {(() => {
              const run = collected.find((r) => r.id === selectedRun);
              return run ? <RunStatusBadge status={run.status} /> : null;
            })()}
          </div>
          {selectedRun && <Items workspace={workspace} runId={selectedRun} kind={kind} q={q} />}
        </>
      )}
    </>
  );
}

function Items({
  workspace,
  runId,
  kind,
  q,
}: {
  workspace: Workspace;
  runId: string;
  kind: string;
  q: string;
}) {
  const query = new URLSearchParams();
  if (kind) query.set("kind", kind);
  if (q) query.set("q", q);
  const qs = query.toString();
  const [page] = useResource<Page>(
    `/api/workspaces/${workspace.id}/runs/${runId}/inventory${qs ? `?${qs}` : ""}`,
  );
  const [selected, setSelected] = useState<InventoryItem | null>(null);
  if (page.kind === "loading") return <LoadingRows label="Loading inventory" />;
  if (page.kind === "error") return <ErrorState error={page.error} />;
  if (page.data.items.length === 0) {
    return (
      <EmptyState title="Nothing matches">Clear the search or choose another kind.</EmptyState>
    );
  }
  return (
    <div className="mt-4 grid gap-4 lg:grid-cols-[1fr_1fr]">
      <div className="overflow-x-auto rounded-md border border-border bg-surface">
        <table className="w-full text-left text-sm">
          <caption className="sr-only">
            {page.data.total} inventory items{kind ? ` of kind ${kind}` : ""}
          </caption>
          <thead className="border-b border-border bg-surface-muted text-xs text-muted">
            <tr>
              <th scope="col" className="px-3 py-2 font-medium">
                Kind
              </th>
              <th scope="col" className="px-3 py-2 font-medium">
                Name
              </th>
            </tr>
          </thead>
          <tbody>
            {page.data.items.map((item) => (
              <tr key={item.id} className="border-b border-border last:border-0">
                <td className="px-3 py-2 text-xs text-muted">{item.kind.replace("_", " ")}</td>
                <td className="px-3 py-2">
                  <button
                    type="button"
                    className="text-left underline"
                    aria-pressed={selected?.id === item.id}
                    onClick={() => setSelected(item)}
                  >
                    {item.name}
                  </button>
                  {item.arn && (
                    <div className="font-mono text-xs break-all text-muted">{item.arn}</div>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <p className="px-3 py-2 text-xs text-muted">
          {page.data.items.length} of {page.data.total} shown
        </p>
      </div>
      {selected ? (
        <ItemDetail item={selected} />
      ) : (
        <p className="text-sm text-muted">Choose an item to see its collected details.</p>
      )}
    </div>
  );
}

function ItemDetail({ item }: { item: InventoryItem }) {
  const { gaps, document, trust_policy, policy, ...rest } = item.attributes as Record<
    string,
    unknown
  >;
  return (
    <section
      aria-label={`Details of ${item.name}`}
      className="rounded-md border border-border bg-surface p-4"
    >
      <h2 className="font-semibold">{item.name}</h2>
      <p className="text-xs text-muted">Observed · {item.kind.replace("_", " ")}</p>
      {Array.isArray(gaps) && gaps.length > 0 && (
        <p className="mt-2 text-sm text-warning">
          Not collected: {gaps.join(", ")}. Related settings are unknown, not absent.
        </p>
      )}
      <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-sm">
        {Object.entries(rest).map(([key, value]) => (
          <div key={key} className="contents">
            <dt className="text-muted">{key.replaceAll("_", " ")}</dt>
            <dd className="font-mono text-xs break-all">
              {value === null
                ? "unknown"
                : typeof value === "object"
                  ? JSON.stringify(value)
                  : String(value)}
            </dd>
          </div>
        ))}
      </dl>
      {[
        ["Policy document", document],
        ["Trust policy", trust_policy],
        ["Bucket policy", policy],
      ].map(([title, doc]) =>
        doc ? (
          <div key={String(title)} className="mt-3">
            <h3 className="text-sm font-medium">{String(title)}</h3>
            <pre className="mt-1 max-h-80 overflow-auto rounded-sm border border-border bg-surface-muted p-2 font-mono text-xs">
              {JSON.stringify(doc, null, 2)}
            </pre>
          </div>
        ) : null,
      )}
    </section>
  );
}
