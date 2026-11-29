import { useId } from "react";
import { Link, useSearchParams } from "react-router";
import {
  formatTimestamp,
  type Comparison,
  type ComparedFinding,
  type Run,
  type Workspace,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { NoWorkspace } from "../settings/SettingsPage";
import { useWorkspace } from "../workspaces/WorkspaceProvider";

const selectClass = "mt-1 rounded-sm border border-border bg-surface px-2 py-1 text-sm";

const FINDING_STATUS: [keyof Comparison["findings"], string, string][] = [
  ["new", "New", "In this run only."],
  ["persisting", "Persisting", "In both runs."],
  ["resolved", "Resolved", "Assessed again in this run and no longer found."],
  [
    "not_reassessed",
    "Not re-assessed",
    "Coverage was missing in this run, so these are unknown, not resolved.",
  ],
];

function shortLabel(r: Run) {
  return `run #${r.number} of ${r.account_label}`;
}

function runLabel(r: Run) {
  return `#${r.number} ${r.account_label} (${r.status})${r.collected_at ? `, ${formatTimestamp(r.collected_at)}` : ""}`;
}

export function ReportsPage() {
  const { workspaces, current } = useWorkspace();
  if (workspaces.kind === "loading") return <LoadingRows label="Loading workspace" />;
  if (workspaces.kind === "error") return <ErrorState error={workspaces.error} />;
  if (!current) return <NoWorkspace />;
  return <ReportsForWorkspace key={current.id} workspace={current} />;
}

function ReportsForWorkspace({ workspace }: { workspace: Workspace }) {
  const runId = useId();
  const baseId = useId();
  const [params, setParams] = useSearchParams();
  const [runs] = useResource<Run[]>(`/api/workspaces/${workspace.id}/runs`);
  const analysed = runs.kind === "ok" ? runs.data.filter((r) => r.rule_pack_version) : [];
  const selected = analysed.find((r) => r.id === params.get("run")) ?? analysed[0];
  const sameAccount = analysed.filter(
    (r) =>
      selected && r.id !== selected.id && r.scope.aws_account_id === selected.scope.aws_account_id,
  );
  const base = sameAccount.find((r) => r.id === params.get("base"));

  function update(key: string, value: string) {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    if (key === "run") next.delete("base");
    setParams(next);
  }

  const reportUrl = (format: "json" | "md" | "finding-exchange-v1") =>
    selected
      ? `/api/workspaces/${workspace.id}/runs/${selected.id}/report?format=${format}${base ? `&compare_to=${base.id}` : ""}`
      : "";

  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Reports</h1>
      <p className="mt-1 text-sm text-muted">
        Reports are built only from stored results. Each one states its scope, collection time, rule
        pack, coverage and limitations. Compare two runs of the same AWS account to see what
        changed.
      </p>
      {runs.kind === "loading" && <LoadingRows label="Loading runs" />}
      {runs.kind === "error" && <ErrorState error={runs.error} />}
      {runs.kind === "ok" && analysed.length === 0 && (
        <EmptyState title="No analysed runs yet">Run an analysis from Accounts first.</EmptyState>
      )}
      {selected && (
        <>
          <div className="mt-4 flex flex-wrap items-end gap-3">
            <div>
              <label htmlFor={runId} className="block text-sm font-medium">
                Run
              </label>
              <select
                id={runId}
                value={selected.id}
                onChange={(e) => update("run", e.target.value)}
                className={selectClass}
              >
                {analysed.map((r) => (
                  <option key={r.id} value={r.id}>
                    {runLabel(r)}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor={baseId} className="block text-sm font-medium">
                Compare with (same AWS account)
              </label>
              <select
                id={baseId}
                value={base?.id ?? ""}
                onChange={(e) => update("base", e.target.value)}
                className={selectClass}
                disabled={sameAccount.length === 0}
              >
                <option value="">No comparison</option>
                {sameAccount.map((r) => (
                  <option key={r.id} value={r.id}>
                    {runLabel(r)}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <section aria-labelledby="download-heading" className="mt-4">
            <h2 id="download-heading" className="text-base font-semibold">
              Download
            </h2>
            <p className="text-sm text-muted">
              {shortLabel(selected)}
              {base ? ` compared with ${shortLabel(base)}` : ""}.{" "}
              {selected.scope.synthetic ? "Synthetic data, labelled as such in the report." : ""}
            </p>
            <div className="mt-2 flex flex-wrap gap-3">
              <a
                href={reportUrl("json")}
                download
                className="rounded-sm border border-border bg-surface px-3 py-1.5 text-sm font-medium underline"
              >
                Download report.json
              </a>
              <a
                href={reportUrl("md")}
                download
                className="rounded-sm border border-border bg-surface px-3 py-1.5 text-sm font-medium underline"
              >
                Download report.md
              </a>
              <a
                href={reportUrl("finding-exchange-v1")}
                download
                className="rounded-sm border border-border bg-surface px-3 py-1.5 text-sm font-medium underline"
              >
                Download findings (finding-exchange v1)
              </a>
            </div>
          </section>
          {base && (
            <ComparisonView
              key={`${base.id}-${selected.id}`}
              workspace={workspace}
              runId={selected.id}
              baseId={base.id}
              title={`${shortLabel(selected)} compared with ${shortLabel(base)}`}
            />
          )}
        </>
      )}
    </>
  );
}

function ComparisonView({
  workspace,
  runId,
  baseId,
  title,
}: {
  workspace: Workspace;
  runId: string;
  baseId: string;
  title: string;
}) {
  const [comparison] = useResource<Comparison>(
    `/api/workspaces/${workspace.id}/runs/${runId}/compare?base=${baseId}`,
  );
  if (comparison.kind === "loading") return <LoadingRows label="Comparing runs" />;
  if (comparison.kind === "error") return <ErrorState error={comparison.error} />;
  const c = comparison.data;
  return (
    <section aria-labelledby="comparison-heading" className="mt-6">
      <h2 id="comparison-heading" className="text-base font-semibold">
        {title.charAt(0).toUpperCase() + title.slice(1)}
      </h2>
      {c.warnings.length > 0 && (
        <ul aria-label="Comparison warnings" className="mt-2 space-y-1">
          {c.warnings.map((w) => (
            <li
              key={w}
              className="rounded-sm border border-warning/30 bg-warning/5 px-3 py-2 text-sm text-warning"
            >
              <span aria-hidden="true">! </span>
              {w}
            </li>
          ))}
        </ul>
      )}
      <dl className="mt-3 grid grid-cols-2 gap-3 sm:grid-cols-4">
        {FINDING_STATUS.map(([key, label]) => (
          <div key={key} className="rounded-md border border-border bg-surface p-3">
            <dt className="text-xs text-muted">{label} findings</dt>
            <dd className="text-xl font-semibold">
              <a href={`#cmp-${key}`} className="underline">
                {c.counts.findings[key] ?? 0}
              </a>
            </dd>
          </div>
        ))}
      </dl>
      {FINDING_STATUS.map(([key, label, help]) => (
        <FindingList
          key={key}
          id={`cmp-${key}`}
          title={label}
          help={help}
          items={c.findings[key]}
        />
      ))}
      <section aria-labelledby="cmp-paths" className="mt-4">
        <h3 id="cmp-paths" className="text-sm font-semibold">
          Attack paths: {c.counts.paths.new ?? 0} new · {c.counts.paths.resolved ?? 0} resolved ·{" "}
          {c.counts.paths.persisting ?? 0} persisting
        </h3>
        <ul className="mt-1 space-y-1 text-sm">
          {c.paths.new.map((p) => (
            <li key={p.fingerprint}>New: {p.summary}</li>
          ))}
          {c.paths.resolved.map((p) => (
            <li key={p.fingerprint}>Resolved: {p.summary}</li>
          ))}
        </ul>
      </section>
      <section aria-labelledby="cmp-inventory" className="mt-4">
        <h3 id="cmp-inventory" className="text-sm font-semibold">
          Inventory changes
        </h3>
        <ul className="mt-1 space-y-1 text-sm">
          {Object.entries(c.inventory).flatMap(([change, items]) =>
            items.map((item) => (
              <li key={`${change}-${item.kind}-${item.key}`}>
                {change.replaceAll("_", " ")}: {item.kind.replace("_", " ")} {item.name}
                {item.fields ? ` (${item.fields.join(", ")})` : ""}
              </li>
            )),
          )}
          {Object.values(c.counts.inventory).every((n) => n === 0) && <li>No changes.</li>}
        </ul>
      </section>
      <p className="mt-4 text-sm">
        <Link to={`/findings?run=${runId}`} className="underline">
          Findings of the current run
        </Link>{" "}
        ·{" "}
        <Link to={`/attack-paths?run=${runId}`} className="underline">
          Attack paths of the current run
        </Link>
      </p>
    </section>
  );
}

function FindingList({
  id,
  title,
  help,
  items,
}: {
  id: string;
  title: string;
  help: string;
  items: ComparedFinding[];
}) {
  if (items.length === 0) return null;
  return (
    <section aria-labelledby={id} className="mt-4">
      <h3 id={id} className="text-sm font-semibold">
        {title} ({items.length})
      </h3>
      <p className="text-xs text-muted">{help}</p>
      <ul className="mt-1 space-y-1 text-sm">
        {items.map((f) => (
          <li
            key={`${f.rule_id}-${f.fingerprint ?? f.subject}`}
            className="rounded-sm border border-border bg-surface px-3 py-2"
          >
            <span className="font-mono text-xs">{f.rule_id}</span> · {f.title ?? f.subject}
            {f.why && <div className="text-xs text-muted">{f.why}</div>}
          </li>
        ))}
      </ul>
    </section>
  );
}
