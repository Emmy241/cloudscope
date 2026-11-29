import { useId } from "react";
import { Link, useParams, useSearchParams } from "react-router";
import {
  formatTimestamp,
  type Finding,
  type FindingsPage as Page,
  type Run,
  type RuleResults,
  type Workspace,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { ConfidenceLabel, SeverityBadge } from "../../components/SeverityBadge";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { RunStatusBadge } from "../runs/RunStatus";
import { NoWorkspace } from "../settings/SettingsPage";
import { useWorkspace } from "../workspaces/WorkspaceProvider";

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
const CONFIDENCES = ["high", "medium", "low"] as const;
const SORTS = [
  ["severity", "Severity"],
  ["rule", "Rule"],
  ["confidence", "Confidence"],
  ["principal", "Principal"],
] as const;

const selectClass = "mt-1 rounded-sm border border-border bg-surface px-2 py-1 text-sm";

export function FindingsPage() {
  const { workspaces, current } = useWorkspace();
  if (workspaces.kind === "loading") return <LoadingRows label="Loading workspace" />;
  if (workspaces.kind === "error") return <ErrorState error={workspaces.error} />;
  if (!current) return <NoWorkspace />;
  return <FindingsForWorkspace key={current.id} workspace={current} />;
}

function FindingsForWorkspace({ workspace }: { workspace: Workspace }) {
  const ids = {
    run: useId(),
    severity: useId(),
    confidence: useId(),
    rule: useId(),
    sort: useId(),
  };
  const principalId = useId();
  const [params, setParams] = useSearchParams();
  const [runs] = useResource<Run[]>(`/api/workspaces/${workspace.id}/runs`);
  const analysed = runs.kind === "ok" ? runs.data.filter((r) => r.rule_pack_version) : [];
  const runId = params.get("run") ?? analysed[0]?.id ?? "";
  const run = analysed.find((r) => r.id === runId);

  function update(key: string, value: string) {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setParams(next);
  }

  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Findings</h1>
      <p className="mt-1 text-sm text-muted">
        What the rule pack found in one run. Each finding separates what was observed from what
        CloudScope infers, and states its assumptions.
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
              <label htmlFor={ids.run} className="block text-sm font-medium">
                Run
              </label>
              <select
                id={ids.run}
                value={runId}
                onChange={(e) => update("run", e.target.value)}
                className={selectClass}
              >
                {analysed.map((r) => (
                  <option key={r.id} value={r.id}>
                    #{r.number} {r.account_label} ({r.status})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor={ids.severity} className="block text-sm font-medium">
                Severity
              </label>
              <select
                id={ids.severity}
                value={params.get("severity") ?? ""}
                onChange={(e) => update("severity", e.target.value)}
                className={selectClass}
              >
                <option value="">All severities</option>
                {SEVERITIES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor={ids.confidence} className="block text-sm font-medium">
                Confidence
              </label>
              <select
                id={ids.confidence}
                value={params.get("confidence") ?? ""}
                onChange={(e) => update("confidence", e.target.value)}
                className={selectClass}
              >
                <option value="">Any confidence</option>
                {CONFIDENCES.map((c) => (
                  <option key={c} value={c}>
                    {c}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor={ids.rule} className="block text-sm font-medium">
                Rule ID
              </label>
              <input
                id={ids.rule}
                defaultValue={params.get("rule_id") ?? ""}
                placeholder="CS-IAM-001"
                maxLength={16}
                onKeyDown={(e) => {
                  if (e.key === "Enter") update("rule_id", e.currentTarget.value.trim());
                }}
                className={`${selectClass} w-32`}
              />
            </div>
            <div>
              <label htmlFor={principalId} className="block text-sm font-medium">
                Principal contains
              </label>
              <input
                id={principalId}
                type="search"
                defaultValue={params.get("principal") ?? ""}
                maxLength={200}
                onKeyDown={(e) => {
                  if (e.key === "Enter") update("principal", e.currentTarget.value.trim());
                }}
                className={selectClass}
              />
            </div>
            <div>
              <label htmlFor={ids.sort} className="block text-sm font-medium">
                Sort by
              </label>
              <select
                id={ids.sort}
                value={params.get("sort") ?? "severity"}
                onChange={(e) => update("sort", e.target.value)}
                className={selectClass}
              >
                {SORTS.map(([value, text]) => (
                  <option key={value} value={value}>
                    {text}
                  </option>
                ))}
              </select>
            </div>
            {run && <RunStatusBadge status={run.status} />}
          </div>
          {run && <FindingsTable workspace={workspace} run={run} params={params} />}
          {run && <NotAssessed workspace={workspace} runId={run.id} />}
        </>
      )}
    </>
  );
}

function FindingsTable({
  workspace,
  run,
  params,
}: {
  workspace: Workspace;
  run: Run;
  params: URLSearchParams;
}) {
  const query = new URLSearchParams();
  for (const key of ["severity", "confidence", "rule_id", "principal", "sort"]) {
    const value = params.get(key);
    if (value) query.set(key, value);
  }
  const qs = query.toString();
  const [page] = useResource<Page>(
    `/api/workspaces/${workspace.id}/runs/${run.id}/findings${qs ? `?${qs}` : ""}`,
  );
  if (page.kind === "loading") return <LoadingRows label="Loading findings" />;
  if (page.kind === "error") return <ErrorState error={page.error} />;
  return (
    <>
      <p className="mt-4 text-xs text-muted">
        Rule pack {page.data.rule_pack_version} ·{" "}
        <span className="font-mono" title={page.data.rule_pack_hash ?? ""}>
          {page.data.rule_pack_hash?.slice(0, 12)}
        </span>{" "}
        · {page.data.total} finding{page.data.total === 1 ? "" : "s"}
        {run.status === "partial" && " · coverage was partial: see “Not assessed” below"}
      </p>
      {page.data.items.length === 0 ? (
        <EmptyState title="No findings match">
          No rule produced a finding for these filters. Results that could not be assessed are
          listed separately and are never counted as passed.
        </EmptyState>
      ) : (
        <div className="mt-2 overflow-x-auto rounded-md border border-border bg-surface">
          <table className="w-full text-left text-sm">
            <caption className="sr-only">{page.data.total} findings</caption>
            <thead className="border-b border-border bg-surface-muted text-xs text-muted">
              <tr>
                <th scope="col" className="px-3 py-2 font-medium">
                  Severity
                </th>
                <th scope="col" className="px-3 py-2 font-medium">
                  Finding
                </th>
                <th scope="col" className="px-3 py-2 font-medium">
                  Rule
                </th>
                <th scope="col" className="px-3 py-2 font-medium">
                  Confidence
                </th>
              </tr>
            </thead>
            <tbody>
              {page.data.items.map((f) => (
                <tr key={f.id} className="border-b border-border last:border-0 align-top">
                  <td className="px-3 py-2">
                    <SeverityBadge severity={f.severity} />
                  </td>
                  <td className="px-3 py-2">
                    <Link to={`/runs/${run.id}/findings/${f.id}`} className="underline">
                      {f.title}
                    </Link>
                    {(f.principal_arn ?? f.resource_arn) && (
                      <div className="font-mono text-xs break-all text-muted">
                        {f.principal_arn ?? f.resource_arn}
                      </div>
                    )}
                  </td>
                  <td className="px-3 py-2 font-mono text-xs">
                    {f.rule_id} v{f.rule_version}
                  </td>
                  <td className="px-3 py-2">
                    <ConfidenceLabel confidence={f.confidence} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

function NotAssessed({ workspace, runId }: { workspace: Workspace; runId: string }) {
  const [results] = useResource<RuleResults>(
    `/api/workspaces/${workspace.id}/runs/${runId}/rule-results?outcome=not_assessed`,
  );
  const [errors] = useResource<RuleResults>(
    `/api/workspaces/${workspace.id}/runs/${runId}/rule-results?outcome=error`,
  );
  if (results.kind !== "ok" || errors.kind !== "ok") return null;
  const rows = [...results.data.items, ...errors.data.items];
  if (rows.length === 0) return null;
  return (
    <section aria-labelledby="not-assessed" className="mt-6">
      <h2 id="not-assessed" className="text-base font-semibold">
        Not assessed ({rows.length})
      </h2>
      <p className="text-sm text-muted">
        A required input was not collected, so these checks have no answer. They are not passes.
      </p>
      <ul className="mt-2 space-y-1 text-sm">
        {rows.map((r) => (
          <li
            key={`${r.rule_id}-${r.subject_key}`}
            className="rounded-sm border border-warning/30 bg-warning/5 px-3 py-2"
          >
            <span className="font-mono text-xs">{r.rule_id}</span> ·{" "}
            <span className="font-medium">{r.outcome === "error" ? "Error" : "Not assessed"}</span>{" "}
            · <span className="break-all">{r.subject_key}</span>
            <div className="text-xs text-muted">{r.reason}</div>
          </li>
        ))}
      </ul>
    </section>
  );
}

export function FindingDetailPage() {
  const { current } = useWorkspace();
  const { runId = "", findingId = "" } = useParams();
  if (!current) return <NoWorkspace />;
  return <FindingDetail workspace={current} runId={runId} findingId={findingId} />;
}

function FindingDetail({
  workspace,
  runId,
  findingId,
}: {
  workspace: Workspace;
  runId: string;
  findingId: string;
}) {
  const [finding] = useResource<Finding>(
    `/api/workspaces/${workspace.id}/runs/${runId}/findings/${findingId}`,
  );
  if (finding.kind === "loading") return <LoadingRows label="Loading finding" />;
  if (finding.kind === "error") return <ErrorState error={finding.error} />;
  const f = finding.data;
  return (
    <article aria-labelledby="finding-title">
      <Link to={`/findings?run=${runId}`} className="text-sm underline">
        ← All findings of this run
      </Link>
      <div className="mt-3 flex flex-wrap items-center gap-3">
        <SeverityBadge severity={f.severity} />
        <ConfidenceLabel confidence={f.confidence} />
        <span className="font-mono text-xs text-muted">
          {f.rule_id} v{f.rule_version}
        </span>
      </div>
      <h1 id="finding-title" className="mt-2 text-2xl font-semibold tracking-tight">
        {f.title}
      </h1>
      <dl className="mt-3 grid gap-x-6 gap-y-1 text-sm sm:grid-cols-[10rem_1fr]">
        <dt className="text-muted">Principal</dt>
        <dd className="font-mono text-xs break-all">{f.principal_arn ?? "—"}</dd>
        <dt className="text-muted">Resource</dt>
        <dd className="font-mono text-xs break-all">{f.resource_arn ?? "—"}</dd>
        <dt className="text-muted">Collected</dt>
        <dd>{f.collected_at ? formatTimestamp(f.collected_at) : "unknown"}</dd>
      </dl>

      <Section id="what" title="What happened">
        <p>{f.facts.map((fact) => fact.text).join(" ")}</p>
      </Section>
      <Section id="why" title="Why it matters">
        <p>{f.rationale}</p>
      </Section>
      <Section id="evidence" title="Observed evidence">
        <ol className="space-y-2">
          {f.facts.map((fact, i) => (
            <li key={i} className="rounded-sm border border-border bg-surface p-3">
              <p className="text-xs font-medium text-success">Observed</p>
              <p>{fact.text}</p>
              <p className="mt-1 font-mono text-xs break-all text-muted">
                {fact.evidence.source_operation} · {fact.evidence.item}
                {fact.evidence.pointer ?? ""}
                {fact.evidence.collected_at
                  ? ` · ${formatTimestamp(fact.evidence.collected_at)}`
                  : ""}
              </p>
            </li>
          ))}
        </ol>
      </Section>
      {f.inferences.length > 0 && (
        <Section id="inference" title="Inference and assumptions">
          <ol className="space-y-2">
            {f.inferences.map((inference, i) => (
              <li key={i} className="rounded-sm border border-dashed border-border bg-surface p-3">
                <p className="text-xs font-medium text-info">Inferred</p>
                <p>{inference.text}</p>
                <ul className="mt-1 list-disc pl-5 text-xs text-muted">
                  {inference.assumptions.map((a) => (
                    <li key={a}>Assumes: {a}</li>
                  ))}
                </ul>
              </li>
            ))}
          </ol>
        </Section>
      )}
      <Section id="remediation" title="Remediation">
        <p>{f.remediation}</p>
        {f.example && (
          <>
            <p className="mt-2 text-xs text-muted">
              Example configuration (guidance only; CloudScope never changes your account):
            </p>
            <pre className="mt-1 max-h-80 overflow-auto rounded-sm border border-border bg-surface-muted p-2 font-mono text-xs">
              {JSON.stringify(f.example, null, 2)}
            </pre>
          </>
        )}
      </Section>
      <Section id="verification" title="Verification">
        <p>{f.verification}</p>
      </Section>
    </article>
  );
}

function Section({
  id,
  title,
  children,
}: {
  id: string;
  title: string;
  children: React.ReactNode;
}) {
  return (
    <section aria-labelledby={`finding-${id}`} className="mt-6 text-sm">
      <h2 id={`finding-${id}`} className="mb-2 text-base font-semibold">
        {title}
      </h2>
      {children}
    </section>
  );
}
