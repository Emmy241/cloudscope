import { useEffect, useState } from "react";
import { ApiError, apiGet, formatTimestamp, type Readiness } from "../../api/client";
import { StatusBadge } from "../../components/StatusBadge";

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
        Platform status. Cloud accounts, inventory, findings and attack paths become available in
        later milestones. CloudScope only reads: it has no operation that changes a cloud account.
      </p>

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
