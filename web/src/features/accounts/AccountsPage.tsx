import { useId, useState, type ChangeEvent, type FormEvent } from "react";
import { Link } from "react-router";
import {
  api,
  ApiError,
  formatTimestamp,
  type CloudAccount,
  type FixtureBundle,
  type Preflight,
  type RemovalPreview,
  type Run,
  type Scenario,
  type Workspace,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { Alert } from "../../components/Alert";
import { Button } from "../../components/Button";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { StatusBadge } from "../../components/StatusBadge";
import { TextField } from "../../components/TextField";
import { RunStatusBadge, SyntheticBadge } from "../runs/RunStatus";
import { NoWorkspace } from "../settings/SettingsPage";
import { can, useWorkspace } from "../workspaces/WorkspaceProvider";

export function AccountsPage() {
  const { workspaces, current } = useWorkspace();
  if (workspaces.kind === "loading") return <LoadingRows label="Loading workspace" />;
  if (workspaces.kind === "error") return <ErrorState error={workspaces.error} />;
  if (!current) return <NoWorkspace />;
  return <AccountsForWorkspace key={current.id} workspace={current} />;
}

const HEALTH = {
  ready: { tone: "success", label: "Preflight valid" },
  preflight_required: { tone: "neutral", label: "Preflight needed" },
  preflight_failed: { tone: "danger", label: "Preflight failed" },
} as const;

function AccountsForWorkspace({ workspace }: { workspace: Workspace }) {
  const base = `/api/workspaces/${workspace.id}` as const;
  const [accounts, reload] = useResource<CloudAccount[]>(`${base}/accounts`);
  const canRun = can(workspace, "analysis.run");
  const canDelete = can(workspace, "data.delete");
  const [active, setActive] = useState<string | null>(null);

  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Accounts</h1>
      <p className="mt-1 text-sm text-muted">
        Cloud accounts this workspace analyses. CloudScope only reads: every account shows the
        identity it would act as before any collection starts.
      </p>
      <section aria-labelledby="accounts-heading" className="mt-6">
        <h2 id="accounts-heading" className="sr-only">
          Registered accounts
        </h2>
        {accounts.kind === "loading" && <LoadingRows label="Loading accounts" />}
        {accounts.kind === "error" && <ErrorState error={accounts.error} />}
        {accounts.kind === "ok" && accounts.data.length === 0 && (
          <EmptyState title="No accounts yet">
            {canRun
              ? "Register a synthetic scenario below to run a read-only analysis."
              : "An analyst or owner can register one."}
          </EmptyState>
        )}
        {accounts.kind === "ok" && accounts.data.length > 0 && (
          <ul className="space-y-3">
            {accounts.data.map((a) => (
              <li key={a.id} className="rounded-md border border-border bg-surface p-4">
                <AccountCard
                  account={a}
                  base={base}
                  canRun={canRun}
                  canDelete={canDelete}
                  open={active === a.id}
                  onToggle={() => setActive(active === a.id ? null : a.id)}
                  onChanged={reload}
                />
              </li>
            ))}
          </ul>
        )}
      </section>
      {canRun && <RegisterAccount base={base} onRegistered={reload} />}
    </>
  );
}

function AccountCard({
  account,
  base,
  canRun,
  canDelete,
  open,
  onToggle,
  onChanged,
}: {
  account: CloudAccount;
  base: `/api/${string}`;
  canRun: boolean;
  canDelete: boolean;
  open: boolean;
  onToggle: () => void;
  onChanged: () => void;
}) {
  const health = HEALTH[account.health];
  return (
    <>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="font-semibold">{account.label}</h3>
            {account.mode === "fixture" && <SyntheticBadge />}
          </div>
          <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-3 text-sm">
            <dt className="text-muted">Account</dt>
            <dd className="font-mono text-xs">
              {account.preflight?.alias ? `${account.preflight.alias} / ` : ""}
              {account.aws_account_id}
            </dd>
            <dt className="text-muted">Role</dt>
            <dd className="font-mono text-xs break-all">{account.role_arn ?? "none"}</dd>
            <dt className="text-muted">Regions</dt>
            <dd className="text-xs">{account.regions.join(", ")}</dd>
            <dt className="text-muted">Source</dt>
            <dd className="text-xs">
              {account.source === "upload" ? "Uploaded bundle" : account.source}
            </dd>
          </dl>
        </div>
        <div className="flex flex-col items-end gap-2">
          <StatusBadge tone={health.tone} label={health.label} />
          {account.latest_run && (
            <Link to={`/runs/${account.latest_run.id}`} className="text-sm underline">
              Run #{account.latest_run.number}
            </Link>
          )}
          {account.latest_run && <RunStatusBadge status={account.latest_run.status} />}
          <div className="flex gap-2">
            {canRun && (
              <Button variant="secondary" onClick={onToggle} aria-expanded={open}>
                {open ? "Close" : "Analyse…"}
              </Button>
            )}
            {canDelete && <DeleteAccount account={account} base={base} onDeleted={onChanged} />}
          </div>
        </div>
      </div>
      {open && <StartAnalysis account={account} base={base} onQueued={onChanged} />}
    </>
  );
}

/** Identity before collection: preflight shows who CloudScope would act as; the run starts
 * only after the account ID is typed (and the server checks both again). */
function StartAnalysis({
  account,
  base,
  onQueued,
}: {
  account: CloudAccount;
  base: `/api/${string}`;
  onQueued: () => void;
}) {
  const [check, setCheck] = useState<Preflight | null>(null);
  const [typed, setTyped] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [queued, setQueued] = useState<Run | null>(null);
  const [busy, setBusy] = useState(false);

  async function runPreflight() {
    setError(null);
    setBusy(true);
    try {
      setCheck(await api.post<Preflight>(`${base}/accounts/${account.id}/preflight`));
      setTyped("");
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "The preflight failed.");
    } finally {
      setBusy(false);
    }
  }

  async function start(event: FormEvent) {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const run = await api.post<Run>(`${base}/accounts/${account.id}/runs`, {
        confirm_account_id: typed,
      });
      setQueued(run);
      onQueued();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "The run could not be started.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-label={`Analyse ${account.label}`} className="mt-4 border-t border-border pt-4">
      {error && (
        <Alert tone="danger" className="mb-3">
          {error}
        </Alert>
      )}
      {queued ? (
        <p className="text-sm">
          Run #{queued.number} queued.{" "}
          <Link to={`/runs/${queued.id}`} className="underline">
            Follow its progress
          </Link>
          .
        </p>
      ) : !check ? (
        <div className="flex flex-wrap items-center gap-3">
          <p className="text-sm text-muted">
            Step 1: resolve the identity CloudScope will act as. Nothing is collected yet.
          </p>
          <Button onClick={() => void runPreflight()} disabled={busy}>
            Run preflight
          </Button>
        </div>
      ) : (
        <form onSubmit={(e) => void start(e)} aria-label="Start read-only analysis">
          <h4 className="text-sm font-semibold">Identity resolved by preflight</h4>
          <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-sm">
            <dt className="text-muted">Status</dt>
            <dd>
              <StatusBadge
                tone={check.status === "ok" ? "success" : "danger"}
                label={check.status === "ok" ? "Identity confirmed" : `Preflight ${check.status}`}
              />{" "}
              {check.synthetic && <SyntheticBadge />}
            </dd>
            <dt className="text-muted">Account ID</dt>
            <dd className="font-mono text-xs">{check.caller_account_id}</dd>
            <dt className="text-muted">Role ARN</dt>
            <dd className="font-mono text-xs break-all">{check.caller_arn}</dd>
            <dt className="text-muted">Regions</dt>
            <dd className="text-xs">{check.regions.join(", ")}</dd>
            <dt className="text-muted">Valid until</dt>
            <dd className="text-xs">{formatTimestamp(check.expires_at)}</dd>
          </dl>
          {check.status === "ok" && (
            <div className="mt-3 flex flex-wrap items-end gap-3">
              <TextField
                label={`Type ${check.caller_account_id ?? ""} to start a read-only analysis`}
                value={typed}
                onChange={setTyped}
                maxLength={32}
              />
              <Button type="submit" disabled={busy || typed.trim() !== check.caller_account_id}>
                Start analysis
              </Button>
            </div>
          )}
        </form>
      )}
    </section>
  );
}

function DeleteAccount({
  account,
  base,
  onDeleted,
}: {
  account: CloudAccount;
  base: `/api/${string}`;
  onDeleted: () => void;
}) {
  const [preview, setPreview] = useState<RemovalPreview | null>(null);
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const url = `${base}/accounts/${account.id}` as const;

  async function open() {
    setError(null);
    try {
      setPreview(await api.post<RemovalPreview>(`${url}/delete-preview`));
      setTyped("");
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Could not preview the deletion.");
    }
  }

  async function confirm() {
    if (!preview) return;
    setBusy(true);
    try {
      await api.delete(url, { confirm_token: preview.confirm_token, confirm: typed });
      setPreview(null);
      onDeleted();
    } catch (err) {
      setPreview(null);
      setError(err instanceof ApiError ? err.detail : "Could not delete the account.");
    } finally {
      setBusy(false);
    }
  }

  const impact = preview?.impact ?? {};
  return (
    <>
      <Button
        variant="secondary"
        onClick={() => void open()}
        aria-label={`Delete ${account.label}`}
      >
        Delete…
      </Button>
      {error && <span className="text-xs text-danger">{error}</span>}
      <ConfirmDialog
        open={preview !== null}
        title={`Delete ${account.label}?`}
        confirmLabel="Delete account and its data"
        busy={busy}
        confirmDisabled={!preview || typed.trim() !== preview.confirm_with}
        onCancel={() => setPreview(null)}
        onConfirm={() => void confirm()}
      >
        <p>This removes CloudScope&apos;s records only. Nothing changes in any cloud account.</p>
        <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
          {(
            [
              ["Analysis runs", "analysis_runs"],
              ["Snapshots", "snapshots"],
              ["Inventory items", "inventory_items"],
              ["Collection calls", "collection_calls"],
              ["Preflight checks", "preflight_checks"],
            ] as const
          ).map(([label, key]) => (
            <div key={key} className="contents">
              <dt>{label}</dt>
              <dd className="text-ink">{String(impact[key] ?? 0)}</dd>
            </div>
          ))}
        </dl>
        <p className="mt-3">The audit trail is kept, including this deletion.</p>
        {preview && (
          <div className="mt-3">
            <TextField
              label={`Type ${preview.confirm_with} to confirm`}
              value={typed}
              onChange={setTyped}
            />
          </div>
        )}
      </ConfirmDialog>
    </>
  );
}

function RegisterAccount({
  base,
  onRegistered,
}: {
  base: `/api/${string}`;
  onRegistered: () => void;
}) {
  const sourceId = useId();
  const fileId = useId();
  const [scenarios] = useResource<Scenario[]>(`${base}/scenarios`);
  const [bundles, reloadBundles] = useResource<FixtureBundle[]>(`${base}/fixture-bundles`);
  const [label, setLabel] = useState("");
  const [source, setSource] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  async function register(event: FormEvent) {
    event.preventDefault();
    setError(null);
    const [kind, value] = source.split(":", 2);
    try {
      await api.post(`${base}/accounts`, {
        label,
        ...(kind === "scenario" ? { scenario_key: value } : { fixture_bundle_id: value }),
      });
      setLabel("");
      onRegistered();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Could not register the account.");
    }
  }

  async function upload(event: ChangeEvent<HTMLInputElement>) {
    setError(null);
    setNotice(null);
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    if (file.size > 5 * 1024 * 1024) {
      setError("Bundles are limited to 5 MB.");
      return;
    }
    try {
      const bundle = await api.postRaw<FixtureBundle>(`${base}/fixture-bundles`, await file.text());
      setNotice(`Uploaded "${bundle.title}" (${bundle.scenario}).`);
      reloadBundles();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "The bundle could not be uploaded.");
    }
  }

  return (
    <section aria-labelledby="register-heading" className="mt-8">
      <h2 id="register-heading" className="text-lg font-semibold">
        Register a synthetic account
      </h2>
      <p className="mt-1 text-sm text-muted">
        Fixture mode needs no cloud credentials. The account ID and role come from the scenario, not
        from this form.
      </p>
      {error && (
        <Alert tone="danger" className="mt-3">
          {error}
        </Alert>
      )}
      {notice && <p className="mt-3 text-sm">{notice}</p>}
      <form
        aria-label="Register account"
        onSubmit={(e) => void register(e)}
        className="mt-3 flex flex-wrap items-end gap-3"
      >
        <TextField label="Label" required value={label} onChange={setLabel} maxLength={80} />
        <div>
          <label htmlFor={sourceId} className="block text-sm font-medium">
            Scenario
          </label>
          <select
            id={sourceId}
            required
            value={source}
            onChange={(e) => setSource(e.target.value)}
            className="mt-1 rounded-sm border border-border bg-surface px-2 py-1.5 text-sm"
          >
            <option value="">Choose…</option>
            {scenarios.kind === "ok" &&
              scenarios.data.map((s) => (
                <option key={s.key} value={`scenario:${s.key}`}>
                  {s.title} ({s.key})
                </option>
              ))}
            {bundles.kind === "ok" &&
              bundles.data.map((b) => (
                <option key={b.id} value={`bundle:${b.id}`}>
                  Uploaded: {b.title} ({b.scenario})
                </option>
              ))}
          </select>
        </div>
        <Button type="submit" disabled={!label.trim() || !source}>
          Register account
        </Button>
      </form>
      <div className="mt-4 text-sm">
        <label htmlFor={fileId} className="block font-medium">
          Upload a synthetic bundle (JSON, up to 5 MB)
        </label>
        <p className="text-xs text-muted">
          Uploads are untrusted: they are validated, size- and depth-limited, restricted to
          read-only operations and scanned for secret-shaped values before anything is stored.
        </p>
        <input
          id={fileId}
          type="file"
          accept="application/json,.json"
          onChange={(e) => void upload(e)}
          className="mt-1 text-sm"
        />
      </div>
    </section>
  );
}
