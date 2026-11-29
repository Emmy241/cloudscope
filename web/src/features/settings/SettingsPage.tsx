import { useId, useState, type FormEvent } from "react";
import {
  api,
  ApiError,
  formatTimestamp,
  type AuditEvent,
  type Member,
  type RemovalPreview,
  type RulePack,
  type Workspace,
  type WorkspaceRole,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { Alert } from "../../components/Alert";
import { Button } from "../../components/Button";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { DemoBadge, ROLE_HELP, RoleBadge, roleLabel } from "../../components/RoleBadge";
import { SeverityBadge } from "../../components/SeverityBadge";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { TextField } from "../../components/TextField";
import { can, useWorkspace } from "../workspaces/WorkspaceProvider";

const ROLES: WorkspaceRole[] = ["viewer", "analyst", "owner"];

export function SettingsPage() {
  const { workspaces, current } = useWorkspace();
  if (workspaces.kind === "loading") return <LoadingRows label="Loading workspace" />;
  if (workspaces.kind === "error") return <ErrorState error={workspaces.error} />;
  if (!current) return <NoWorkspace />;

  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Settings</h1>
        {current.is_demo && <DemoBadge />}
      </div>
      <p className="mt-1 text-sm text-muted">
        Workspace details, members, the rule pack and the audit trail.
      </p>
      <WorkspaceDetails workspace={current} />
      <MembersSection key={`m-${current.id}`} workspace={current} />
      <RulesSection key={`r-${current.id}`} workspace={current} />
      {can(current, "audit.read") && <AuditSection key={`a-${current.id}`} workspace={current} />}
    </>
  );
}

export function NoWorkspace() {
  return (
    <EmptyState title="You are not a member of any workspace">
      Workspaces are created by an operator. Ask a workspace owner to add you.
    </EmptyState>
  );
}

function WorkspaceDetails({ workspace }: { workspace: Workspace }) {
  return (
    <section
      aria-labelledby="workspace-heading"
      className="mt-6 rounded-md border border-border bg-surface p-5"
    >
      <h2 id="workspace-heading" className="text-base font-semibold">
        {workspace.name}
      </h2>
      <dl className="mt-3 grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[10rem_1fr]">
        <dt className="text-muted">Slug</dt>
        <dd>
          <code className="font-mono text-xs">{workspace.slug}</code>
        </dd>
        <dt className="text-muted">Your role</dt>
        <dd>
          <RoleBadge role={workspace.my_role} />{" "}
          <span className="text-muted">{ROLE_HELP[workspace.my_role]}</span>
        </dd>
        <dt className="text-muted">Your permissions</dt>
        <dd className="flex flex-wrap gap-1">
          {workspace.my_permissions.map((p) => (
            <code key={p} className="rounded-sm bg-surface-muted px-1.5 py-0.5 font-mono text-xs">
              {p}
            </code>
          ))}
        </dd>
        <dt className="text-muted">Created</dt>
        <dd>{formatTimestamp(workspace.created_at)}</dd>
      </dl>
    </section>
  );
}

function MembersSection({ workspace }: { workspace: Workspace }) {
  const canManage = can(workspace, "members.manage");
  const [members, reload] = useResource<Member[]>(`/api/workspaces/${workspace.id}/members`);
  const [pendingRemoval, setPendingRemoval] = useState<{
    member: Member;
    preview: RemovalPreview;
  } | null>(null);
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function changeRole(member: Member, role: WorkspaceRole) {
    setError(null);
    try {
      await api.patch(`/api/workspaces/${workspace.id}/members/${member.user_id}`, { role });
      reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Could not change the role.");
      reload();
    }
  }

  /** Step 1 (dry run): the server computes the exact impact and issues a confirm token. */
  async function previewRemoval(member: Member) {
    setError(null);
    try {
      const preview = await api.post<RemovalPreview>(
        `/api/workspaces/${workspace.id}/members/${member.user_id}/delete-preview`,
      );
      setTyped("");
      setPendingRemoval({ member, preview });
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Could not preview the removal.");
    }
  }

  /** Step 2: confirm with the token and the typed email; refused if anything changed. */
  async function confirmRemoval() {
    if (!pendingRemoval) return;
    setBusy(true);
    setError(null);
    try {
      await api.delete(`/api/workspaces/${workspace.id}/members/${pendingRemoval.member.user_id}`, {
        confirm_token: pendingRemoval.preview.confirm_token,
        confirm: typed,
      });
      setPendingRemoval(null);
      reload();
    } catch (err) {
      setPendingRemoval(null);
      setError(err instanceof ApiError ? err.detail : "Could not remove the member.");
      reload();
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="members-heading" className="mt-8">
      <h2 id="members-heading" className="text-lg font-semibold">
        Members
      </h2>
      {error && (
        <Alert tone="danger" className="mt-3">
          {error}
        </Alert>
      )}
      {canManage && <AddMemberForm workspaceId={workspace.id} onAdded={reload} />}
      <div className="mt-3">
        {members.kind === "loading" && <LoadingRows label="Loading members" />}
        {members.kind === "error" && <ErrorState error={members.error} />}
        {members.kind === "ok" && (
          <div className="overflow-x-auto rounded-md border border-border bg-surface">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-border bg-surface-muted text-xs text-muted">
                <tr>
                  <th scope="col" className="px-4 py-2 font-medium">
                    Member
                  </th>
                  <th scope="col" className="px-4 py-2 font-medium">
                    Role
                  </th>
                  <th scope="col" className="px-4 py-2 font-medium">
                    Added
                  </th>
                  {canManage && (
                    <th scope="col" className="px-4 py-2 font-medium">
                      <span className="sr-only">Actions</span>
                    </th>
                  )}
                </tr>
              </thead>
              <tbody>
                {members.data.map((m) => (
                  <tr key={m.user_id} className="border-b border-border last:border-0">
                    <td className="px-4 py-3">
                      <div className="font-medium">{m.display_name}</div>
                      <div className="text-xs text-muted">{m.email}</div>
                    </td>
                    <td className="px-4 py-3">
                      {canManage ? (
                        <select
                          aria-label={`Role for ${m.display_name}`}
                          value={m.role}
                          onChange={(e) => void changeRole(m, e.target.value as WorkspaceRole)}
                          className="rounded-sm border border-border bg-surface px-2 py-1 text-sm"
                        >
                          {ROLES.map((r) => (
                            <option key={r} value={r}>
                              {roleLabel(r)}
                            </option>
                          ))}
                        </select>
                      ) : (
                        <RoleBadge role={m.role} />
                      )}
                    </td>
                    <td className="px-4 py-3 text-xs text-muted">{formatTimestamp(m.added_at)}</td>
                    {canManage && (
                      <td className="px-4 py-3 text-right">
                        <Button
                          variant="secondary"
                          aria-label={`Remove ${m.display_name}`}
                          onClick={() => void previewRemoval(m)}
                        >
                          Remove
                        </Button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      <ConfirmDialog
        open={pendingRemoval !== null}
        title="Remove member?"
        confirmLabel="Remove member"
        busy={busy}
        confirmDisabled={
          !pendingRemoval ||
          typed.trim().toLowerCase() !== pendingRemoval.preview.confirm_with.toLowerCase()
        }
        onCancel={() => setPendingRemoval(null)}
        onConfirm={() => void confirmRemoval()}
      >
        {pendingRemoval && (
          <>
            <p>
              {pendingRemoval.member.display_name} will immediately lose access to &ldquo;
              {workspace.name}&rdquo;.
            </p>
            <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
              <dt>Member</dt>
              <dd className="text-ink">{pendingRemoval.member.email}</dd>
              <dt>Current role</dt>
              <dd className="text-ink">{String(pendingRemoval.preview.impact.role)}</dd>
              <dt>Memberships removed</dt>
              <dd className="text-ink">
                {String(pendingRemoval.preview.impact.memberships_removed)}
              </dd>
              <dt>Preview valid until</dt>
              <dd className="text-ink">{formatTimestamp(pendingRemoval.preview.expires_at)}</dd>
            </dl>
            <p className="mt-3">
              This is recorded in the audit trail. If anything changes before you confirm, the
              removal is refused and you preview again.
            </p>
            <div className="mt-3">
              <TextField
                label={`Type ${pendingRemoval.preview.confirm_with} to confirm`}
                value={typed}
                onChange={setTyped}
              />
            </div>
          </>
        )}
      </ConfirmDialog>
    </section>
  );
}

function AddMemberForm({ workspaceId, onAdded }: { workspaceId: string; onAdded: () => void }) {
  const roleId = useId();
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<WorkspaceRole>("viewer");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.post(`/api/workspaces/${workspaceId}/members`, { email: email.trim(), role });
      setEmail("");
      onAdded();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Could not add the member.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form
      onSubmit={submit}
      aria-label="Add member"
      className="mt-3 flex flex-wrap items-end gap-3 rounded-md border border-border bg-surface p-4"
    >
      <div className="min-w-56 flex-1">
        <TextField label="Member email" type="email" required value={email} onChange={setEmail} />
      </div>
      <div>
        <label htmlFor={roleId} className="block text-sm font-medium">
          Role
        </label>
        <select
          id={roleId}
          value={role}
          onChange={(e) => setRole(e.target.value as WorkspaceRole)}
          className="mt-1 rounded-sm border border-border bg-surface px-2 py-2 text-sm"
        >
          {ROLES.map((r) => (
            <option key={r} value={r}>
              {roleLabel(r)}
            </option>
          ))}
        </select>
      </div>
      <Button type="submit" disabled={busy || !email.trim()}>
        {busy ? "Adding…" : "Add member"}
      </Button>
      <p className="w-full text-xs text-muted">{ROLE_HELP[role]}</p>
      {error && (
        <Alert tone="danger" className="w-full">
          {error}
        </Alert>
      )}
    </form>
  );
}

function AuditSection({ workspace }: { workspace: Workspace }) {
  const [events] = useResource<AuditEvent[]>(`/api/workspaces/${workspace.id}/audit`);
  return (
    <section aria-labelledby="audit-heading" className="mt-8">
      <h2 id="audit-heading" className="text-lg font-semibold">
        Audit trail
      </h2>
      <p className="mt-1 text-xs text-muted">
        Append-only record of changes in this workspace. Visible to owners.
      </p>
      <div className="mt-3">
        {events.kind === "loading" && <LoadingRows label="Loading audit trail" />}
        {events.kind === "error" && <ErrorState error={events.error} />}
        {events.kind === "ok" && events.data.length === 0 && <EmptyState title="No events yet" />}
        {events.kind === "ok" && events.data.length > 0 && (
          <ol className="space-y-2">
            {events.data.map((e) => (
              <li
                key={e.id}
                className="rounded-sm border border-border bg-surface px-3 py-2 text-sm"
              >
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <code className="font-mono text-xs">{e.action}</code>
                  <span className="text-xs font-medium">{e.outcome}</span>
                  <span className="text-xs text-muted">by {e.actor_type}</span>
                  <time dateTime={e.occurred_at} className="text-xs text-muted">
                    {formatTimestamp(e.occurred_at)}
                  </time>
                </div>
                {Object.keys(e.details).length > 0 && (
                  <pre className="mt-1 overflow-x-auto whitespace-pre-wrap text-xs text-muted">
                    {JSON.stringify(e.details)}
                  </pre>
                )}
              </li>
            ))}
          </ol>
        )}
      </div>
    </section>
  );
}

function RulesSection({ workspace }: { workspace: Workspace }) {
  const [pack] = useResource<RulePack>(`/api/workspaces/${workspace.id}/rules`);
  return (
    <section
      aria-labelledby="rules-heading"
      className="mt-6 rounded-md border border-border bg-surface p-5"
    >
      <h2 id="rules-heading" className="text-base font-semibold">
        Rules
      </h2>
      {pack.kind === "loading" && <LoadingRows label="Loading rules" />}
      {pack.kind === "error" && <ErrorState error={pack.error} />}
      {pack.kind === "ok" && (
        <>
          <p className="mt-1 text-sm text-muted">
            Rule pack {pack.data.version} ·{" "}
            <span className="font-mono text-xs break-all">{pack.data.hash}</span>. Every run records
            the pack version and hash it was analysed with.
          </p>
          <div className="mt-3 overflow-x-auto">
            <table className="w-full text-left text-sm">
              <caption className="sr-only">Rules in pack {pack.data.version}</caption>
              <thead className="border-b border-border text-xs text-muted">
                <tr>
                  <th scope="col" className="py-2 pr-3 font-medium">
                    Rule
                  </th>
                  <th scope="col" className="py-2 pr-3 font-medium">
                    Default severity
                  </th>
                  <th scope="col" className="py-2 font-medium">
                    Rationale and evidence
                  </th>
                </tr>
              </thead>
              <tbody>
                {pack.data.rules.map((rule) => (
                  <tr key={rule.id} className="border-b border-border align-top last:border-0">
                    <td className="py-2 pr-3">
                      <div className="font-mono text-xs">
                        {rule.id} v{rule.version}
                      </div>
                      <div className="font-medium">{rule.title}</div>
                    </td>
                    <td className="py-2 pr-3">
                      <SeverityBadge severity={rule.severity} />
                    </td>
                    <td className="py-2">
                      <p>{rule.rationale}</p>
                      <p className="mt-1 text-xs text-muted">
                        Evidence: {rule.evidence_fields.join("; ")}
                      </p>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </section>
  );
}
