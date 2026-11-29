import type { WorkspaceRole } from "../api/client";

const describe: Record<WorkspaceRole, string> = {
  owner: "Owner",
  analyst: "Analyst",
  viewer: "Viewer",
};

export const ROLE_HELP: Record<WorkspaceRole, string> = {
  viewer: "Reads accounts, inventory, findings, attack paths and reports.",
  analyst: "Everything a viewer can, plus registering accounts and running read-only analyses.",
  owner: "Everything, including members, the audit trail and deleting data.",
};

export function RoleBadge({ role }: { role: WorkspaceRole }) {
  return (
    <span className="inline-flex rounded-sm border border-border bg-surface-muted px-2 py-0.5 text-xs font-medium">
      {describe[role]}
    </span>
  );
}

export function roleLabel(role: WorkspaceRole): string {
  return describe[role];
}

export function DemoBadge() {
  return (
    <span className="inline-flex rounded-sm border border-accent/40 bg-accent-soft px-2 py-0.5 text-xs font-medium text-warning">
      Demo data
    </span>
  );
}
