import { createContext, use, useCallback, useMemo, useState, type ReactNode } from "react";
import type { Workspace } from "../../api/client";
import { useResource, type Load } from "../../api/useResource";

const STORAGE_KEY = "cloudscope.selectedWorkspace";

interface WorkspaceContextValue {
  workspaces: Load<Workspace[]>;
  current: Workspace | null;
  select: (workspaceId: string) => void;
  reload: () => void;
}

const WorkspaceContext = createContext<WorkspaceContextValue | null>(null);

/** Remembering the last-selected workspace is a per-browser convenience only. The server
 * authorises every request independently, so a stale or tampered value grants nothing. */
function readRemembered(): string | null {
  try {
    return window.localStorage.getItem(STORAGE_KEY);
  } catch {
    return null;
  }
}

function remember(workspaceId: string): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, workspaceId);
  } catch {
    // Storage unavailable (private mode, blocked): selection simply is not remembered.
  }
}

export function WorkspaceProvider({ children }: { children: ReactNode }) {
  const [workspaces, reload] = useResource<Workspace[]>("/api/workspaces");
  const [selected, setSelected] = useState<string | null>(readRemembered);

  const select = useCallback((workspaceId: string) => {
    setSelected(workspaceId);
    remember(workspaceId);
  }, []);

  const current = useMemo(() => {
    if (workspaces.kind !== "ok") return null;
    return workspaces.data.find((t) => t.id === selected) ?? workspaces.data[0] ?? null;
  }, [workspaces, selected]);

  const value = useMemo(
    () => ({ workspaces, current, select, reload }),
    [workspaces, current, select, reload],
  );
  return <WorkspaceContext value={value}>{children}</WorkspaceContext>;
}

export function useWorkspace(): WorkspaceContextValue {
  const ctx = use(WorkspaceContext);
  if (!ctx) throw new Error("useWorkspace must be used inside <WorkspaceProvider>");
  return ctx;
}

export function can(workspace: Workspace | null, permission: string): boolean {
  return workspace?.my_permissions.includes(permission) ?? false;
}
