import type { ReactNode } from "react";
import { ApiError } from "../api/client";
import { Alert } from "./Alert";

export function LoadingRows({ label, rows = 3 }: { label: string; rows?: number }) {
  return (
    <div role="status" aria-label={label} className="space-y-2">
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="h-9 animate-pulse rounded-sm bg-surface-muted" />
      ))}
    </div>
  );
}

export function EmptyState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="rounded-md border border-dashed border-border bg-surface px-6 py-10 text-center">
      <p className="font-medium">{title}</p>
      {children && <div className="mt-1 text-sm text-muted">{children}</div>}
    </div>
  );
}

/** Maps API failures to user-facing states: forbidden, not found and server error differ. */
export function ErrorState({ error }: { error: unknown }) {
  if (error instanceof ApiError) {
    if (error.status === 403) {
      return <Alert tone="warning">You do not have permission to view this.</Alert>;
    }
    if (error.status === 404) {
      return <Alert tone="warning">Not found, or you do not have access to it.</Alert>;
    }
    const ref = error.requestId ? ` Reference: ${error.requestId}.` : "";
    return <Alert tone="danger">{`Something went wrong loading this data.${ref}`}</Alert>;
  }
  return <Alert tone="danger">The API could not be reached.</Alert>;
}
