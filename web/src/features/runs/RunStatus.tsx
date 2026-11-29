import type { RunStatus } from "../../api/client";
import { StatusBadge } from "../../components/StatusBadge";

const LABELS: Record<
  RunStatus,
  { tone: "success" | "danger" | "warning" | "neutral"; label: string }
> = {
  queued: { tone: "neutral", label: "Queued" },
  running: { tone: "neutral", label: "Running" },
  completed: { tone: "success", label: "Completed" },
  partial: { tone: "warning", label: "Partial: coverage gaps" },
  failed: { tone: "danger", label: "Failed" },
  cancelled: { tone: "neutral", label: "Cancelled" },
};

/** Run status in words (and an icon), never colour alone. A partial run is not a pass. */
export function RunStatusBadge({ status }: { status: RunStatus }) {
  const { tone, label } = LABELS[status];
  return <StatusBadge tone={tone} label={label} />;
}

export function SyntheticBadge() {
  return (
    <span className="inline-flex rounded-sm border border-accent/40 bg-accent-soft px-2 py-0.5 text-xs font-medium text-warning">
      Synthetic
    </span>
  );
}
