import type { Confidence, Severity } from "../api/client";

const severityClass: Record<Severity, string> = {
  critical: "bg-danger text-white border-danger",
  high: "bg-danger/10 text-danger border-danger/30",
  medium: "bg-warning/10 text-warning border-warning/30",
  low: "bg-info/10 text-info border-info/30",
  info: "bg-surface-muted text-muted border-border",
};

const severityIcon: Record<Severity, string> = {
  critical: "▲▲",
  high: "▲",
  medium: "■",
  low: "▼",
  info: "•",
};

const label = (value: string) => value.charAt(0).toUpperCase() + value.slice(1);

/** A severity badge always carries its text label (never colour alone, PLAN M4). */
export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-sm border px-2 py-0.5 text-xs font-semibold ${severityClass[severity]}`}
    >
      <span aria-hidden="true">{severityIcon[severity]}</span>
      {label(severity)}
    </span>
  );
}

export function ConfidenceLabel({ confidence }: { confidence: Confidence }) {
  return <span className="text-xs text-muted">{label(confidence)} confidence</span>;
}
