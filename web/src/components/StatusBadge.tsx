type Tone = "success" | "danger" | "warning" | "neutral";

const toneClass: Record<Tone, string> = {
  success: "bg-success/10 text-success border-success/30",
  danger: "bg-danger/10 text-danger border-danger/30",
  warning: "bg-warning/10 text-warning border-warning/30",
  neutral: "bg-surface-muted text-muted border-border",
};

const toneIcon: Record<Tone, string> = { success: "✓", danger: "✕", warning: "!", neutral: "•" };

/** Status is always conveyed by text and icon, never by colour alone. */
export function StatusBadge({ tone, label }: { tone: Tone; label: string }) {
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-sm border px-2 py-0.5 text-xs font-medium ${toneClass[tone]}`}
    >
      <span aria-hidden="true">{toneIcon[tone]}</span>
      {label}
    </span>
  );
}
