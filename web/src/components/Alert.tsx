import type { ReactNode } from "react";

type Tone = "info" | "success" | "warning" | "danger";

const styles: Record<Tone, string> = {
  info: "border-info/30 bg-info/5 text-info",
  success: "border-success/30 bg-success/5 text-success",
  warning: "border-warning/30 bg-accent-soft text-warning",
  danger: "border-danger/30 bg-danger/5 text-danger",
};

const labels: Record<Tone, string> = {
  info: "Note",
  success: "Done",
  warning: "Warning",
  danger: "Error",
};

/** Tone is always named in text, never conveyed by colour alone. */
export function Alert({
  tone,
  children,
  className = "",
}: {
  tone: Tone;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div
      role={tone === "danger" ? "alert" : "status"}
      className={`rounded-sm border px-3 py-2 text-sm ${styles[tone]} ${className}`}
    >
      <span className="font-semibold">{labels[tone]}: </span>
      {children}
    </div>
  );
}
