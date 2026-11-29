/** Navigation from SPEC.md. `milestone` marks sections not built yet; they render disabled. */
export interface NavItem {
  id: string;
  label: string;
  milestone?: string;
}

export const NAV_ITEMS: readonly NavItem[] = [
  { id: "overview", label: "Overview" },
  { id: "accounts", label: "Accounts", milestone: "M2" },
  { id: "inventory", label: "Inventory", milestone: "M2" },
  { id: "findings", label: "Findings", milestone: "M4" },
  { id: "attack-paths", label: "Attack Paths", milestone: "M5" },
  { id: "analysis-runs", label: "Analysis Runs", milestone: "M2" },
  { id: "reports", label: "Reports", milestone: "M6" },
  { id: "settings", label: "Settings", milestone: "M1" },
];
