/** Navigation from SPEC.md. `milestone` marks sections not built yet; they render disabled. */
export interface NavItem {
  label: string;
  to?: string;
  milestone?: string;
}

export const NAV_ITEMS: readonly NavItem[] = [
  { label: "Overview", to: "/" },
  { label: "Accounts", to: "/accounts" },
  { label: "Inventory", to: "/inventory" },
  { label: "Findings", milestone: "M4" },
  { label: "Attack Paths", milestone: "M5" },
  { label: "Analysis Runs", to: "/runs" },
  { label: "Reports", milestone: "M6" },
  { label: "Settings", to: "/settings" },
];
