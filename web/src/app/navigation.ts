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
  { label: "Findings", to: "/findings" },
  { label: "Attack Paths", to: "/attack-paths" },
  { label: "Analysis Runs", to: "/runs" },
  { label: "Reports", milestone: "M6" },
  { label: "Settings", to: "/settings" },
];
