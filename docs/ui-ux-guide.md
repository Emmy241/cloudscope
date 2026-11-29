# Shared UI/UX Guide

## Direction
Editorial enterprise security workspace: restrained, precise, evidence-led and readable. Use dark ink navigation, light content surfaces and restrained amber accent. Avoid neon hacker visuals, decorative terminal screens, gratuitous gradients and dashboards full of meaningless charts.

## Suggested tokens
```css
:root {
  --bg:#F5F6F8; --surface:#FFFFFF; --surface-muted:#EEF1F4;
  --ink:#17202B; --muted:#657181; --nav:#111923; --nav-hover:#202D3B;
  --border:#DCE2E8; --accent:#D18A28; --accent-soft:#FFF2DB;
  --success:#247A52; --warning:#A86612; --danger:#B53A3A; --info:#2866A5;
  --radius-sm:6px; --radius-md:10px; --radius-lg:14px;
}
```
Use Inter/system sans-serif, 4px spacing scale, page titles 24–30px, section titles 16–20px, body 14–16px and table metadata 12–13px. Desktop sidebar ~240px; collapse on tablet; single-column mobile. Build responsive layouts.

## Shared shell and components
Sidebar, breadcrumb/top bar, environment badge, page title/subtitle, primary action. Components: buttons, severity/status badges, sortable/filterable tables, pagination, search, confirmation dialog, detail drawer, audit timeline, evidence list, code/log viewer, toasts, skeletons and clear error/empty states.

## Accessibility and UX
Target WCAG 2.2 AA-oriented contrast. Keyboard navigation, visible focus, semantic HTML and labelled forms. Never communicate severity by colour alone. Distinguish observed facts, inferences and recommendations. Every finding explains what happened, why it matters, evidence, affected asset, recommended action and verification. Display timestamps with timezone. Never show untested controls as passed. Show confidence and analysis coverage. Confirm sensitive actions. Default cloud analysis to read-only and show account/region.

## Dashboard metrics
Only display values derived from actual records and link each metric to its records. Demo data must be labelled. Implement loading, empty, no-filter-results, validation, server-error, forbidden, stale/incomplete and partial-result states.
