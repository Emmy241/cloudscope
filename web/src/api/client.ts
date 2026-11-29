/**
 * Typed API client. Same-origin only: the session cookie is HttpOnly and sent by the browser,
 * so no session token ever touches JavaScript. The CSRF token is held in memory only (never
 * in localStorage/sessionStorage) and attached to state-changing requests.
 */

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly detail: string,
    readonly requestId: string | null,
    readonly retryAfter: number | null = null,
    /** Parsed error body, when the server sent one. */
    readonly data: unknown = null,
  ) {
    super(detail);
    this.name = "ApiError";
  }
}

const DEFAULT_TIMEOUT_MS = 10_000;

let csrfToken: string | null = null;
let onUnauthenticated: (() => void) | null = null;

export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

/** Called when any request returns 401 (session expired or revoked). */
export function setUnauthenticatedHandler(handler: (() => void) | null): void {
  onUnauthenticated = handler;
}

type Method = "GET" | "POST" | "PATCH" | "DELETE";

function describe(body: unknown, status: number): string {
  if (body && typeof body === "object" && "detail" in body) {
    const detail = (body as { detail: unknown }).detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) return "Some fields are invalid. Check the form and try again.";
  }
  return `Request failed (${status})`;
}

async function request<T>(
  method: Method,
  path: `/api/${string}`,
  body?: unknown,
  options: {
    signal?: AbortSignal;
    allowStatus?: number[];
    skipAuthHandler?: boolean;
    /** Send this text as the JSON body unchanged (uploads: the server validates raw bytes). */
    rawBody?: string;
  } = {},
): Promise<T> {
  const timeout = AbortSignal.timeout(DEFAULT_TIMEOUT_MS);
  const headers: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined || options.rawBody !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  if (method !== "GET" && csrfToken) headers["X-CSRF-Token"] = csrfToken;

  const resp = await fetch(path, {
    method,
    credentials: "same-origin",
    headers,
    ...(options.rawBody !== undefined
      ? { body: options.rawBody }
      : body !== undefined
        ? { body: JSON.stringify(body) }
        : {}),
    signal: options.signal ? AbortSignal.any([options.signal, timeout]) : timeout,
  });

  if (resp.status === 204) return undefined as T;
  const data: unknown = await resp.json().catch(() => null);
  if (resp.ok || options.allowStatus?.includes(resp.status)) return data as T;

  if (resp.status === 401 && !options.skipAuthHandler) onUnauthenticated?.();
  const retry = resp.headers.get("retry-after");
  throw new ApiError(
    resp.status,
    describe(data, resp.status),
    resp.headers.get("x-request-id"),
    retry ? Number(retry) : null,
    data,
  );
}

export const api = {
  get: <T>(path: `/api/${string}`, signal?: AbortSignal) =>
    request<T>("GET", path, undefined, signal ? { signal } : {}),
  post: <T>(path: `/api/${string}`, body?: unknown) => request<T>("POST", path, body),
  patch: <T>(path: `/api/${string}`, body: unknown) => request<T>("PATCH", path, body),
  delete: (path: `/api/${string}`, body?: unknown) => request<undefined>("DELETE", path, body),
  postRaw: <T>(path: `/api/${string}`, text: string) =>
    request<T>("POST", path, undefined, { rawBody: text }),
  raw: request,
};

/** Kept for the readiness probe, which returns a typed body with 503. */
export function apiGet<T>(path: `/api/${string}`, signal?: AbortSignal): Promise<T> {
  return request<T>("GET", path, undefined, {
    allowStatus: [503],
    skipAuthHandler: true,
    ...(signal ? { signal } : {}),
  });
}

// --- API types (mirror app/schemas.py) ---------------------------------------------------

export type WorkspaceRole = "viewer" | "analyst" | "owner";

export interface User {
  id: string;
  email: string;
  display_name: string;
}

export interface SessionInfo {
  user: User;
  csrf_token: string;
  expires_at: string;
}

export interface Workspace {
  id: string;
  name: string;
  slug: string;
  is_demo: boolean;
  created_at: string;
  my_role: WorkspaceRole;
  my_permissions: string[];
}

export interface Member {
  user_id: string;
  email: string;
  display_name: string;
  role: WorkspaceRole;
  added_at: string;
}

export interface AuditEvent {
  id: string;
  occurred_at: string;
  actor_type: "user" | "system";
  actor_id: string | null;
  action: string;
  outcome: "success" | "denied" | "failure";
  resource_type: string | null;
  resource_id: string | null;
  correlation_id: string | null;
  details: Record<string, unknown>;
}

/** Dry-run result of a destructive action (ADR-009). */
export interface RemovalPreview {
  impact: Record<string, unknown>;
  confirm_token: string;
  expires_at: string;
  confirm_with: string;
}

export interface Scenario {
  key: string;
  title: string;
  description: string;
  account_id: string;
  regions: string[];
  synthetic: boolean;
}

export interface FixtureBundle {
  id: string;
  scenario: string;
  title: string;
  account_id: string;
  sha256: string;
  size_bytes: number;
  created_at: string;
}

export interface Preflight {
  id: string;
  status: "ok" | "mismatch" | "failed";
  caller_account_id: string | null;
  caller_arn: string | null;
  alias: string | null;
  regions: string[];
  synthetic: boolean;
  error_code: string | null;
  checked_at: string;
  expires_at: string;
}

export interface RunSummary {
  id: string;
  number: number;
  status: RunStatus;
  requested_at: string;
  finished_at: string | null;
}

export type RunStatus = "queued" | "running" | "completed" | "partial" | "failed" | "cancelled";

export interface CloudAccount {
  id: string;
  label: string;
  mode: "fixture" | "aws";
  aws_account_id: string;
  role_arn: string | null;
  regions: string[];
  source: string;
  external_id_last4: string | null;
  created_at: string;
  health: "ready" | "preflight_required" | "preflight_failed";
  preflight: Preflight | null;
  latest_run: RunSummary | null;
}

/** Only the registration response carries these (shown once). */
export interface CloudAccountCreated extends CloudAccount {
  external_id: string | null;
  trust_policy: Record<string, unknown> | null;
}

export interface Coverage {
  calls: number;
  by_outcome: Record<string, number>;
  complete: boolean;
  gaps: { operation: string; target: string | null; outcome: string; code: string | null }[];
}

export interface Run {
  id: string;
  account_id: string;
  account_label: string;
  number: number;
  status: RunStatus;
  mode: string;
  scope: Record<string, unknown>;
  requested_at: string;
  started_at: string | null;
  finished_at: string | null;
  collector_version: string | null;
  coverage: Coverage | null;
  failure_reason: string | null;
  inventory_counts: Record<string, number> | null;
  collected_at: string | null;
  rule_pack_version?: string | null;
  rule_pack_hash?: string | null;
  findings_by_severity?: Record<string, number> | null;
  path_search?: PathSearch | null;
}

export interface PathSearch {
  paths: number;
  edges_visited: number;
  stopped_by: "max_paths" | "max_edges" | null;
  max_depth: number;
  max_paths: number;
  max_edges_visited: number;
  nodes: number;
  edges: number;
}

export interface GraphNode {
  key: string;
  kind: string;
  label: string;
}

export interface GraphEdge {
  key: string;
  source: string;
  target: string;
  kind: string;
  provenance: "observed" | "inferred";
  confidence: Confidence;
  rule_id: string | null;
  label: string;
  evidence: Evidence[];
  assumptions: string[];
}

export interface AttackPathSummary {
  id: string;
  entry: GraphNode;
  target: GraphNode;
  entry_basis: string;
  length: number;
  confidence: Confidence;
  fingerprint: string;
}

export interface AttackPathStep {
  index: number;
  text: string;
  edge: GraphEdge;
}

export interface AttackPath extends AttackPathSummary {
  steps: AttackPathStep[];
  nodes: GraphNode[];
}

export interface AttackPathsPage {
  items: AttackPathSummary[];
  search: PathSearch | null;
}

export interface CollectionCall {
  position: number;
  operation: string;
  target: string | null;
  region: string | null;
  outcome: "ok" | "denied" | "throttled" | "truncated" | "error";
  pages: number;
  items: number;
  error_code: string | null;
  absent: boolean;
}

export interface RunDetail extends Run {
  calls: CollectionCall[];
}

export interface InventoryItem {
  id: string;
  kind: string;
  natural_key: string;
  arn: string | null;
  name: string;
  attributes: Record<string, unknown>;
}

export interface InventoryPage {
  items: InventoryItem[];
  total: number;
  counts: Record<string, number>;
}

export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type Confidence = "low" | "medium" | "high";

export interface FindingSummary {
  id: string;
  rule_id: string;
  rule_version: string;
  severity: Severity;
  confidence: Confidence;
  principal_arn: string | null;
  resource_arn: string | null;
  title: string;
  fingerprint: string;
}

export interface Evidence {
  item: string;
  kind: string;
  pointer: string | null;
  source_operation: string;
  collected_at?: string;
  sid?: string | null;
}

export interface Fact {
  text: string;
  evidence: Evidence;
}

export interface Inference {
  text: string;
  assumptions: string[];
}

export interface Finding extends FindingSummary {
  run_id: string;
  rationale: string;
  facts: Fact[];
  inferences: Inference[];
  remediation: string;
  example: Record<string, unknown> | null;
  verification: string;
  collected_at: string | null;
}

export interface FindingsPage {
  items: FindingSummary[];
  total: number;
  by_severity: Record<string, number>;
  rule_pack_version: string | null;
  rule_pack_hash: string | null;
}

export interface RuleResult {
  rule_id: string;
  subject_key: string;
  outcome: "finding" | "passed" | "not_assessed" | "error";
  reason: string | null;
  finding_id: string | null;
}

export interface RuleResults {
  items: RuleResult[];
  summary: Record<string, Record<string, number>>;
}

export interface Rule {
  id: string;
  version: string;
  title: string;
  severity: Severity;
  rationale: string;
  evidence_fields: string[];
  remediation: string;
  verification: string;
}

export interface RulePack {
  version: string;
  hash: string;
  rules: Rule[];
}

export interface Readiness {
  status: "ready" | "unavailable";
  checks: Record<string, "ok" | "fail">;
}

export interface Capabilities {
  read_only: true;
  default_mode: "fixture";
  aws_mode: "enabled" | "disabled";
}

export function formatTimestamp(iso: string): string {
  // dateStyle/timeStyle cannot be combined with timeZoneName (throws), so list fields.
  return new Date(iso).toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    timeZoneName: "short",
  });
}

export interface ComparedFinding {
  rule_id: string;
  subject?: string;
  title?: string;
  severity?: string;
  fingerprint?: string;
  why?: string;
  base_outcome?: string;
}

export interface InventoryChange {
  kind: string;
  key: string;
  name: string;
  fields?: string[];
}

export interface ComparedPath {
  summary: string;
  fingerprint: string;
}

export interface Comparison {
  base: { run_id: string; number: number; collected_at: string | null };
  current: { run_id: string; number: number; collected_at: string | null };
  warnings: string[];
  findings: Record<"new" | "persisting" | "resolved" | "not_reassessed", ComparedFinding[]>;
  inventory: Record<string, InventoryChange[]>;
  paths: Record<"new" | "persisting" | "resolved", ComparedPath[]>;
  counts: {
    findings: Record<string, number>;
    inventory: Record<string, number>;
    paths: Record<string, number>;
  };
}
