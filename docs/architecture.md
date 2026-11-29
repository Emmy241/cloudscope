# Architecture

This describes CloudScope as built so far (M0). The target design is in [PLAN.md](../PLAN.md) §1.

## Containers and networks

```
browser ──127.0.0.1:8080──▶ web (nginx-unprivileged) ──/api/*──▶ api (FastAPI) ──▶ db (Postgres 17)
                              networks: app + edge          network: app (internal: true)
migrate (one-shot, DB owner): alembic upgrade head, then provision the runtime role
```

* **`app` is `internal: true`.** `api`, `db` and `migrate` have no route to the internet. CI proves this with TCP probes to STS, IAM, S3, a public host, a raw IP and instance metadata, next to a positive control to `db:5432`.
* **`edge`** exists only so that `web` can publish its port, bound to localhost.
* **AWS mode** will need an explicit override file that adds an egress network for `api` (M3).

## Hardening applied to every container

Non-root images, a read-only root filesystem with a `tmpfs` at `/tmp`, `cap_drop: ALL` and `no-new-privileges`. Only `web` publishes a port. `AWS_EC2_METADATA_DISABLED=true` is set for `api` and `migrate`.

## Request handling

* **Request context.** `RequestContextMiddleware` assigns a request ID, which is validated or replaced. It adds security headers and logs one structured access line per request. Unhandled errors become a generic 500 that carries the request ID.
* **Validation errors** echo field locations and messages, never the submitted input.
* **Redaction.** `app/security/redaction.py` covers logs, and later audit details and exports. It works by key (anything named like a password, token, secret or credential) and by pattern: bearer tokens, JWTs, credentials in URLs, AWS access key IDs (keeping the prefix and last 4 characters), STS session tokens, SigV4 signatures and PEM private keys.

## Sessions, workspaces and authorisation (M1, ADR-002)

* **Sessions.** Server-side, hashed, behind an HttpOnly SameSite=Strict cookie, and rotated on login. Every state-changing request needs the HMAC CSRF token bound to the session and an allowed `Origin`.
* **Workspaces.** `require_workspace(permission)` resolves the workspace from the caller's membership. A non-member gets the same 404 as for a missing workspace, and a member without the permission gets 403.
* **Roles** form a ladder: viewer (`workspace.read`) < analyst (`+ analysis.run`) < owner (`+ members.manage`, `audit.read`, `data.delete`). The last owner can't be demoted or removed; the owner rows are locked during the check.
* **Audit.** Each material action writes an audit row in the same transaction. The table is append-only through triggers plus the runtime role's grants (ADR-004).

## Destructive actions (ADR-009)

Preview (`POST …/delete-preview`) returns the impact and an HMAC token bound to the user, action, resource, impact hash and a 5-minute expiry. Confirm (`DELETE …` with the token and the typed value) recomputes the impact, so a stale preview is refused with 409. The deletion and its audit row commit together.

## Collection and inventory (M2)

```
account (fixture) -> preflight (identity from the bundle, 10 min) -> typed account ID -> run (queued)
worker thread: claim (SKIP LOCKED) -> FixtureCloudApi(validated bundle) -> collector -> normaliser
            -> secret scan -> collection_calls + snapshot + inventory_items -> completed | partial | failed
```

* **`CloudApi`** (`app/collector/base.py`) is the one interface for fixture mode and, from M3, AWS mode (ADR-006). `FixtureCloudApi` replays a validated bundle; a call it did not record raises `NotRecordedInFixture`, which is a coverage gap.
* **Allowlist.** `app/collector/operations.py` is the complete list of operations: Get/List/Describe only.
* **Collector.** `app/collector/collect.py` makes one bounded pass. Targets are discovered only from earlier answers. Each call ends `ok` (including "absent" codes such as `NoSuchBucketPolicy`), `denied`, `throttled`, `truncated` (page cap) or `error`.
* **Normaliser.** `app/domain/inventory/normalise.py` copies an explicit field allowlist per kind into strict models. It keeps access keys as last 4 plus an HMAC, keeps only the `cloudscope:sensitive` tag, and records `gaps` for each bucket, trail, access key, password policy and account Block Public Access item.
* **Bundles.** `app/collector/fixture/bundle.py` validates every bundle (built-in and uploaded): size, NUL, depth before parsing, closed schema, the operation allowlist, caps, and the secret-shape scan. The upload route streams the body with a size cap; nginx allows 6 MB on that route only.
* **Runs** (`app/services/runs.py`, `app/worker.py`). There is one active run per account (partial unique index), and starts are rate-limited per workspace. A run has a 10-minute deadline, and runs left `running` by a crash become `failed` / `worker_restarted`.

## AWS read-only adapter (M3)

```
source session (operator profile; may only call sts:AssumeRole, sts:GetCallerIdentity)
  -> AssumeRole(RoleArn, ExternalId=HMAC(secret, account), DurationSeconds=900, Policy=read-only)
  -> assumed-role session (may only call the allowlist + GetCallerIdentity; no further AssumeRole)
  -> GetCallerIdentity + ListAccountAliases = preflight identity
  -> the same collector and normaliser as fixture mode
```

* **Policy.** `app/collector/aws/policy.py` generates the read-only policy from `operations.py`. It maps API operations to IAM actions where they differ (`ListBuckets` → `s3:ListAllMyBuckets`, and so on) and logical names to botocore names where they differ (bucket-level `GetPublicAccessBlock`).
* **Session.** `app/collector/aws/session.py` registers the allowlist guard on `before-parameter-build` and `before-call`. Clients come from a factory with a static service and region list, fixed retries and timeouts, and no endpoint or config parameter.
* **Adapter.** `app/collector/aws/api.py` maps each operation to a paginated or single call. Response metadata is dropped, and errors become `CallFailedError(code)` with the message never kept. Credentials exist only in the adapter object.
* **Tests.** `tests/aws_support.py` turns each scenario bundle into Stubber responses in the collector's exact call order.

## Rules and findings (M4, ADR-007)

```text
normalised items + call outcomes -> InventoryView -> rule pack 1.0.0 (8 rules)
  -> RuleResult per subject: finding | passed | not_assessed (reason) | error
  -> findings (facts_json, inferences_json, fingerprint) + rule_results, in the run's transaction
```

* **Evaluator.** `app/domain/policy/evaluator.py` answers "do these documents allow this action on this resource?" and cites the statements behind the answer. Conditions are not evaluated: they make the answer `conditional` (ADR-007).
* **Rules.** These live in `app/domain/rules/` (`iam.py`, `resources.py`, `hygiene.py`). Each is a class with an ID, version, severity, rationale, evidence fields, remediation, example JSON and verification step.
  * A rule reads only the `InventoryView`: the items, plus each call's outcome.
  * When an input is missing from coverage (a denied or throttled call, or a `null` attribute), the rule returns `not_assessed` with the reason.
  * A rule that raises returns `error`. Neither is ever a pass.
* **Pack.** `app/domain/rules/pack.py` holds the registry, `RULE_PACK_VERSION`, and `pack_hash()`, a SHA-256 of the sorted `id@version` pairs. Both are stored on the run.
* **As-of time.** Hygiene rules measure age against the collection time. For fixtures, that is the bundle's `collected_at`.
* **Findings.**
  * Each finding is stored with facts and inferences in separate columns.
  * Each fact has an evidence reference: item, JSON pointer into the stored attributes, source operation, and collection time.
  * The fingerprint is `sha256(rule | principal | resource | discriminator)`, which is stable across runs for M6 comparison.
* **API.** Read-only and workspace-scoped:
  * `GET /runs/{id}/findings` (filters: rule, severity, confidence, principal; sort);
  * `GET /runs/{id}/findings/{finding_id}`;
  * `GET /runs/{id}/rule-results`;
  * `GET /rules`.

## Attack-path graph (M5, ADR-008)

```text
InventoryView + rule results -> build_graph -> nodes + observed/inferred edges
  -> find_paths (BFS, depth 6, 50 paths, 20,000 edges) -> attack_paths (steps + text)
```

* **Builder.** `app/domain/graph/build.py` creates nodes for principals, policies, buckets, trails, external principals and `account_admin`.
  * Observed edges cite the collected item and pointer.
  * Inferred edges reuse the M4 findings (CS-IAM-001/002/003, CS-S3-001) or the evaluator, and carry `rule_id`, assumptions and confidence.
* **Search.** `app/domain/graph/paths.py` searches from entry points to targets. It keeps the shortest path per pair and records any bound that stopped it in `analysis_runs.path_search`.
* **Storage.** The graph and paths are stored in `graph_nodes`, `graph_edges` and `attack_paths`, in the same transaction as findings.
* **API.** Read-only: `GET /runs/{id}/attack-paths` and `GET /runs/{id}/attack-paths/{path_id}`. The detail returns the steps with their edges, evidence and assumptions, plus the nodes in path order.
* **UI.** `/attack-paths` shows:
  * the path list;
  * the step list, which is the primary view;
  * a legend;
  * an optional, lazy-loaded React Flow + dagre graph view (solid = observed, dashed = inferred, each edge labelled in text).

## Comparison and reports (M6)

* **Comparison.** `app/domain/compare.py` is pure functions over `RunData`, which `app/services/compare.py` loads from stored rows.
  * Findings match by fingerprint. "Resolved" requires the current run's result for the same rule and subject.
  * Lost coverage (`not_assessed`/`error`, for a subject or a whole rule) gives `not_reassessed`.
  * Paths match by fingerprint. Inventory compares principals and policy documents.
  * Both runs must be in the caller's workspace and cover the same AWS account ID.
* **Reports.** `app/services/reports.py` builds the report dict from stored rows, passes it through `redact_secrets`, and renders JSON or Markdown. The Markdown renderer escapes every stored string with `md()`.
* **API.** Both routes are read-only:
  * `GET /runs/{id}/compare?base=`;
  * `GET /runs/{id}/report?format=json|md&compare_to=`. This returns an attachment with `Content-Security-Policy: default-src 'none'; sandbox`, `nosniff` and `no-store`, and writes a `report.exported` audit row.
* **UI.** `/reports` offers run and base selection, download links and the comparison view. The Overview shows the latest run's tiles, each linking to its records.

## Exchange format (M7)

`GET /runs/{id}/report?format=finding-exchange-v1[&compare_to=]` exports the run's findings in ControlRoom's `finding-exchange v1` format. The schema is vendored unchanged at `contracts/finding-exchange/v1/`, and its digest is pinned in `test_finding_export.py`.

* Stored findings are `open`.
* With a comparison, base findings classed `resolved` become `resolved`, and those classed `not_reassessed` become `not_retested`.
* Observed facts and inferences stay in separate fields.

The route, audit row and download headers are the same as for the other report formats.

## Probes

| Route | Purpose |
|---|---|
| `GET /api/healthz` | Liveness. No dependencies. |
| `GET /api/readyz` | Readiness: database reachable. Returns 503 with `{"database":"fail"}` otherwise, with no error details. |
| `GET /api/capabilities` | `read_only: true` (a constant: no setting enables writes), `default_mode: fixture`, and `aws_mode: enabled\|disabled` from operator configuration. |

## Configuration

`pydantic-settings` with the `CLOUDSCOPE_` prefix, validated at startup. An invalid value stops the process with an error that names the variable, never its value. AWS mode defaults to off. Enabling it requires `CLOUDSCOPE_ALLOWED_AWS_ACCOUNT_IDS`, a list of 12-digit IDs, normalised and deduplicated.

## Database roles (ADR-004)

The owner runs migrations. The API connects as a runtime role with no DDL, which owns nothing and can only read `alembic_version`. This is proven by `test_db_roles.py` and repeated against the live stack in CI.

## Read-only guardrails (ADR-003)

The static guard (`api/tests/security/readonly_guard.py`), the Semgrep rules (`.semgrep/readonly.yml`) and the route inventory (`test_route_inventory.py`) are described in ADR-003.
