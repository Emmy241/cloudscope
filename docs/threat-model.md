# Threat model

Updated every milestone. The status column says where a control is implemented and which test proves it. A control without a test is listed as planned, never as done.

## Assets

* Cloud inventory, findings and attack paths. They map out an organisation's weaknesses.
* Account identifiers, role ARNs and ExternalIds.
* Temporary AWS credentials (AWS mode only, held in memory).
* CloudScope's own secrets (`CLOUDSCOPE_SECRET_KEY`, database passwords), sessions and the audit trail.

## Trust boundaries

* **TB1** browser → web/api
* **TB2** api → PostgreSQL
* **TB3** api → AWS APIs (AWS mode only)
* **TB4** fixture bundle or cloud metadata → normaliser. Treated as untrusted content.

## Threats and controls

| # | Threat | Control | Status |
|---|---|---|---|
| T1 | **Accidental write action** against a cloud account | Read-only in six layers (ADR-003): explicit policy, session-policy intersection, SDK operation hook, static guard, route inventory, offline network | ✅ M0: L4 (`test_static_readonly.py` plus Semgrep `readonly.yml`, both proven on planted samples), L5 (`test_route_inventory.py`) and L6 (CI egress probes with a positive control). L1–L3 in M3. |
| T2 | Credential leakage | No stored AWS keys; temporary credentials in memory only; redactor with AWS key, session-token, signature and PEM shapes; `SecretStr`; config errors name variables, never values; `.env*` git-ignored; Gitleaks | ✅ M0 (`test_redaction.py` AWS cases, `test_config.py`, CI log-secret grep, Gitleaks). Temporary-credential canaries in M3. |
| T3 | Excessive permissions held by CloudScope | Explicit read-only policy, intersection session policy, 15-minute sessions, source identity limited to `sts:AssumeRole` on one ARN | Planned M3 |
| T4 | Arbitrary role assumption / confused deputy | Operator account allowlist (env only), ARN pattern, required ExternalId, preflight identity check, typed confirmation | ✅ M0 allowlist config; ✅ M2 fixture side: identity comes from the source, never the client; a run needs a preflight under 10 minutes old and the typed account ID matching both the preflight and the account (`test_run_requires_a_fresh_preflight_and_the_typed_account_id`, `test_an_expired_preflight_is_not_enough`, Playwright). AssumeRole/ExternalId in M3. |
| T5 | Malicious fixture or cloud metadata (DoS, injection, XSS) | Bundles validated before use (built-in and uploaded alike): 5 MB, depth 64, NUL, closed schema, operation allowlist, principal/policy/bucket/page caps, 64 KB per policy; upload streamed with a size cap; text-only rendering; CSP | ✅ M2 (`test_bundle_validation.py`: 30+ malformed and hostile cases; `test_malicious_uploads_are_rejected_and_nothing_is_stored`; a fixture call that was not recorded is a coverage gap, never an empty answer) |
| T6 | Secret material collected or stored | No secret-bearing calls; per-kind field allowlist (strict models); access key IDs kept as last 4 plus an HMAC (also in call targets); only the `cloudscope:sensitive` tag kept; secret-shape scanner over raw bundles and normalised items | ✅ M2 fixture side (`test_collector.py` scanner and allowlist tests; canary sweep over every table and the logs, `test_secret_canary_never_reaches_the_database_or_logs`, which found and fixed full key IDs in `collection_calls.target`). AWS-mode redaction in M3. |
| T7 | Incorrect inference shown as fact | Observed and inferred kept apart in data, API and UI; assumptions; confidence; golden scenarios | Planned M4–M5 |
| T8 | False assurance | Every call recorded with its outcome; denied/throttled/truncated/error are coverage gaps; partial runs labelled; uncollected settings stored as unknown (`null` plus `gaps`), never as absent | ✅ M2 (`test_s5_marks_the_denied_bucket_data_as_unknown_not_absent`, golden s5, UI "unknown, not absent" and "Partial: coverage gaps"). `not_assessed` rule outcomes in M4, `not_reassessed` in M6. |
| T9 | Cross-workspace access | Workspace resolved from server-side membership only; non-members get 404 identical to a missing workspace; a permission per route; no API route creates workspaces | ✅ M1 (`test_authz_matrix.py`: every workspace route × 6 caller types, no existence oracle, no mutation on denial, route-coverage guard) |
| T10 | Session theft / CSRF / brute force / enumeration | ADR-002: HttpOnly SameSite=Strict cookie (Path=/api), hashed session token, rotation on login, idle and absolute expiry, HMAC CSRF bound to the session, Origin allowlist, Argon2id, login rate limits, identical 401s | ✅ M1 (`test_auth.py`, `test_security_primitives.py`, Playwright cross-origin login check) |
| T11 | Audit tampering | Append-only triggers plus a least-privilege runtime role (ADR-004) | ✅ M1 (`test_audit.py::test_audit_table_is_append_only_even_for_owner`, `test_db_roles.py`, CI step: runtime role refused DELETE, TRUNCATE and DISABLE TRIGGER on audit) |
| T12 | Unbounded collection (cost, throttling, DoS) | Page and item caps, retries, timeouts, run deadline, one active run per account, start rate limit | ✅ M2: page cap with `truncated` outcome (`test_page_cap_truncates_and_is_flagged`), one active run per account (partial unique index), 10 starts per hour per workspace (`test_run_starts_are_rate_limited_per_workspace`), 10-minute run deadline, orphaned runs failed at startup. SDK retries and timeouts in M3. |
| T13 | SSRF via endpoint override | No `endpoint_url` anywhere; static regions; egress only in AWS mode | ✅ M0 (static guard `endpoint-url` rule plus Semgrep `cloudscope-no-endpoint-override`; CI egress probes, including instance metadata) |
| T14 | Accidental data loss in the app | Destructive-action protocol (ADR-009): preview, HMAC confirm token bound to user, resource and impact (5 min), typed confirmation, same-transaction audit; last owner protected | ✅ M1 member removal; ✅ M2 account deletion: preview shows runs, snapshots, items, calls and preflights; typed AWS account ID; cascades; audit kept (`test_account_removal_previews_cascades_and_keeps_audit`, `test_a_new_run_invalidates_an_account_removal_preview`). |
| T15 | Supply chain | SHA-pinned actions, digest-pinned images, lockfiles, Dependabot, OSV, Trivy | ✅ M0 (CI) |
| T16 | **The SDK falls back to ambient credentials** (instance metadata, developer profile) | `AWS_EC2_METADATA_DISABLED=true` in every container and in CI; no egress in fixture mode | ✅ M0 (compose, CI env, CI probe to 169.254.169.254) |
