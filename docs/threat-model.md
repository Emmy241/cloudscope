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
| T1 | **Accidental write action** against a cloud account | Read-only in six layers (ADR-003): explicit policy, session-policy intersection, SDK operation hook, static guard, route inventory, offline network | ✅ All six layers. L1 (`test_readonly_policy.py`: generated, explicit, read-only, equal to the allowlist both ways, checked against botocore's models); L2 (AssumeRole parameters asserted exactly by Stubber); L3 (`test_readonly_guard.py`: 16 write-style calls refused before any network attempt, plus a mutation test); L4 (static guard and Semgrep); L5 (route inventory); L6 (CI egress probes). |
| T2 | Credential leakage | No stored AWS keys; temporary credentials in memory only; ExternalId derived, never stored; redactor; `SecretStr`; config errors name the variable, never its value; `.env*` git-ignored; Gitleaks | ✅ M0 redaction and config; ✅ M3: canary temporary credentials and the ExternalId are absent from every table and the logs after an AWS-mode run (`test_an_aws_run_collects_and_never_stores_the_temporary_credentials`, `test_temporary_credentials_never_reach_the_logs`). |
| T3 | Excessive permissions held by CloudScope | Explicit read-only policy, intersection session policy, 15-minute sessions, source identity limited to `sts:AssumeRole` on one ARN | ✅ M3 (`docs/aws/*.json`, `test_readonly_policy.py`, `test_the_source_session_can_only_assume_roles_and_ask_who_it_is`, `DurationSeconds=900` asserted) |
| T4 | Arbitrary role assumption / confused deputy | Operator account allowlist (env only), ARN pattern, required ExternalId, preflight identity check, typed confirmation | ✅ M3: registration refuses non-allowlisted accounts, non-role, malformed or other-partition ARNs and bad regions (`test_arbitrary_role_assumption_is_refused`). AssumeRole always carries the ExternalId. The preflight uses the real `GetCallerIdentity`, a mismatch refuses the run, and a run needs the typed ID (`test_a_preflight_identity_mismatch_refuses_the_run`). The assumed session cannot assume further roles. |
| T5 | Malicious fixture or cloud metadata (DoS, injection, XSS) | Bundles validated before use (built-in and uploaded alike): 5 MB, depth 64, NUL, closed schema, operation allowlist, principal/policy/bucket/page caps, 64 KB per policy; upload streamed with a size cap; text-only rendering; CSP | ✅ M2 (`test_bundle_validation.py`: 30+ malformed and hostile cases; `test_malicious_uploads_are_rejected_and_nothing_is_stored`; a fixture call that was not recorded is a coverage gap, never an empty answer) |
| T6 | Secret material collected or stored | No secret-bearing calls; per-kind field allowlist (strict models); access key IDs kept as last 4 plus an HMAC (also in call targets); only the `cloudscope:sensitive` tag kept; secret-shape scanner over raw bundles and normalised items | ✅ M2 fixture side (`test_collector.py` scanner and allowlist tests; canary sweep over every table and the logs, `test_secret_canary_never_reaches_the_database_or_logs`, which found and fixed full key IDs in `collection_calls.target`). AWS-mode redaction in M3. |
| T7 | Incorrect inference shown as fact | Observed and inferred kept apart in data, API and UI; assumptions; confidence; golden scenarios | Planned M4–M5 |
| T8 | False assurance | Every call recorded with its outcome; denied/throttled/truncated/error are coverage gaps; partial runs labelled; uncollected settings stored as unknown (`null` plus `gaps`), never as absent | ✅ M2 (`test_s5_marks_the_denied_bucket_data_as_unknown_not_absent`, golden s5, UI "unknown, not absent" and "Partial: coverage gaps"). `not_assessed` rule outcomes in M4, `not_reassessed` in M6. |
| T9 | Cross-workspace access | Workspace resolved from server-side membership only; non-members get 404 identical to a missing workspace; a permission per route; no API route creates workspaces | ✅ M1 (`test_authz_matrix.py`: every workspace route × 6 caller types, no existence oracle, no mutation on denial, route-coverage guard) |
| T10 | Session theft / CSRF / brute force / enumeration | ADR-002: HttpOnly SameSite=Strict cookie (Path=/api), hashed session token, rotation on login, idle and absolute expiry, HMAC CSRF bound to the session, Origin allowlist, Argon2id, login rate limits, identical 401s | ✅ M1 (`test_auth.py`, `test_security_primitives.py`, Playwright cross-origin login check) |
| T11 | Audit tampering | Append-only triggers plus a least-privilege runtime role (ADR-004) | ✅ M1 (`test_audit.py::test_audit_table_is_append_only_even_for_owner`, `test_db_roles.py`, CI step: runtime role refused DELETE, TRUNCATE and DISABLE TRIGGER on audit) |
| T12 | Unbounded collection (cost, throttling, DoS) | Page and item caps, retries, timeouts, run deadline, one active run per account, start rate limit | ✅ M2 caps, one active run, rate limit and deadline. ✅ M3: adaptive retries (5 attempts), 5 s connect and 15 s read timeouts (`test_retries_and_timeouts_are_fixed`). The page cap stops *before* requesting a page beyond it and uses the continuation marker (`test_the_cap_never_requests_a_page_beyond_it`, Stubber truncation test). |
| T13 | SSRF via endpoint override | No `endpoint_url` anywhere; static regions; egress only in AWS mode | ✅ M0 static rules; ✅ M3: the client factory has no endpoint or config parameter and regions come from a static list (`test_there_is_no_way_to_pass_an_endpoint_or_config`, `test_regions_come_from_a_static_list`). |
| T14 | Accidental data loss in the app | Destructive-action protocol (ADR-009): preview, HMAC confirm token bound to user, resource and impact (5 min), typed confirmation, same-transaction audit; last owner protected | ✅ M1 member removal; ✅ M2 account deletion: preview shows runs, snapshots, items, calls and preflights; typed AWS account ID; cascades; audit kept (`test_account_removal_previews_cascades_and_keeps_audit`, `test_a_new_run_invalidates_an_account_removal_preview`). |
| T15 | Supply chain | SHA-pinned actions, digest-pinned images, lockfiles, Dependabot, OSV, Trivy | ✅ M0 (CI) |
| T16 | **The SDK falls back to ambient credentials** (instance metadata, developer profile) | `AWS_EC2_METADATA_DISABLED=true` in every container, in CI and in the session factory; no egress in fixture mode; AWS mode reads only the operator-mounted profile | ✅ M0 and M3 |
