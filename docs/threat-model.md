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
| T4 | Arbitrary role assumption / confused deputy | Operator account allowlist (env only), ARN pattern, required ExternalId, preflight identity check, typed confirmation | ✅ M0 for the allowlist config (`test_account_allowlist_*`, `test_aws_mode_needs_an_allowlist`). The rest in M2–M3. |
| T5 | Malicious fixture or cloud metadata (DoS, injection, XSS) | Strict schema and caps, depth and NUL checks, no I/O in the normaliser, text-only rendering, CSP | Partly M0 (CSP and security headers: Playwright, `test_middleware.py`). Bundle validation in M2. |
| T6 | Secret material collected or stored | No secret-bearing calls, field allowlist, secret-shape scanner, key-ID hashing, canary tests | Planned M2–M3 |
| T7 | Incorrect inference shown as fact | Observed and inferred kept apart in data, API and UI; assumptions; confidence; golden scenarios | Planned M4–M5 |
| T8 | False assurance | `not_assessed` and coverage gaps shown; "no findings ≠ secure"; `not_reassessed` instead of `resolved` | Planned M2, M4, M6 |
| T9 | Cross-workspace access | Workspace resolved from server-side membership only; non-members get 404 identical to a missing workspace; a permission per route; no API route creates workspaces | ✅ M1 (`test_authz_matrix.py`: every workspace route × 6 caller types, no existence oracle, no mutation on denial, route-coverage guard) |
| T10 | Session theft / CSRF / brute force / enumeration | ADR-002: HttpOnly SameSite=Strict cookie (Path=/api), hashed session token, rotation on login, idle and absolute expiry, HMAC CSRF bound to the session, Origin allowlist, Argon2id, login rate limits, identical 401s | ✅ M1 (`test_auth.py`, `test_security_primitives.py`, Playwright cross-origin login check) |
| T11 | Audit tampering | Append-only triggers plus a least-privilege runtime role (ADR-004) | ✅ M1 (`test_audit.py::test_audit_table_is_append_only_even_for_owner`, `test_db_roles.py`, CI step: runtime role refused DELETE, TRUNCATE and DISABLE TRIGGER on audit) |
| T12 | Unbounded collection (cost, throttling, DoS) | Page and item caps, retries, timeouts, run deadline, one active run per account, start rate limit | Planned M2–M3 |
| T13 | SSRF via endpoint override | No `endpoint_url` anywhere; static regions; egress only in AWS mode | ✅ M0 (static guard `endpoint-url` rule plus Semgrep `cloudscope-no-endpoint-override`; CI egress probes, including instance metadata) |
| T14 | Accidental data loss in the app | Destructive-action protocol (ADR-009): preview, HMAC confirm token bound to user, resource and impact (5 min), typed confirmation, same-transaction audit; last owner protected | ✅ M1 for member removal (`test_confirm_tokens.py`, `test_member_removal.py`, Playwright). Account and run deletion in M2. |
| T15 | Supply chain | SHA-pinned actions, digest-pinned images, lockfiles, Dependabot, OSV, Trivy | ✅ M0 (CI) |
| T16 | **The SDK falls back to ambient credentials** (instance metadata, developer profile) | `AWS_EC2_METADATA_DISABLED=true` in every container and in CI; no egress in fixture mode | ✅ M0 (compose, CI env, CI probe to 169.254.169.254) |
