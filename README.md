# CloudScope — Cloud Identity & Attack Path Analyzer

A **read-only** AWS analyser. It inventories IAM identities, policies and selected resource exposure, then produces explainable findings and identity-to-resource attack paths. Every conclusion separates what was **observed** from what was **inferred**.

> **Status: M7, MVP release.** Every SPEC acceptance criterion is ticked with evidence in [docs/acceptance.md](docs/acceptance.md). Start with [scripts/demo.sh](scripts/demo.sh) (clean clone, synthetic data, no cloud credentials), the [operator guide](docs/operator-guide.md) and the [case study](docs/case-study.md): a PassRole escalation found, explained and verified fixed.
> * A full Playwright journey runs in CI: account → preflight → typed confirmation → run → finding detail → attack path → compare → export.
> * Exports also include a [`finding-exchange v1`](contracts/finding-exchange/v1/README.md) document for ControlRoom. It is validated against the vendored contract schema.
> * Trivy scans every image the stack runs. The database image is hardened (Postgres 17.11, patched packages, no `gosu`, non-root).
>
> ![Attack path: step list and graph view](docs/screenshots/attack-path.png)
>
> **Earlier, M6 (snapshot comparison and reports).**
> * Compare two runs of the same AWS account. Findings are classed by fingerprint as new, persisting, resolved, or **not re-assessed** when coverage was missing. Paths are new, persisting or resolved, and inventory changes are listed. Warnings appear for a different mode, rule pack, region scope or data source.
> * `report.json` and `report.md` are built only from stored rows. They state scope, the UTC collection time, the rule pack, coverage and collection errors, findings (observed apart from inferred), paths, the comparison and the limitations, with the synthetic label.
> * Every value passes the secret redactor, Markdown escapes all stored text, and downloads are attachments with `default-src 'none'`. Each export is audited.
> * The Overview shows the latest run's metrics, each linking to its records. The Reports page offers both downloads and the comparison view.
>
> **Earlier, M5 (attack-path graph).**
> * Each run builds a typed graph. **Observed** edges (membership, attached policies, trust, bucket grants) cite the collected document. **Inferred** edges (admin-equivalent, PassRole, assume, read/write, public access) name their rule and assumptions ([ADR-008](docs/adr/008-attack-path-graph.md)).
> * A bounded search (depth 6, 50 paths, 20,000 edges) finds paths from users, external accounts and `*` to the account administrator and to sensitive or public buckets. Every step is explained in one templated sentence, and a path's confidence is its weakest step.
> * The golden paths for s1–s4 are exact, and s6 produces none of them. A generated account with 2,000 principals stays within the bounds in under 10 seconds.
> * The UI's primary view is an accessible step list. The optional graph view (React Flow) draws observed edges solid and inferred edges dashed, always with text labels.
>
> **Earlier, M4 (policy evaluator, rules, findings).**
> * Rule pack 1.0.0 has 8 rules: wildcard admin, risky PassRole, broad trust, public S3, bucket encryption, CloudTrail, plus the stale-key and password-policy hygiene rules. Every run stores the pack version and a SHA-256 of its rule IDs and versions.
> * Every finding keeps **observed facts** apart from **inferences**. Each fact cites the item, JSON pointer, source API call and collection time. Each inference lists its assumptions, and confidence is lowered when conditions or boundaries are present ([ADR-007](docs/adr/007-conservative-policy-evaluator.md)).
> * A rule whose input was not collected reports `not_assessed` with the reason, never `passed`. In s5, the bucket whose Block Public Access and policy reads were denied is listed as not assessed.
> * Golden findings for all six scenarios. s4 detects the public bucket and the CloudTrail gaps.
> * Remediation is prose plus example JSON. There is no "fix" action.
>
> **Earlier, M3 (read-only AWS adapter).**
> * AWS mode is off unless the operator enables it with an account allowlist and the `docker-compose.aws.yml` override.
> * CloudScope assumes the target role with a **read-only session policy** (the same document as the [documented policy](docs/aws/cloudscope-readonly-policy.json), generated from the allowlist), an ExternalId and a 900-second session.
> * A botocore hook refuses any non-allowlisted operation before signing.
> * The preflight shows the real assumed-role identity, and a mismatch refuses the run.
> * Verified against botocore Stubber responses built from the synthetic scenarios, never a live account. AWS mode yields exactly the same inventory as fixture mode for the same data. See [docs/aws/aws-mode.md](docs/aws/aws-mode.md).
>
> **Earlier, M2 (fixture collection and inventory).**
> * Six synthetic scenarios (boto3 response shape) run through the real collector and normaliser, offline and with no credentials. The account ID and role come from the scenario. A run needs a preflight under 10 minutes old and the typed account ID.
> * Every call is recorded. Denied, throttled, truncated or unrecorded calls are coverage gaps, and the data behind them is "unknown", never "absent".
> * Uploaded bundles are untrusted: size, depth and NUL limits, a closed schema, the read-only operation allowlist, caps, and a secret-shape scan.
> * Access key IDs are never stored, only their last 4 characters plus an HMAC. Account deletion uses the preview, typed-confirmation and audit protocol.
>
> **Earlier, M1 (workspaces, isolation, audit).**
> * Users are created by the CLI, with cookie sessions, HMAC CSRF, an Origin allowlist, Argon2id and login rate limits.
> * Workspaces have a viewer < analyst < owner ladder, enforced server-side on every route. An authorisation matrix covers every route against 6 caller types, with no existence oracle.
> * The audit trail is append-only.
> * **Destructive actions follow a protocol** (ADR-009): a dry-run preview shows the exact impact and issues a 5-minute token bound to the user, the resource and that impact. Confirming needs the token and a typed confirmation. Member removal is the first action to use it.
>
> **Earlier, M0 (foundation and read-only guardrails).**
> * **Offline stack:** the compose stack runs with no internet egress for the API. CI proves this with connection probes plus a positive control.
> * **Read-only by construction:** this is enforced before any AWS code exists.
>   * A static guard (an AST test plus Semgrep rules, each proven against planted violations) bans write-style SDK calls, `boto3`/`botocore` imports outside `app/collector/aws/`, `endpoint_url=` overrides and `boto3.resource`.
>   * A route-inventory test fails on any unclassified or remediation-named route.
> * **Other foundations:** configuration is validated fail-fast (AWS mode off unless the operator enables it with an account allowlist), health and readiness probes, redaction that covers AWS key, session-token, signature and PEM shapes, the owner/runtime database-role split, and a hardened compose stack.
>
> Out of scope for the MVP: live CloudTrail analysis, credential reports, scheduling, SSO and a hosted demo (PLAN §0) ([PLAN.md](PLAN.md)). All data is synthetic, and CloudScope never touches a cloud account unless an operator explicitly configures AWS mode.

## Quick start

You need Docker with Compose v2.

```bash
cp .env.example .env
# Fill in every empty value. Generate each secret with:
#   python -c "import secrets; print(secrets.token_urlsafe(48))"
docker compose up -d --build
curl http://127.0.0.1:8080/api/readyz
# {"status":"ready","checks":{"database":"ok"}}
curl http://127.0.0.1:8080/api/capabilities
# {"read_only":true,"default_mode":"fixture","aws_mode":"disabled"}
```

Open <http://127.0.0.1:8080>.

## Read-only, in layers (ADR-003)

| Layer | Control | Status |
|---|---|---|
| L1 Credentials | Documented target-role policy with only explicit `Get*`/`List*`/`Describe*` actions | ✅ M3 |
| L2 Session policy | `AssumeRole` passes the same policy inline, so effective permissions are the intersection | ✅ M3 |
| L3 SDK hook | A botocore hook refuses any operation not on the allowlist, before signing | ✅ M3 |
| L4 Static | `tests/security/test_static_readonly.py` and `.semgrep/readonly.yml`, both proven on planted violations | ✅ M0 |
| L5 API surface | `tests/security/test_route_inventory.py`: every route classified; none can change cloud state | ✅ M0 |
| L6 Network | The default stack has no egress; AWS mode needs an explicit override file | ✅ M0 (CI probes) |

## Development

```bash
cd api && uv sync && uv run pytest            # integration tests need TEST_DATABASE_URL
cd web && pnpm install && pnpm test && pnpm e2e
```

Docs: [threat model](docs/threat-model.md), [architecture](docs/architecture.md), [ADRs](docs/adr/), [wireframes](docs/wireframes.md), [limitations](docs/limitations.md).
