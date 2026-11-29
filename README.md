# CloudScope — Cloud Identity & Attack Path Analyzer

A **read-only** AWS analyser. It inventories IAM identities, policies and selected resource exposure, then produces explainable findings and identity-to-resource attack paths. Every conclusion separates what was **observed** from what was **inferred**.

> **Status: M3 (read-only AWS adapter).**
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
> Accounts, collection, rules and attack paths arrive in M2–M7 ([PLAN.md](PLAN.md)). All data is synthetic, and CloudScope never touches a cloud account unless an operator explicitly configures AWS mode.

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
