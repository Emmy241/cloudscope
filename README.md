# CloudScope — Cloud Identity & Attack Path Analyzer

A **read-only** AWS analyser. It inventories IAM identities, policies and selected resource exposure, then produces explainable findings and identity-to-resource attack paths. Every conclusion separates what was **observed** from what was **inferred**.

![Attack path: step list and graph view](docs/screenshots/attack-path.png)

## What it does

* **Finds attack paths** from users, external accounts and the public to the account administrator and to sensitive or public S3 buckets, and explains every step.
* **Runs 8 rules** covering wildcard admin, risky PassRole, broad trust, public S3, bucket encryption, CloudTrail, stale keys and password policy.
* **Shows its evidence.** Each observed fact cites the collected item, source API call and time. Each inference lists its assumptions.
* **Never reports a skipped check as passed.** If data couldn't be collected, the rule says `not_assessed` and why.
* **Compares two runs** of the same account and exports JSON and Markdown reports.

Start with the [case study](docs/case-study.md): a PassRole escalation found, explained and verified fixed. The evidence for each acceptance criterion is in [docs/acceptance.md](docs/acceptance.md).

> The demo uses synthetic data and needs no AWS credentials. AWS mode has been tested against stubbed AWS responses, not a live account. See [limitations](docs/limitations.md).

## Quick start

You need Docker with Compose v2, curl and Python 3. The demo script generates `.env`, starts the stack and seeds synthetic scenarios:

```bash
./scripts/demo.sh
```

Or by hand:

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

Docs: [changelog](CHANGELOG.md), [operator guide](docs/operator-guide.md), [threat model](docs/threat-model.md), [architecture](docs/architecture.md), [ADRs](docs/adr/), [wireframes](docs/wireframes.md), [limitations](docs/limitations.md).
