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
