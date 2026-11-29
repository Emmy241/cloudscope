# ADR-004: Separate owner and runtime database roles from day one

Status: Accepted (M0). Date: 2026-11-28. Carried over from APIShield ADR-004 (where the split was added late, at M7) via AgentGuard. Here it exists before any table does.

## Context
The audit trail must be append-only. Triggers alone aren't enough, because the table owner can disable them. If the API connects as the owner, a compromised API can rewrite history or change the schema.

## Decision
* **The owner** (`POSTGRES_USER`) is used only by the one-shot `migrate` service. It runs `alembic upgrade head`, then `python -m app.cli provision-app-role`.
* **The runtime role** (`CLOUDSCOPE_APP_DB_USER`, default `cloudscope_app`) is the API's only database identity:
  * attributes `NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS`;
  * DML on application tables only, and owns nothing;
  * no `CREATE` on the schema (also revoked from `PUBLIC`);
  * `SELECT` only on `alembic_version`;
  * from M1, `SELECT, INSERT` only on `audit_events`.
* **Re-provisioning** is idempotent and runs after every migration, so grants follow the schema. Restrictions apply to whichever tables exist at that point. Re-running it with a new password rotates the password.
* **No owner secret in the API:** the API container receives a blank `POSTGRES_PASSWORD`.

## Consequences
* `test_db_roles.py` proves that `CREATE`, `DROP`, `ALTER`, writes to `alembic_version`, creating roles or schemas, and self-escalation are all refused. CI repeats this against the live stack.
* There is one more secret to manage (`CLOUDSCOPE_APP_DB_PASSWORD`).
