"""Least-privilege runtime database role (threat model T11/T12, ADR-004).

Migrations run as the database owner. The API then connects as a separate role that:
* can SELECT/INSERT/UPDATE/DELETE application rows,
* can only SELECT and INSERT ``audit_events`` (no UPDATE, DELETE or TRUNCATE),
* can only read ``alembic_version``,
* owns nothing, so it cannot ALTER tables, DISABLE TRIGGERs, DROP or CREATE objects,
* has no superuser, createdb, createrole or replication rights.

``provision_app_role`` is idempotent and is re-run after every migration (compose ``migrate``
service), so grants always cover the current schema and password rotation is one re-run.
"""

from __future__ import annotations

import re

from psycopg import sql
from sqlalchemy import Engine

ROLE_NAME = re.compile(r"^[a-z_][a-z0-9_]{2,62}$")
MIN_PASSWORD_LENGTH = 16
APPEND_ONLY_TABLES = ("audit_events",)
READ_ONLY_TABLES = ("alembic_version",)


class RoleConfigError(ValueError):
    pass


def provision_app_role(owner_engine: Engine, role: str, password: str) -> None:
    if not ROLE_NAME.fullmatch(role):
        raise RoleConfigError("role name must be lowercase letters, digits and underscores")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise RoleConfigError(f"role password must be at least {MIN_PASSWORD_LENGTH} characters")

    ident = sql.Identifier(role)
    attributes = sql.SQL(
        "LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS"
    )
    with owner_engine.connect() as conn:
        raw = conn.connection.dbapi_connection
        assert raw is not None  # noqa: S101 - SQLAlchemy always provides it for psycopg
        with raw.cursor() as cur:  # type: ignore[attr-defined]
            cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,))
            verb = "ALTER ROLE {} WITH " if cur.fetchone() else "CREATE ROLE {} WITH "
            cur.execute(
                sql.SQL(verb).format(ident)
                + attributes
                + sql.SQL(" PASSWORD {}").format(sql.Literal(password))
            )
            cur.execute("SELECT current_database()")
            database = cur.fetchone()[0]
            # Restrictions apply only to tables that exist at this migration level (the audit
            # table arrives in M1); provisioning re-runs after every migration.
            cur.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
            existing = {row[0] for row in cur.fetchall()}
            append_only = [t for t in APPEND_ONLY_TABLES if t in existing]
            read_only = [t for t in READ_ONLY_TABLES if t in existing]
            statements = [
                sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                    sql.Identifier(database), ident
                ),
                sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(ident),
                sql.SQL("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {}").format(ident),
                sql.SQL(
                    "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {}"
                ).format(ident),
                *(
                    sql.SQL("REVOKE UPDATE, DELETE, TRUNCATE ON {} FROM {}").format(
                        sql.Identifier(t), ident
                    )
                    for t in append_only
                ),
                *(
                    sql.SQL("REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON {} FROM {}").format(
                        sql.Identifier(t), ident
                    )
                    for t in read_only
                ),
                sql.SQL("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {}").format(
                    ident
                ),
                sql.SQL("REVOKE CREATE ON SCHEMA public FROM {}").format(ident),
                # PostgreSQL < 15 grants CREATE on public to PUBLIC; never rely on the default.
                sql.SQL("REVOKE CREATE ON SCHEMA public FROM PUBLIC"),
            ]
            for statement in statements:
                cur.execute(statement)
        raw.commit()
