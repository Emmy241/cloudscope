"""The least-privilege runtime role (ADR-004) exists from M0: it can connect and read the
schema version, but cannot create, alter or drop anything, or escalate itself. Audit-trail
append-only checks join this file in M1 when the audit table arrives."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import Engine, create_engine, make_url, text
from sqlalchemy.exc import DBAPIError, OperationalError, ProgrammingError

from app.config import Settings
from app.db import Database
from app.db_roles import RoleConfigError, provision_app_role
from app.main import create_app

pytestmark = pytest.mark.integration

ROLE = "cloudscope_app_test"
ROLE_PASSWORD = "App-Role-Password-For-Tests-01"  # gitleaks:allow (fake, test-only)


def role_url(settings: Settings, password: str = ROLE_PASSWORD) -> str:
    url = make_url(settings.database_url.get_secret_value())
    return url.set(username=ROLE, password=password).render_as_string(hide_password=False)


@pytest.fixture
def app_engine(database: Database, pg_settings: Settings) -> Iterator[Engine]:
    provision_app_role(database.engine, ROLE, ROLE_PASSWORD)
    engine = create_engine(role_url(pg_settings))
    yield engine
    engine.dispose()


def test_application_is_ready_as_the_runtime_role(
    app_engine: Engine, pg_settings: Settings
) -> None:
    settings = pg_settings.model_copy(update={"database_url": SecretStr(role_url(pg_settings))})
    database = Database(settings)
    app = create_app(settings, database=database)
    with TestClient(app) as c:
        assert c.get("/api/readyz").status_code == 200
    with app_engine.connect() as conn:
        assert conn.execute(text("SELECT current_user")).scalar() == ROLE
        assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar() == "0001"


@pytest.mark.parametrize(
    "statement",
    [
        "CREATE TABLE attacker_table (id int)",
        "DROP TABLE alembic_version",
        "ALTER TABLE alembic_version ADD COLUMN x int",
        "UPDATE alembic_version SET version_num = '0000'",
        "DELETE FROM alembic_version",
        "INSERT INTO alembic_version VALUES ('9999')",
        "TRUNCATE alembic_version",
        "ALTER ROLE cloudscope_app_test SUPERUSER",
        "ALTER ROLE cloudscope_app_test CREATEROLE",
        "CREATE ROLE attacker LOGIN",
        "CREATE SCHEMA attacker",
    ],
)
def test_runtime_role_cannot_change_schema_or_escalate(app_engine: Engine, statement: str) -> None:
    with app_engine.connect() as conn:
        with pytest.raises((ProgrammingError, DBAPIError)) as excinfo:
            conn.execute(text(statement))
            conn.commit()
        message = str(excinfo.value).lower()
        assert "permission denied" in message or "must be" in message


def test_role_attributes_are_minimal(app_engine: Engine, database: Database) -> None:
    with database.engine.connect() as conn:
        row = conn.execute(
            text(
                "SELECT rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls, "
                "rolinherit "
                "FROM pg_roles WHERE rolname = :r"
            ),
            {"r": ROLE},
        ).one()
    assert tuple(row) == (False, False, False, False, False, False)


def test_runtime_role_owns_nothing(app_engine: Engine, database: Database) -> None:
    with database.engine.connect() as conn:
        owned = conn.execute(
            text(
                "SELECT count(*) FROM pg_class c JOIN pg_roles r ON r.oid = c.relowner "
                "WHERE r.rolname = :r"
            ),
            {"r": ROLE},
        ).scalar()
    assert owned == 0


def test_provisioning_is_idempotent_and_rotates_password(
    database: Database, pg_settings: Settings
) -> None:
    provision_app_role(database.engine, ROLE, ROLE_PASSWORD)
    new_password = "Rotated-App-Role-Password-02"  # gitleaks:allow (fake)
    provision_app_role(database.engine, ROLE, new_password)
    with create_engine(role_url(pg_settings, new_password)).connect() as conn:
        assert conn.execute(text("SELECT current_user")).scalar() == ROLE
    old = create_engine(role_url(pg_settings, ROLE_PASSWORD))
    with pytest.raises(OperationalError):
        old.connect()
    old.dispose()
    provision_app_role(database.engine, ROLE, ROLE_PASSWORD)  # restore for other tests


@pytest.mark.parametrize(
    ("role", "password"), [("Bad-Name", ROLE_PASSWORD), ("x; drop", ROLE_PASSWORD), (ROLE, "short")]
)
def test_provisioning_rejects_unsafe_input(database: Database, role: str, password: str) -> None:
    with pytest.raises(RoleConfigError):
        provision_app_role(database.engine, role, password)
