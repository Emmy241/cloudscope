from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config

from app.config import Settings
from app.db import Database
from tests.conftest import make_settings

API_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="session")
def pg_settings() -> Settings:
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        if os.environ.get("CI"):
            pytest.fail("TEST_DATABASE_URL must be set in CI; integration tests may not be skipped")
        pytest.skip("TEST_DATABASE_URL not set (needs PostgreSQL)")
    return make_settings(database_url=url)


def alembic_config(url: str) -> Config:
    cfg = Config(str(API_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(API_ROOT / "migrations"))
    cfg.attributes["database_url"] = url
    return cfg


@pytest.fixture(scope="session")
def migrated(pg_settings: Settings) -> Iterator[Database]:
    cfg = alembic_config(pg_settings.database_url.get_secret_value())
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
    database = Database(pg_settings)
    yield database
    database.dispose()


@pytest.fixture
def database(migrated: Database) -> Database:
    return migrated
