from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.db import Database
from app.main import create_app

# Random-looking test value; never used outside tests.
TEST_SECRET = "t3st-Q8vZ1mK4pR7xW2nB5yL9dF6hJ0cS3gA"  # gitleaks:allow - fake test-only key
TEST_DB_URL = "postgresql+psycopg://cloudscope:pw@127.0.0.1:1/cloudscope"


def make_settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "app_env": "test",
        "database_url": TEST_DB_URL,
        "secret_key": TEST_SECRET,
        "session_cookie_secure": False,
        "run_worker": False,
    }
    values.update(overrides)
    return Settings(**values)  # type: ignore[arg-type]


class FakeDatabase(Database):
    """Database stand-in whose health can be toggled; no network access."""

    def __init__(self, healthy: bool = True) -> None:
        self.healthy = healthy

    def check(self) -> None:
        if not self.healthy:
            raise ConnectionError("db down: postgresql://cloudscope:hunter2@db/x")

    def dispose(self) -> None:
        pass


@pytest.fixture
def fake_db() -> FakeDatabase:
    return FakeDatabase()


@pytest.fixture
def client(fake_db: FakeDatabase) -> Iterator[TestClient]:
    app = create_app(make_settings(), database=fake_db)
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c
