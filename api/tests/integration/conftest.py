from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.config import Settings
from app.db import Database
from app.main import create_app
from app.models import User, Workspace, WorkspaceRole
from app.services import auth as auth_service
from app.services import workspaces as workspace_service
from tests.conftest import make_settings

API_ROOT = Path(__file__).resolve().parents[2]
PASSWORD = "Integration-Test-Pw-2026"  # gitleaks:allow (fake, test-only)
ORIGIN = "http://127.0.0.1:8080"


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
    # audit_events is append-only (TRUNCATE is blocked by trigger), so it is left in place;
    # tests scope their audit assertions by the IDs they create.
    with migrated.engine.begin() as conn:
        conn.execute(text("TRUNCATE users, sessions, workspaces, workspace_members CASCADE"))
    return migrated


@pytest.fixture
def app(pg_settings: Settings, database: Database) -> FastAPI:
    return create_app(pg_settings, database=database)


@dataclass
class Actor:
    user: User
    client: TestClient
    csrf: str

    @property
    def id(self) -> uuid.UUID:
        return self.user.id

    def headers(self) -> dict[str, str]:
        return {"X-CSRF-Token": self.csrf}

    def get(self, path: str) -> httpx.Response:
        resp: httpx.Response = self.client.get(path)
        return resp

    def post(
        self, path: str, json: object = None, headers: dict[str, str] | None = None
    ) -> httpx.Response:
        resp: httpx.Response = self.client.post(
            path, json=json, headers={**self.headers(), **(headers or {})}
        )
        return resp

    def patch(self, path: str, json: object = None) -> httpx.Response:
        resp: httpx.Response = self.client.patch(path, json=json, headers=self.headers())
        return resp

    def delete(self, path: str, json: object = None) -> httpx.Response:
        resp: httpx.Response = self.client.request(
            "DELETE", path, json=json, headers=self.headers()
        )
        return resp

    def remove_member(self, member_url: str) -> httpx.Response:
        """The full destructive-action protocol (ADR-009): preview, then confirm with the
        returned token and the typed email. Returns the preview's response if it refuses."""
        preview = self.post(f"{member_url}/delete-preview")
        if preview.status_code != 200:
            return preview
        body = preview.json()
        return self.delete(
            member_url,
            json={"confirm_token": body["confirm_token"], "confirm": body["confirm_with"]},
        )


class World:
    """Creates users, workspaces and logged-in actors, each actor with its own cookie jar."""

    def __init__(self, app: FastAPI, database: Database) -> None:
        self.app = app
        self.database = database
        self._clients: list[TestClient] = []

    def client(self) -> TestClient:
        c = TestClient(self.app, raise_server_exceptions=False)
        c.__enter__()
        self._clients.append(c)
        return c

    def user(self, name: str, *, active: bool = True) -> User:
        with self.database.session_factory() as db:
            user = auth_service.register_user(
                db,
                email=f"{name}@test.cloudscope.local",
                display_name=name.title(),
                password=PASSWORD,
            )
            if not active:
                user.is_active = False
                db.commit()
            return user

    def login(self, user: User) -> Actor:
        c = self.client()
        resp = c.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
        assert resp.status_code == 200, resp.text
        return Actor(user=user, client=c, csrf=resp.json()["csrf_token"])

    def actor(self, name: str) -> Actor:
        return self.login(self.user(name))

    def workspace(self, slug: str, owner: User) -> Workspace:
        with self.database.session_factory() as db:
            return workspace_service.create(db, name=slug.title(), slug=slug, owner=owner)

    def add_member(self, workspace: Workspace, user: User, role: WorkspaceRole) -> None:
        with self.database.session_factory() as db:
            owner_id = db.scalar(
                text(
                    "SELECT user_id FROM workspace_members "
                    "WHERE workspace_id = :t AND role = 'owner' "
                    "LIMIT 1"
                ),
                {"t": workspace.id},
            )
            owner = db.get(User, owner_id)
            assert owner is not None
            workspace_service.add_member(
                db, actor=owner, workspace=workspace, email=user.email, role=role
            )

    def close(self) -> None:
        for c in self._clients:
            c.__exit__(None, None, None)


@pytest.fixture
def world(app: FastAPI, database: Database) -> Iterator[World]:
    w = World(app, database)
    yield w
    w.close()
