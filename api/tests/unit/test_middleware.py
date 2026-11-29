from __future__ import annotations

import json
import logging

import pytest
from fastapi.testclient import TestClient

from app.config import AppEnv
from app.main import create_app
from app.middleware import SECURITY_HEADERS, resolve_request_id
from tests.conftest import FakeDatabase, make_settings


def test_security_headers_present(client: TestClient) -> None:
    resp = client.get("/api/healthz")
    for key, value in SECURITY_HEADERS.items():
        assert resp.headers[key] == value


def test_request_id_generated(client: TestClient) -> None:
    resp = client.get("/api/healthz")
    assert len(resp.headers["x-request-id"]) == 36


def test_valid_request_id_propagated(client: TestClient) -> None:
    resp = client.get("/api/healthz", headers={"X-Request-ID": "abc-12345678"})
    assert resp.headers["x-request-id"] == "abc-12345678"


@pytest.mark.parametrize(
    "bad", ["short", "a" * 65, "abc 12345678", "abc\\r\\nInjected: yes", "<script>alert(1)"]
)
def test_unsafe_request_id_replaced(bad: str) -> None:
    assert resolve_request_id(bad) != bad


def test_unhandled_error_is_generic_and_keeps_headers(fake_db: FakeDatabase) -> None:
    app = create_app(make_settings(), database=fake_db)

    @app.get("/api/boom")
    def boom() -> None:
        raise RuntimeError("internal detail: password=hunter2")

    with TestClient(app, raise_server_exceptions=False) as c:
        resp = c.get("/api/boom", headers={"X-Request-ID": "req-boom-0001"})
    assert resp.status_code == 500
    assert resp.json() == {"detail": "Internal server error", "request_id": "req-boom-0001"}
    assert "hunter2" not in resp.text
    assert "Traceback" not in resp.text
    assert resp.headers["X-Content-Type-Options"] == "nosniff"


def test_validation_errors_do_not_echo_input(fake_db: FakeDatabase) -> None:
    app = create_app(make_settings(), database=fake_db)

    @app.get("/api/echo")
    def echo(n: int) -> int:
        return n

    with TestClient(app) as c:
        resp = c.get("/api/echo", params={"n": "secret-value-xyz"})
    assert resp.status_code == 422
    assert "secret-value-xyz" not in resp.text


def test_access_log_is_json_without_query_or_auth(
    client: TestClient, capsys: pytest.CaptureFixture[str]
) -> None:
    client.get(
        "/api/healthz?token=leaky-query-token",
        headers={"Authorization": "Bearer leaky-header-token", "X-Request-ID": "req-log-0001"},
    )
    out = capsys.readouterr().err
    lines = [json.loads(line) for line in out.splitlines() if line.startswith("{")]
    access = [line for line in lines if line["logger"] == "cloudscope.access"]
    assert access, out
    entry = access[-1]
    assert entry["path"] == "/api/healthz"
    assert entry["status"] == 200
    assert entry["request_id"] == "req-log-0001"
    assert "leaky-query-token" not in out
    assert "leaky-header-token" not in out


def test_log_extras_are_redacted(capsys: pytest.CaptureFixture[str]) -> None:
    create_app(make_settings(), database=FakeDatabase())  # configures logging
    logging.getLogger("cloudscope.test").info(
        "login attempt password=hunter2", extra={"api_key": "k-999", "user": "alice"}
    )
    out = capsys.readouterr().err
    assert "hunter2" not in out
    assert "k-999" not in out
    assert "alice" in out


def test_docs_disabled_in_production(fake_db: FakeDatabase) -> None:
    app = create_app(
        make_settings(
            app_env=AppEnv.PRODUCTION,
            session_cookie_secure=True,
            allowed_origins=["https://cloudscope.example"],
        ),
        database=fake_db,
    )
    with TestClient(app) as c:
        assert c.get("/api/docs").status_code == 404
        assert c.get("/api/openapi.json").status_code == 404
