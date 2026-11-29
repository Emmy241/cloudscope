from __future__ import annotations

from fastapi.testclient import TestClient

from app.main import create_app
from tests.conftest import FakeDatabase, make_settings


def test_healthz_ok(client: TestClient) -> None:
    resp = client.get("/api/healthz")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_readyz_ready_when_db_healthy(client: TestClient) -> None:
    resp = client.get("/api/readyz")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ready", "checks": {"database": "ok"}}


def test_readyz_503_when_db_down_without_leaking(client: TestClient, fake_db: FakeDatabase) -> None:
    fake_db.healthy = False
    resp = client.get("/api/readyz")
    assert resp.status_code == 503
    assert resp.json() == {"status": "unavailable", "checks": {"database": "fail"}}
    assert "hunter2" not in resp.text
    assert "postgresql" not in resp.text


def test_healthz_does_not_depend_on_the_database(client: TestClient, fake_db: FakeDatabase) -> None:
    fake_db.healthy = False
    assert client.get("/api/healthz").status_code == 200


def test_capabilities_read_only_and_aws_disabled_by_default(client: TestClient) -> None:
    assert client.get("/api/capabilities").json() == {
        "read_only": True,
        "default_mode": "fixture",
        "aws_mode": "disabled",
    }


def test_capabilities_report_operator_enabled_aws_mode() -> None:
    settings = make_settings(aws_mode_enabled=True, allowed_aws_account_ids="111122223333")
    with TestClient(create_app(settings, database=FakeDatabase())) as c:
        body = c.get("/api/capabilities").json()
    assert body["aws_mode"] == "enabled" and body["read_only"] is True
