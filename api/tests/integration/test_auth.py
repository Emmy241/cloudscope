"""Authentication, session lifecycle, CSRF and origin checks (ADR-002)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, update

from app.main import create_app
from app.models import Session
from app.security.tokens import SESSION_COOKIE, hash_session_token
from tests.conftest import make_settings
from tests.integration.conftest import ORIGIN, PASSWORD, Actor, World

pytestmark = pytest.mark.integration

LOGIN = "/api/auth/login"


def _set_cookie(resp) -> str:  # type: ignore[no-untyped-def]
    return ";".join(resp.headers.get_list("set-cookie"))


# --- login -------------------------------------------------------------------------------


def test_login_sets_hardened_session_cookie(world: World) -> None:
    user = world.user("alice")
    resp = world.client().post(LOGIN, json={"email": user.email, "password": PASSWORD})
    assert resp.status_code == 200
    cookie = _set_cookie(resp)
    assert f"{SESSION_COOKIE}=" in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=strict" in cookie
    assert "Path=/api" in cookie
    body = resp.json()
    assert body["user"]["email"] == user.email
    assert len(body["csrf_token"]) == 64
    assert "password" not in resp.text.lower()


def test_cookie_secure_flag_follows_config(world: World, pg_settings) -> None:  # type: ignore[no-untyped-def]
    user = world.user("alice")
    secure_app = create_app(
        make_settings(
            database_url=pg_settings.database_url.get_secret_value(), session_cookie_secure=True
        ),
        database=world.database,
    )
    with TestClient(secure_app) as c:
        resp = c.post(LOGIN, json={"email": user.email, "password": PASSWORD})
    assert "Secure" in _set_cookie(resp)


def test_email_is_case_insensitive(world: World) -> None:
    world.user("alice")
    resp = world.client().post(
        LOGIN, json={"email": "ALICE@Test.CloudScope.Local", "password": PASSWORD}
    )
    assert resp.status_code == 200


def test_failures_are_indistinguishable(world: World) -> None:
    alice = world.user("alice")
    world.user("dormant", active=False)
    c = world.client()
    wrong_pw = c.post(LOGIN, json={"email": alice.email, "password": "Wrong-password-123"})
    unknown = c.post(LOGIN, json={"email": "nobody@test.cloudscope.local", "password": PASSWORD})
    inactive = c.post(LOGIN, json={"email": "dormant@test.cloudscope.local", "password": PASSWORD})
    assert wrong_pw.status_code == unknown.status_code == inactive.status_code == 401
    assert wrong_pw.json() == unknown.json() == inactive.json()
    assert SESSION_COOKIE not in _set_cookie(wrong_pw)


def test_login_rejects_unknown_fields(world: World) -> None:
    user = world.user("alice")
    resp = world.client().post(
        LOGIN, json={"email": user.email, "password": PASSWORD, "role": "owner"}
    )
    assert resp.status_code == 422


# --- rate limiting -----------------------------------------------------------------------


def test_login_rate_limited_even_with_correct_password(world: World) -> None:
    user = world.user("alice")
    c = world.client()
    for _ in range(5):
        assert (
            c.post(LOGIN, json={"email": user.email, "password": "Wrong-pass-0000"}).status_code
            == 401
        )
    blocked = c.post(LOGIN, json={"email": user.email, "password": PASSWORD})
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) >= 1
    assert SESSION_COOKIE not in _set_cookie(blocked)


def test_rate_limit_is_per_account_before_ip_limit(world: World) -> None:
    alice, bob = world.user("alice"), world.user("bob")
    c = world.client()
    for _ in range(5):
        c.post(LOGIN, json={"email": alice.email, "password": "Wrong-pass-0000"})
    assert c.post(LOGIN, json={"email": bob.email, "password": PASSWORD}).status_code == 200


def test_ip_limit_stops_password_spraying(world: World) -> None:
    c = world.client()
    statuses = [
        c.post(
            LOGIN, json={"email": f"user{i}@test.cloudscope.local", "password": "Spray-pass-0000"}
        ).status_code
        for i in range(31)
    ]
    assert statuses[:30] == [401] * 30
    assert statuses[30] == 429


def test_successful_login_resets_account_counter(world: World) -> None:
    user = world.user("alice")
    c = world.client()
    for _ in range(4):
        c.post(LOGIN, json={"email": user.email, "password": "Wrong-pass-0000"})
    assert c.post(LOGIN, json={"email": user.email, "password": PASSWORD}).status_code == 200
    for _ in range(4):
        assert (
            c.post(LOGIN, json={"email": user.email, "password": "Wrong-pass-0000"}).status_code
            == 401
        )


# --- session lifecycle -------------------------------------------------------------------


def test_session_endpoint_requires_login(world: World) -> None:
    assert world.client().get("/api/auth/session").status_code == 401


def test_session_endpoint_returns_user_and_csrf(world: World) -> None:
    alice = world.actor("alice")
    resp = alice.get("/api/auth/session")
    assert resp.status_code == 200
    assert resp.json()["user"]["id"] == str(alice.id)
    assert resp.json()["csrf_token"] == alice.csrf


def test_only_token_hash_is_stored(world: World) -> None:
    alice = world.actor("alice")
    token = alice.client.cookies[SESSION_COOKIE]
    with world.database.session_factory() as db:
        stored = db.scalars(select(Session.token_hash)).all()
    assert token not in stored
    assert hash_session_token(token) in stored


def test_logout_invalidates_session_server_side(world: World) -> None:
    alice = world.actor("alice")
    token = alice.client.cookies[SESSION_COOKIE]
    assert alice.post("/api/auth/logout").status_code == 204
    replay = world.client()
    replay.cookies.set(SESSION_COOKIE, token, path="/api")
    assert replay.get("/api/auth/session").status_code == 401


def test_login_rotates_session_and_kills_old_one(world: World) -> None:
    alice = world.actor("alice")
    old_token = alice.client.cookies[SESSION_COOKIE]
    resp = alice.client.post(LOGIN, json={"email": alice.user.email, "password": PASSWORD})
    new_token = resp.cookies[SESSION_COOKIE]
    assert new_token != old_token
    replay = world.client()
    replay.cookies.set(SESSION_COOKIE, old_token, path="/api")
    assert replay.get("/api/auth/session").status_code == 401


def test_attacker_planted_cookie_is_not_adopted(world: World) -> None:
    user = world.user("alice")
    c = world.client()
    c.cookies.set(SESSION_COOKIE, "attacker-chosen-session-value", path="/api")
    resp = c.post(LOGIN, json={"email": user.email, "password": PASSWORD})
    assert resp.cookies[SESSION_COOKIE] != "attacker-chosen-session-value"


@pytest.mark.parametrize("cookie", ["", "garbage", "x" * 500, "eyJhbGciOiJub25lIn0.e30."])
def test_invalid_cookie_rejected(world: World, cookie: str) -> None:
    c = world.client()
    c.cookies.set(SESSION_COOKIE, cookie, path="/api")
    assert c.get("/api/auth/session").status_code == 401


@pytest.mark.parametrize(
    "column", [Session.expires_at, Session.last_seen_at], ids=["absolute", "idle"]
)
def test_expired_session_rejected_and_deleted(world: World, column) -> None:  # type: ignore[no-untyped-def]
    alice = world.actor("alice")
    with world.database.session_factory() as db:
        db.execute(update(Session).values({column: datetime.now(UTC) - timedelta(days=2)}))
        db.commit()
    assert alice.get("/api/auth/session").status_code == 401
    with world.database.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(Session)) == 0


def test_deactivated_user_loses_existing_session(world: World) -> None:
    alice = world.actor("alice")
    with world.database.session_factory() as db:
        user = db.get(type(alice.user), alice.id)
        assert user is not None
        user.is_active = False
        db.commit()
    assert alice.get("/api/auth/session").status_code == 401


# --- CSRF and origin ---------------------------------------------------------------------


@pytest.fixture
def owner_with_workspace(world: World) -> tuple[Actor, str, str]:
    """An owner actor, their workspace ID and the members URL used as the unsafe request."""
    alice = world.actor("alice")
    world.user("newcomer")
    workspace = world.workspace("acme", alice.user)
    return alice, str(workspace.id), f"/api/workspaces/{workspace.id}/members"


NEWCOMER = {"email": "newcomer@test.cloudscope.local", "role": "viewer"}


def test_unsafe_request_without_csrf_rejected(owner_with_workspace: tuple[Actor, str, str]) -> None:
    alice, _, url = owner_with_workspace
    resp = alice.client.post(url, json=NEWCOMER)
    assert resp.status_code == 403
    assert "CSRF" in resp.json()["detail"]


def test_unsafe_request_with_wrong_csrf_rejected(
    owner_with_workspace: tuple[Actor, str, str],
) -> None:
    alice, _, url = owner_with_workspace
    resp = alice.client.post(url, json=NEWCOMER, headers={"X-CSRF-Token": "0" * 64})
    assert resp.status_code == 403


def test_csrf_token_from_another_session_rejected(
    world: World, owner_with_workspace: tuple[Actor, str, str]
) -> None:
    alice, _, url = owner_with_workspace
    bob = world.actor("bob")
    resp = alice.client.post(url, json=NEWCOMER, headers={"X-CSRF-Token": bob.csrf})
    assert resp.status_code == 403


def test_logout_requires_csrf(world: World) -> None:
    alice = world.actor("alice")
    assert alice.client.post("/api/auth/logout").status_code == 403
    assert alice.get("/api/auth/session").status_code == 200


def test_valid_csrf_accepted(owner_with_workspace: tuple[Actor, str, str]) -> None:
    alice, _, url = owner_with_workspace
    assert alice.post(url, json=NEWCOMER).status_code == 201


def test_foreign_origin_login_rejected(world: World) -> None:
    user = world.user("alice")
    resp = world.client().post(
        LOGIN,
        json={"email": user.email, "password": PASSWORD},
        headers={"Origin": "https://evil.example"},
    )
    assert resp.status_code == 403
    assert SESSION_COOKIE not in _set_cookie(resp)


def test_allowed_origin_login_accepted(world: World) -> None:
    user = world.user("alice")
    resp = world.client().post(
        LOGIN, json={"email": user.email, "password": PASSWORD}, headers={"Origin": ORIGIN}
    )
    assert resp.status_code == 200


def test_foreign_origin_rejected_even_with_valid_csrf(
    owner_with_workspace: tuple[Actor, str, str],
) -> None:
    alice, _, url = owner_with_workspace
    resp = alice.client.post(
        url,
        json=NEWCOMER,
        headers={"X-CSRF-Token": alice.csrf, "Origin": "https://evil.example"},
    )
    assert resp.status_code == 403


def test_password_never_logged(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    user = world.user("alice")
    c = world.client()
    c.post(LOGIN, json={"email": user.email, "password": "Wrong-pass-zz99"})
    c.post(LOGIN, json={"email": user.email, "password": PASSWORD})
    out = capsys.readouterr()
    assert PASSWORD not in out.err + out.out
    assert "Wrong-pass-zz99" not in out.err + out.out
