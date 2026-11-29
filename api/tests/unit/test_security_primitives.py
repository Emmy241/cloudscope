from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.config import AppEnv
from app.models import ROLE_PERMISSIONS, Permission, WorkspaceRole
from app.schemas import LoginRequest, MemberAdd
from app.security.passwords import (
    PasswordPolicyError,
    hash_password,
    validate_password,
    verify_password,
)
from app.security.rate_limit import SlidingWindowLimiter
from app.security.tokens import (
    csrf_token_for,
    csrf_token_valid,
    hash_session_token,
    new_session_token,
)
from tests.conftest import make_settings

GOOD_PW = "Unit-Test-Pw-Value-42"  # gitleaks:allow (fake)


# --- passwords ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "password",
    ["short-pw", "x" * 129, "aaaaaaaaaaaaaaaa", "alice@test.local", "alice@test.local-2026"],
)
def test_password_policy_rejects(password: str) -> None:
    with pytest.raises(PasswordPolicyError):
        validate_password(password, email="alice@test.local")


def test_password_policy_accepts_reasonable_password() -> None:
    validate_password(GOOD_PW, email="alice@test.local")


def test_hash_is_argon2id_and_verifies() -> None:
    hashed = hash_password(GOOD_PW)
    assert hashed.startswith("$argon2id$")
    assert GOOD_PW not in hashed
    assert verify_password(hashed, GOOD_PW)
    assert not verify_password(hashed, GOOD_PW + "x")


def test_verify_without_user_is_false_even_for_dummy_password() -> None:
    assert not verify_password(None, "dummy-password-for-timing-equalisation")
    assert not verify_password(None, GOOD_PW)


def test_verify_rejects_overlong_and_corrupt_hash() -> None:
    assert not verify_password(hash_password(GOOD_PW), "x" * 10_000)
    assert not verify_password("not-a-hash", GOOD_PW)


# --- tokens ------------------------------------------------------------------------------


def test_session_tokens_are_random_and_long() -> None:
    tokens = {new_session_token() for _ in range(100)}
    assert len(tokens) == 100
    assert all(len(t) >= 43 for t in tokens)  # 32 bytes base64url


def test_session_hash_is_sha256_hex() -> None:
    assert len(hash_session_token("abc")) == 64
    assert hash_session_token("abc") != hash_session_token("abd")


def test_csrf_bound_to_session_and_secret() -> None:
    a = csrf_token_for("session-a", "secret-1")
    assert csrf_token_valid(a, "session-a", "secret-1")
    assert not csrf_token_valid(a, "session-b", "secret-1")
    assert not csrf_token_valid(a, "session-a", "secret-2")
    assert not csrf_token_valid(None, "session-a", "secret-1")
    assert not csrf_token_valid("", "session-a", "secret-1")


# --- rate limiter ------------------------------------------------------------------------


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_limiter_blocks_after_limit_and_recovers() -> None:
    clock = FakeClock()
    limiter = SlidingWindowLimiter(3, 60, clock=clock)
    for _ in range(3):
        assert limiter.retry_after("ip", "a") == 0
        limiter.hit("ip", "a")
    assert limiter.retry_after("ip", "a") == 60
    clock.now += 30
    assert limiter.retry_after("ip", "a") == 30
    clock.now += 30.1
    assert limiter.retry_after("ip", "a") == 0


def test_limiter_keys_are_independent_and_resettable() -> None:
    limiter = SlidingWindowLimiter(1, 60, clock=FakeClock())
    limiter.hit("ip", "a")
    assert limiter.retry_after("ip", "a") > 0
    assert limiter.retry_after("ip", "b") == 0
    limiter.reset("ip", "a")
    assert limiter.retry_after("ip", "a") == 0


def test_limiter_memory_is_bounded() -> None:
    limiter = SlidingWindowLimiter(5, 60, clock=FakeClock(), max_keys=10)
    for i in range(50):
        limiter.hit("ip", str(i))
    assert len(limiter._events) <= 10


def test_limiter_does_not_hold_raw_keys() -> None:
    limiter = SlidingWindowLimiter(5, 60, clock=FakeClock())
    limiter.hit("10.0.0.1", "alice@test.local")
    assert "alice@test.local" not in repr(limiter._events)


# --- roles and schemas -------------------------------------------------------------------


def test_every_role_can_read_its_workspace() -> None:
    for role in WorkspaceRole:
        assert role.can(Permission.WORKSPACE_READ)


def test_viewer_is_read_only() -> None:
    assert ROLE_PERMISSIONS[WorkspaceRole.VIEWER] == frozenset({Permission.WORKSPACE_READ})


def test_owner_holds_every_permission() -> None:
    assert ROLE_PERMISSIONS[WorkspaceRole.OWNER] == frozenset(Permission)


def test_roles_are_a_strict_ladder() -> None:
    # PLAN §1.13: viewer < analyst < owner; each role holds everything the one below does.
    viewer, analyst, owner = (ROLE_PERMISSIONS[r] for r in WorkspaceRole)
    assert viewer < analyst < owner
    assert viewer == {Permission.WORKSPACE_READ}
    assert analyst == {Permission.WORKSPACE_READ, Permission.ANALYSIS_RUN}


def test_only_owners_manage_members_read_audit_or_delete_data() -> None:
    for perm in (Permission.MEMBERS_MANAGE, Permission.AUDIT_READ, Permission.DATA_DELETE):
        assert [r for r in WorkspaceRole if r.can(perm)] == [WorkspaceRole.OWNER]


def test_email_normalised() -> None:
    req = LoginRequest(email="  Alice@Demo.CloudScope.Local ", password="x")
    assert req.email == "alice@demo.cloudscope.local"


@pytest.mark.parametrize(
    "email", ["no-at-sign", "a@b", "a b@c.local", "@c.local", "a@" + "b" * 250 + ".local"]
)
def test_invalid_email_rejected(email: str) -> None:
    with pytest.raises(ValidationError):
        LoginRequest(email=email, password="x")


def test_request_models_forbid_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        MemberAdd.model_validate({"email": "a@b.local", "role": "viewer", "workspace_id": "x"})


# --- origin config -----------------------------------------------------------------------


def test_origins_parsed_from_comma_string() -> None:
    s = make_settings(allowed_origins="http://a.local:8080, http://b.local")
    assert s.allowed_origins == ["http://a.local:8080", "http://b.local"]


@pytest.mark.parametrize("origin", ["*", "a.local", "http://a.local/", "http://a.local/path"])
def test_bad_origins_rejected(origin: str) -> None:
    with pytest.raises(ValidationError):
        make_settings(allowed_origins=[origin])


def test_production_requires_https_origins() -> None:
    with pytest.raises(ValidationError, match="https"):
        make_settings(
            app_env=AppEnv.PRODUCTION,
            session_cookie_secure=True,
            allowed_origins=["http://cloudscope.example"],
        )
