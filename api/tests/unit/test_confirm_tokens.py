"""Destructive-action confirm tokens (ADR-009): bound to user, action, resource, impact and a
short expiry; every mismatch fails the same way."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from app.security import confirm_tokens as ct
from app.security.tokens import csrf_token_for

KEY = "k-" + "x" * 40
NOW = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
BASE = {"user": "u1", "action": "member.remove", "resource": "w1/m1"}
IMPACT = {"role": "viewer", "memberships_removed": 1}


def _issue(**overrides: object) -> str:
    args = {**BASE, "impact": IMPACT, "now": NOW, **overrides}
    token, _ = ct.issue(KEY, **args)  # type: ignore[arg-type]
    return token


def _verify(token: str | None, **overrides: object) -> bool:
    args = {**BASE, "impact": IMPACT, "now": NOW + timedelta(minutes=1), **overrides}
    return ct.verify(token, KEY, **args)  # type: ignore[arg-type]


def test_a_token_confirms_exactly_what_was_previewed() -> None:
    assert _verify(_issue())


def test_expiry_is_five_minutes() -> None:
    token, expires_at = ct.issue(KEY, **BASE, impact=IMPACT, now=NOW)
    assert expires_at == NOW + timedelta(minutes=5)
    assert _verify(token, now=NOW + timedelta(minutes=5))
    assert not _verify(token, now=NOW + timedelta(minutes=5, seconds=1))


@pytest.mark.parametrize(
    "change",
    [
        {"user": "u2"},
        {"action": "account.delete"},
        {"resource": "w1/m2"},
        {"impact": {"role": "owner", "memberships_removed": 1}},
        {"impact": {"role": "viewer", "memberships_removed": 2}},
    ],
    ids=["other user", "other action", "other resource", "role changed", "count changed"],
)
def test_any_mismatch_fails(change: dict[str, object]) -> None:
    assert not _verify(_issue(), **change)


def test_impact_hash_ignores_key_order() -> None:
    assert ct.impact_hash({"a": 1, "b": 2}) == ct.impact_hash({"b": 2, "a": 1})


@pytest.mark.parametrize(
    "token",
    [None, "", "abc", "123", "123." + "0" * 63, "123." + "G" * 64, "-1." + "0" * 64],
)
def test_malformed_tokens_fail(token: str | None) -> None:
    assert not _verify(token)


def test_a_forged_signature_fails_even_with_a_future_expiry() -> None:
    assert not _verify("9999999999." + "0" * 64)


def test_another_key_cannot_mint_tokens() -> None:
    token, _ = ct.issue("other-" + "y" * 40, **BASE, impact=IMPACT, now=NOW)
    assert not _verify(token)


def test_csrf_tokens_are_not_confirm_tokens() -> None:
    """Same secret key, different domain prefix: a CSRF MAC never validates as a confirm."""
    csrf = csrf_token_for("session-token", KEY)
    assert not _verify(f"{int((NOW + timedelta(minutes=5)).timestamp())}.{csrf}")
