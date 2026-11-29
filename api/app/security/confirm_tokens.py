"""Confirmation tokens for destructive actions (ADR-009).

A preview computes the exact impact of a destructive action and issues a token:

    <expires_unix>.<hex HMAC-SHA256(secret_key, "destructive:" user | action | resource |
                                    sha256(impact) | expires)>

The confirm step recomputes the impact and verifies the token. The token is therefore bound to
the user who previewed, the action, the resource, the impact they saw and a short expiry.
If any of these differ (another user, another resource, an expired preview, or an impact that
changed in between) the token fails. Nothing is stored server-side, and the "destructive:"
prefix keeps these MACs distinct from CSRF tokens made with the same key.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta

CONFIRM_TTL = timedelta(minutes=5)
_TOKEN = re.compile(r"^(\d{1,12})\.([0-9a-f]{64})$")


def impact_hash(impact: Mapping[str, object]) -> str:
    canonical = json.dumps(impact, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()


def _mac(secret_key: str, user: str, action: str, resource: str, digest: str, expires: int) -> str:
    message = f"destructive:{user}|{action}|{resource}|{digest}|{expires}"
    return hmac.new(secret_key.encode(), message.encode(), "sha256").hexdigest()


def issue(
    secret_key: str,
    *,
    user: str,
    action: str,
    resource: str,
    impact: Mapping[str, object],
    now: datetime | None = None,
) -> tuple[str, datetime]:
    expires_at = (now or datetime.now(UTC)) + CONFIRM_TTL
    expires = int(expires_at.timestamp())
    mac = _mac(secret_key, user, action, resource, impact_hash(impact), expires)
    return f"{expires}.{mac}", datetime.fromtimestamp(expires, UTC)


def verify(
    token: str | None,
    secret_key: str,
    *,
    user: str,
    action: str,
    resource: str,
    impact: Mapping[str, object],
    now: datetime | None = None,
) -> bool:
    """True only for an unexpired token issued for exactly this user, action, resource and
    impact. Every failure looks the same to the caller."""
    match = _TOKEN.fullmatch(token or "")
    if match is None:
        return False
    expires = int(match.group(1))
    if (now or datetime.now(UTC)).timestamp() > expires:
        return False
    expected = _mac(secret_key, user, action, resource, impact_hash(impact), expires)
    return hmac.compare_digest(match.group(2), expected)
