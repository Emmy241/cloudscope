"""Session and CSRF tokens.

* Session token: 256 random bits, sent only as an HttpOnly cookie. The database stores its
  SHA-256, so a database leak does not yield usable sessions.
* CSRF token: HMAC(secret_key, session token). It is bound to one session, so a token from
  another session (or a planted cookie) never validates, and nothing extra is stored.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets

SESSION_COOKIE = "cloudscope_session"
CSRF_HEADER = "X-CSRF-Token"


def new_session_token() -> str:
    return secrets.token_urlsafe(32)


def hash_session_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def csrf_token_for(session_token: str, secret_key: str) -> str:
    return hmac.new(secret_key.encode(), b"csrf:" + session_token.encode(), "sha256").hexdigest()


def csrf_token_valid(presented: str | None, session_token: str, secret_key: str) -> bool:
    if not presented:
        return False
    return hmac.compare_digest(presented, csrf_token_for(session_token, secret_key))
