"""Authentication use cases."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session as DbSession

from app import audit
from app.config import Settings
from app.models import ActorType, AuditOutcome, Session, User
from app.security.passwords import hash_password, validate_password, verify_password
from app.security.rate_limit import SlidingWindowLimiter
from app.security.tokens import hash_session_token, new_session_token


class InvalidCredentialsError(Exception):
    """Deliberately carries no detail: unknown user, wrong password and inactive account
    look identical to the caller."""


class RateLimitedError(Exception):
    def __init__(self, retry_after: int) -> None:
        super().__init__("rate limited")
        self.retry_after = retry_after


@dataclass(frozen=True)
class LoginResult:
    user: User
    session: Session
    token: str


class LoginLimiter:
    """Two windows: per (client IP, email) to stop guessing one account, and per IP to slow
    spraying across many accounts."""

    def __init__(self, per_account: int, per_ip: int | None = None) -> None:
        self.account = SlidingWindowLimiter(per_account, 60)
        self.ip = SlidingWindowLimiter(per_ip or per_account * 6, 60)

    def check(self, ip: str, email: str) -> None:
        wait = max(self.account.retry_after(ip, email), self.ip.retry_after(ip))
        if wait:
            raise RateLimitedError(wait)

    def failed(self, ip: str, email: str) -> None:
        self.account.hit(ip, email)
        self.ip.hit(ip)

    def succeeded(self, ip: str, email: str) -> None:
        self.account.reset(ip, email)


def find_user_by_email(db: DbSession, email: str) -> User | None:
    return db.scalar(select(User).where(func.lower(User.email) == email.lower()))


def login(
    db: DbSession,
    settings: Settings,
    limiter: LoginLimiter,
    *,
    email: str,
    password: str,
    client_ip: str,
    previous_token: str | None,
) -> LoginResult:
    limiter.check(client_ip, email)

    user = find_user_by_email(db, email)
    password_ok = verify_password(user.password_hash if user else None, password)
    if user is None or not password_ok or not user.is_active:
        limiter.failed(client_ip, email)
        audit.record(
            db,
            action="auth.login",
            outcome=AuditOutcome.FAILURE,
            actor_id=user.id if user else None,
            details={"reason": "invalid_credentials"},
        )
        db.commit()
        raise InvalidCredentialsError

    limiter.succeeded(client_ip, email)
    now = datetime.now(UTC)

    # Session fixation defence: any session presented with the login request is destroyed
    # and a brand-new token is issued. Expired sessions for this user are swept too.
    if previous_token:
        db.execute(delete(Session).where(Session.token_hash == hash_session_token(previous_token)))
    db.execute(delete(Session).where(Session.user_id == user.id, Session.expires_at <= now))

    token = new_session_token()
    session = Session(
        token_hash=hash_session_token(token),
        user_id=user.id,
        last_seen_at=now,
        expires_at=now + timedelta(hours=settings.session_absolute_hours),
    )
    db.add(session)
    audit.record(db, action="auth.login", actor_id=user.id)
    db.commit()
    return LoginResult(user=user, session=session, token=token)


def logout(db: DbSession, session: Session) -> None:
    db.execute(delete(Session).where(Session.id == session.id))
    audit.record(db, action="auth.logout", actor_id=session.user_id)
    db.commit()


def register_user(db: DbSession, *, email: str, display_name: str, password: str) -> User:
    email = email.strip().lower()
    validate_password(password, email=email)
    if find_user_by_email(db, email) is not None:
        raise ValueError("a user with that email already exists")
    user = User(
        email=email, display_name=display_name.strip(), password_hash=hash_password(password)
    )
    db.add(user)
    db.flush()
    audit.record(
        db,
        action="user.create",
        actor_type=ActorType.SYSTEM,
        resource_type="user",
        resource_id=user.id,
    )
    db.commit()
    return user
