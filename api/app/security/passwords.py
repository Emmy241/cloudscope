"""Password hashing (Argon2id) and policy."""

from __future__ import annotations

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

# argon2-cffi defaults are Argon2id with RFC 9106 "low memory" parameters.
_hasher = PasswordHasher()

MIN_LENGTH = 12
MAX_LENGTH = 128  # bounds hashing cost per request

# Verified against when the account does not exist, so unknown and known emails take
# comparable time (limits user enumeration by timing).
_DUMMY_HASH = _hasher.hash("dummy-password-for-timing-equalisation")


class PasswordPolicyError(ValueError):
    pass


def validate_password(password: str, *, email: str) -> None:
    if len(password) < MIN_LENGTH:
        raise PasswordPolicyError(f"must be at least {MIN_LENGTH} characters")
    if len(password) > MAX_LENGTH:
        raise PasswordPolicyError(f"must be at most {MAX_LENGTH} characters")
    pw, em = password.lower(), email.lower()
    local_part = em.split("@", 1)[0]
    if em in pw or pw in em or (len(local_part) >= 4 and local_part in pw):
        raise PasswordPolicyError("must not contain or equal the email address")
    if len(set(password)) < 6:
        raise PasswordPolicyError("has too few distinct characters")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    """Constant-shape verification. ``password_hash=None`` means 'no such user'."""
    if len(password) > MAX_LENGTH:
        return False
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False
