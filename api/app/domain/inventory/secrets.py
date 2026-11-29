"""Secret-shape scanner (PLAN §1.10, threat T6).

CloudScope never calls an API that returns secret material, but fixture bundles are untrusted
input and cloud metadata is free text (descriptions, tags, policy documents). This scanner
looks for the shapes of AWS secret material in every string:

* secret access keys: a base64 run of 16+ characters *next to key context* (a bare
  40-character string is far more often a hash, so context is required, but with context the
  exact length does not matter: a truncated key is still a key);
* STS session tokens (recognisable base64 prefixes);
* PEM private keys;
* access key IDs (AKIA/ASIA + 16) anywhere except the key-metadata fields that legitimately
  hold them (`AccessKeyId`, and the target of a GetAccessKeyLastUsed call);
* JWTs.

Fixture bundles with any hit are rejected whole; persisted text is scanned again before it is
stored. Hits never include the matched value, only its kind and location.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

_MAX_DEPTH = 80

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "aws_secret_access_key",
        re.compile(
            r"(?i)(secret[_ -]?access[_ -]?key|aws[_ -]?secret|secretaccesskey)"
            # With explicit key context, any long base64 run counts: a truncated or padded key
            # is still a key (found by a 39-character canary in the upload tests).
            r"[\"'\s:=]{1,6}[A-Za-z0-9/+=]{16,}"
        ),
    ),
    ("aws_session_token", re.compile(r"(?:FwoGZXIvYXdz|IQoJb3JpZ2lu)[A-Za-z0-9/+=]{16,}")),
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("aws_access_key_id", re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")),
]

# Fields whose value may legitimately be an access key ID.
KEY_ID_FIELDS = frozenset({"AccessKeyId"})


@dataclass(frozen=True)
class SecretHit:
    kind: str
    path: str  # JSON-pointer-like location; never the value


def scan_text(text: str, *, key_id_allowed: bool = False) -> list[str]:
    kinds = []
    for kind, pattern in _PATTERNS:
        if kind == "aws_access_key_id" and key_id_allowed:
            continue
        if pattern.search(text):
            kinds.append(kind)
    return kinds


def scan(value: Any, path: str = "", _depth: int = 0) -> Iterator[SecretHit]:
    """Yield a hit for every secret-shaped string in `value` (keys included)."""
    if _depth > _MAX_DEPTH:
        yield SecretHit("too_deep", path)
        return
    if isinstance(value, str):
        for kind in scan_text(value):
            yield SecretHit(kind, path or "/")
    elif isinstance(value, dict):
        for key, item in value.items():
            key_text = str(key)
            child = f"{path}/{key_text}"
            key_allowed = key_text.startswith("iam:GetAccessKeyLastUsed@")
            for kind in scan_text(key_text, key_id_allowed=key_allowed):
                yield SecretHit(kind, f"{path}/<key>")
            if key_text in KEY_ID_FIELDS and isinstance(item, str):
                for kind in scan_text(item, key_id_allowed=True):
                    yield SecretHit(kind, child)
            else:
                yield from scan(item, child, _depth + 1)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from scan(item, f"{path}/{index}", _depth + 1)


def redact_secrets(value: Any, _depth: int = 0) -> tuple[Any, int]:
    """AWS mode (PLAN §1.10): cloud metadata is free text we cannot reject wholesale, so each
    secret-shaped substring is replaced with `[REDACTED:<kind>]`. Returns (value, count)."""
    if _depth > _MAX_DEPTH:
        return "[REDACTED:too_deep]", 1
    if isinstance(value, str):
        count = 0
        for kind, pattern in _PATTERNS:
            value, n = pattern.subn(f"[REDACTED:{kind}]", value)
            count += n
        return value, count
    if isinstance(value, dict):
        total = 0
        out: dict[str, Any] = {}
        for key, item in value.items():
            out[key], n = redact_secrets(item, _depth + 1)
            total += n
        return out, total
    if isinstance(value, list):
        total = 0
        items = []
        for item in value:
            redacted, n = redact_secrets(item, _depth + 1)
            items.append(redacted)
            total += n
        return items, total
    return value, 0
