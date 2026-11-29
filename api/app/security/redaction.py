"""Central redaction for logs, evidence, findings and exports.

Two layers:
* key-based: values under sensitive-looking keys are replaced entirely;
* pattern-based: secrets embedded in free text (bearer tokens, JWTs, key=value pairs,
  credentials in URLs, AWS access key IDs, STS session tokens, SigV4 signatures and PEM
  private keys) are replaced in place.

Redaction errs towards over-redacting. It is a safety net, not a licence to log payloads.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

REDACTED = "[REDACTED]"
_MAX_DEPTH = 20

_SENSITIVE_KEY = re.compile(
    r"(pass(word|wd)?|secret|token|api[_-]?key|authorization|auth|cookie|session|"
    r"credential|private[_-]?key|signature|csrf|dsn|database_url)",
    re.IGNORECASE,
)

_TEXT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # PEM private keys, whole block
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
        REDACTED,
    ),
    # AWS access key IDs (long-term AKIA, temporary ASIA): keep prefix and last 4 for tracing
    (re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{12}([A-Z0-9]{4})\b"), r"\1" + REDACTED + r"\2"),
    # STS session tokens (base64 with a recognisable prefix)
    (re.compile(r"\b(?:FwoGZXIvYXdz|IQoJb3JpZ2lu)[A-Za-z0-9/+=]{16,}"), REDACTED),
    # SigV4 signatures in Authorization headers or presigned URLs
    (re.compile(r"(?i)\b(signature|x-amz-signature)=[0-9a-f]{64}"), r"\1=" + REDACTED),
    # Authorization: Bearer xxx / Basic xxx
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9\-._~+/]+=*"), r"\1 " + REDACTED),
    # JWT-shaped strings
    (re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"), REDACTED),
    # key=value / key: value / "key": "value" for sensitive keys
    (
        re.compile(
            r"(?i)([\"']?\b[\w-]*(?:password|passwd|secret|token|api[_-]?key|session|cookie)"
            r"[\w-]*[\"']?\s*[=:]\s*)([\"']?)[^\s\"'&,;}]+"
        ),
        r"\1\2" + REDACTED,
    ),
    # scheme://user:pass@host
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@"), r"\1" + REDACTED + "@"),
]


def is_sensitive_key(key: str) -> bool:
    return bool(_SENSITIVE_KEY.search(key))


def redact_text(text: str) -> str:
    for pattern, replacement in _TEXT_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def redact(value: Any, _depth: int = 0) -> Any:
    """Return a redacted deep copy of ``value`` (mappings, sequences, strings)."""
    if _depth > _MAX_DEPTH:
        return REDACTED
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, Mapping):
        return {
            k: (REDACTED if isinstance(k, str) and is_sensitive_key(k) else redact(v, _depth + 1))
            for k, v in value.items()
        }
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        # (name, value) pairs, as used for HTTP headers by httpx/ASGI.
        if len(value) == 2 and isinstance(value[0], (str, bytes)):
            name = value[0].decode("latin-1") if isinstance(value[0], bytes) else value[0]
            if is_sensitive_key(name):
                return [value[0], REDACTED]
        return [redact(v, _depth + 1) for v in value]
    return value
