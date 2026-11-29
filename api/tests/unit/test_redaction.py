from __future__ import annotations

import pytest

from app.security.redaction import REDACTED, redact, redact_text

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlLXZhbHVl"  # gitleaks:allow (fake)
FAKE_PEM = (
    "-----BEGIN RSA PRIVATE KEY-----\nMIIEFAKEFAKE\n"  # gitleaks:allow (fake)
    "-----END RSA PRIVATE KEY-----"
)


@pytest.mark.parametrize(
    ("raw", "secret"),
    [
        ("Authorization: Bearer abc.def-123", "abc.def-123"),
        ("auth Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        (f"token is {JWT}", JWT),
        ("password=hunter2&user=alice", "hunter2"),
        ('{"api_key": "k-123456"}', "k-123456"),
        ("session_id: s3ss10n", "s3ss10n"),
        ("postgresql://cloudscope:pw123@db:5432/x", "pw123"),
        ("X-Api-Key=abcd1234", "abcd1234"),
        # AWS shapes (all fake; documentation-style values)
        ("aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI"),
        ('{"SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}', "K7MDENG"),
        ("AWS_SESSION_TOKEN=FwoGZXIvYXdzEJr//////////wEaDFAKE", "FwoGZXIvYXdzEJr"),
        ("token IQoJb3JpZ2luX2VjEFAKEFAKEFAKEFAKE== attached", "IQoJb3JpZ2luX2Vj"),
        ("X-Amz-Security-Token: IQoJb3JpZ2luX2VjFAKE", "IQoJb3JpZ2luX2VjFAKE"),
        ("Signature=" + "ab12" * 16 + "&x=1", "ab12ab12ab12"),
        (FAKE_PEM, "MIIEFAKEFAKE"),
    ],
)
def test_redact_text_removes_secret(raw: str, secret: str) -> None:
    out = redact_text(raw)
    assert secret not in out
    assert REDACTED in out


def test_redact_text_leaves_ordinary_text() -> None:
    text = "GET /api/projects returned 200 in 12ms"
    assert redact_text(text) == text


def test_redact_mapping_by_key_recursively() -> None:
    data = {
        "user": "alice",
        "Authorization": "Bearer xyz",
        "nested": {"refresh_token": "r-1", "items": [{"password": "p"}, {"note": "ok"}]},
        "headers": [["Cookie", "sid=1"]],
    }
    out = redact(data)
    assert out["user"] == "alice"
    assert out["Authorization"] == REDACTED
    assert out["nested"]["refresh_token"] == REDACTED
    assert out["nested"]["items"][0]["password"] == REDACTED
    assert out["nested"]["items"][1]["note"] == "ok"
    assert "sid=1" not in str(out)
    assert data["Authorization"] == "Bearer xyz"  # input not mutated


def test_redact_depth_limit_does_not_recurse_forever() -> None:
    deep: dict[str, object] = {}
    node = deep
    for _ in range(100):
        node["child"] = {}
        node = node["child"]  # type: ignore[assignment]
    node["password"] = "leak"
    assert "leak" not in str(redact(deep))


def test_redact_passes_through_non_text() -> None:
    assert redact(42) == 42
    assert redact(None) is None
    assert redact(b"raw") == b"raw"


@pytest.mark.parametrize("prefix", ["AKIA", "ASIA"])
def test_access_key_ids_keep_only_prefix_and_last_four(prefix: str) -> None:
    key_id = prefix + "IOSFODNN7EXAMPLE"[:12] + "WXYZ"  # gitleaks:allow (fake)
    out = redact_text(f"key {key_id} used")
    assert key_id not in out
    assert out == f"key {prefix}{REDACTED}WXYZ used"


def test_aws_identifiers_that_are_not_secrets_survive() -> None:
    text = (
        "arn:aws:iam::111122223333:role/ops-automation AROAEXAMPLEID1234567 "
        "sha1 da39a3ee5e6b4b0d3255bfef95601890afd80709"
    )
    assert redact_text(text) == text
