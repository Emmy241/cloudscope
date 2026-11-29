"""Fixture bundles are untrusted input (threat T5): malformed, oversized, deep, NUL-containing,
over-cap, disallowed-operation and secret-bearing bundles are rejected with safe reasons."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from app.collector.fixture import bundle as b

S1 = Path(__file__).parents[2] / "fixtures" / "scenarios" / "s1-passrole-escalation" / "bundle.json"
BASE: dict[str, Any] = json.loads(S1.read_text(encoding="utf-8"))


def _bundle(mutate: Any = None) -> bytes:
    data = copy.deepcopy(BASE)
    if mutate:
        mutate(data)
    return json.dumps(data).encode()


def _reason(raw: bytes) -> str:
    with pytest.raises(b.BundleError) as exc:
        b.validate_bytes(raw)
    return exc.value.reason


def test_a_scenario_bundle_is_accepted() -> None:
    bundle = b.validate_bytes(_bundle())
    assert bundle.account_id == "111122223333"
    assert len(bundle.responses[("iam:GetAccountAuthorizationDetails", None)]) == 3


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        (b"not json", "not valid UTF-8 JSON"),
        (b"\xff\xfe", "not valid UTF-8 JSON"),
        (b"[]", "must be a JSON object"),
        (b'{"schema_version": "2.0"}', "unsupported schema_version"),
        (b'{"a": NaN}', "invalid JSON number"),
        (b'{"a": "x\\u0000y"}', "NUL"),
        (b'{"a": "x\x00y"}', "NUL"),
        (b"[" * 65 + b"]" * 65, "depth"),
        (b'{"a": "' + b"x" * (5 * 1024 * 1024) + b'"}', "exceeds 5 MB"),
    ],
)
def test_malformed_input_is_rejected(raw: bytes, reason: str) -> None:
    assert reason in _reason(raw)


def test_deep_nesting_inside_strings_is_not_counted() -> None:
    raw = _bundle(lambda d: d.update(description="[" * 500))
    assert b.validate_bytes(raw).description == "[" * 500


@pytest.mark.parametrize(
    ("mutate", "reason"),
    [
        (lambda d: d.update(extra=1), "invalid fields"),
        (lambda d: d["identity"].update(account_id="1234"), "invalid fields"),
        (
            lambda d: d["identity"].update(role_arn="arn:aws:iam::111122223333:user/x"),
            "invalid fields",
        ),
        (lambda d: d["identity"].update(regions=["mars-1"]), "invalid fields"),
        (lambda d: d["identity"].update(regions=[]), "invalid fields"),
        (lambda d: d.update(scenario="../../etc"), "invalid fields"),
        (lambda d: d["responses"].update({"iam:DeleteUser@x": [{}]}), "operation not allowed"),
        (lambda d: d["responses"].update({"s3:PutBucketPolicy@b": [{}]}), "operation not allowed"),
        (lambda d: d["responses"].update({"iam:ListAccessKeys": [{}]}), "wrong target"),
        (lambda d: d["responses"].update({"s3:ListBuckets@x": [{}]}), "wrong target"),
        (lambda d: d["responses"].update({"bad key": [{}]}), "malformed response key"),
        (lambda d: d["errors"].update({"s3:ListBuckets": "MadeUpError"}), "unknown error code"),
        (
            lambda d: d["errors"].update({"iam:ListAccountAliases": "AccessDenied"}),
            "both a response",
        ),
        (lambda d: d["responses"].update({"s3:ListBuckets": [{}] * 201}), "too many pages"),
    ],
)
def test_structurally_invalid_bundles_are_rejected(mutate: Any, reason: str) -> None:
    assert reason in _reason(_bundle(mutate))


def test_principal_cap() -> None:
    def many(d: dict[str, Any]) -> None:
        page = d["responses"]["iam:GetAccountAuthorizationDetails"][0]
        page["UserDetailList"] = [{"UserName": f"u{i}"} for i in range(5001)]

    assert "more than 5000 principals" in _reason(_bundle(many))


def test_bucket_cap() -> None:
    def many(d: dict[str, Any]) -> None:
        d["responses"]["s3:ListBuckets"][0]["Buckets"] = [{"Name": f"b{i}"} for i in range(1001)]

    assert "more than 1000 buckets" in _reason(_bundle(many))


def test_policy_document_cap() -> None:
    def huge(d: dict[str, Any]) -> None:
        page = d["responses"]["iam:GetAccountAuthorizationDetails"][2]
        page["Policies"][0]["PolicyVersionList"][0]["Document"] = {"x": "y" * 70_000}

    assert "policy document over 64 KB" in _reason(_bundle(huge))


SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"  # gitleaks:allow (AWS docs example)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(description=f"aws_secret_access_key={SECRET}"),
        lambda d: d["responses"]["s3:ListBuckets"][0].update(Note="SecretAccessKey: " + SECRET),
        lambda d: d.update(description="session IQoJb3JpZ2luX2VjEFAKEFAKEFAKEFAKEFAKE"),
        lambda d: d.update(description="-----BEGIN RSA PRIVATE KEY-----"),
        lambda d: d.update(description="leaked AKIAABCDEFGHIEXAMPLE in a note"),
        lambda d: d["responses"]["s3:GetBucketAcl@acme-app-logs"][0].update(
            Hidden={"deep": ["IQoJb3JpZ2luX2VjEFAKEFAKEFAKEFAKEFAKE"]}
        ),
    ],
    ids=["secret key", "secret in ignored field", "session token", "private key", "key id", "deep"],
)
def test_bundles_with_secret_shaped_values_are_rejected(mutate: Any) -> None:
    reason = _reason(_bundle(mutate))
    assert reason.startswith("secret-shaped values found")
    assert SECRET not in reason and "IQoJ" not in reason  # the value is never echoed


def test_key_ids_are_allowed_only_in_key_metadata() -> None:
    # The committed scenarios carry AKIA...EXAMPLE IDs in AccessKeyId fields and as
    # GetAccessKeyLastUsed targets; both are accepted.
    assert b.validate_bytes(_bundle())
