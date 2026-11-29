"""Collector outcomes and bounds (threats T8, T12), plus the secret scanner and normaliser
field allowlists."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import pytest

from app.collector import collect as collect_mod
from app.collector.base import CallFailedError, Identity
from app.collector.collect import collect, coverage
from app.domain.inventory.normalise import key_hasher, normalise
from app.domain.inventory.secrets import scan, scan_text

NOW = datetime(2026, 11, 29, tzinfo=UTC)


class FakeApi:
    def __init__(self, answers: dict[tuple[str, str | None], Any]) -> None:
        self.answers = answers
        self.calls: list[tuple[str, str | None]] = []

    def identity(self) -> Identity:
        return Identity(
            "111122223333", "arn:aws:iam::111122223333:role/r", None, ("eu-west-1",), True
        )

    def pages(self, operation: str, target: str | None = None) -> Iterator[dict[str, Any]]:
        self.calls.append((operation, target))
        answer = self.answers.get((operation, target), [{}])
        if isinstance(answer, str):
            raise CallFailedError(answer)
        yield from answer


def _outcomes(api: FakeApi) -> dict[tuple[str, str | None], str]:
    return {(c.operation, c.target): c.outcome for c in collect(api, lambda: NOW).calls}


def test_denied_throttled_absent_and_unknown_codes() -> None:
    api = FakeApi(
        {
            ("iam:GetAccountPasswordPolicy", None): "NoSuchEntity",
            ("s3control:GetPublicAccessBlock", None): "AccessDenied",
            ("cloudtrail:DescribeTrails", None): "Throttling",
            ("iam:ListAccountAliases", None): "SomethingOdd",
        }
    )
    collection = collect(api, lambda: NOW)
    by_op = {c.operation: c for c in collection.calls}
    assert by_op["iam:GetAccountPasswordPolicy"].outcome == "ok"
    assert by_op["iam:GetAccountPasswordPolicy"].absent is True
    assert by_op["s3control:GetPublicAccessBlock"].outcome == "denied"
    assert by_op["cloudtrail:DescribeTrails"].outcome == "throttled"
    assert by_op["iam:ListAccountAliases"].outcome == "error"
    assert coverage(collection)["complete"] is False


def test_page_cap_truncates_and_is_flagged(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(collect_mod, "MAX_PAGES", 3)
    pages = [{"Buckets": [{"Name": f"b{i}"}], "ContinuationToken": f"t{i}"} for i in range(10)]
    pages[-1].pop("ContinuationToken")
    api = FakeApi({("s3:ListBuckets", None): pages})
    collection = collect(api, lambda: NOW)
    record = next(c for c in collection.calls if c.operation == "s3:ListBuckets")
    assert (record.outcome, record.pages) == ("truncated", 3)
    # Only buckets from the pages actually kept are visited.
    visited = {t for op, t in api.calls if op == "s3:GetBucketAcl"}
    assert visited == {"b0", "b1", "b2"}


def test_exactly_the_cap_with_no_more_pages_is_not_truncated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(collect_mod, "MAX_PAGES", 2)
    pages = [{"UserDetailList": [], "IsTruncated": True, "Marker": "m"}, {"UserDetailList": []}]
    api = FakeApi({("iam:GetAccountAuthorizationDetails", None): pages})
    record = next(
        c
        for c in collect(api, lambda: NOW).calls
        if c.operation == "iam:GetAccountAuthorizationDetails"
    )
    assert (record.outcome, record.pages) == ("ok", 2)


def test_the_cap_never_requests_a_page_beyond_it(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(collect_mod, "MAX_PAGES", 2)
    pulled: list[int] = []

    def endless() -> Iterator[dict[str, Any]]:
        for i in range(100):
            pulled.append(i)
            yield {"Buckets": [], "ContinuationToken": str(i)}

    api = FakeApi({("s3:ListBuckets", None): endless()})
    collect(api, lambda: NOW)
    assert pulled == [0, 1]


def test_a_failed_parent_call_leaves_children_uncollected() -> None:
    api = FakeApi({("iam:GetAccountAuthorizationDetails", None): "AccessDenied"})
    collect(api, lambda: NOW)
    assert not [c for c in api.calls if c[0] == "iam:ListAccessKeys"]


def test_only_allowlisted_operations_are_called() -> None:
    from app.collector.operations import OPERATIONS

    api = FakeApi(
        {
            ("iam:GetAccountAuthorizationDetails", None): [{"UserDetailList": [{"UserName": "u"}]}],
            ("iam:ListAccessKeys", "u"): [
                {"AccessKeyMetadata": [{"AccessKeyId": "AKIAXXXXXXXXXEXAMPLE"}]}
            ],
            ("s3:ListBuckets", None): [{"Buckets": [{"Name": "b"}]}],
            ("cloudtrail:DescribeTrails", None): [{"trailList": [{"TrailARN": "t"}]}],
        }
    )
    collect(api, lambda: NOW)
    assert {op for op, _ in api.calls} <= set(OPERATIONS)
    assert {op for op, _ in api.calls} == set(OPERATIONS)


# --- secret scanner ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "arn:aws:iam::111122223333:role/ops-automation",
        "da39a3ee5e6b4b0d3255bfef95601890afd80709",  # SHA-1 hex, 40 chars
        "K7MDENGbPxRfiCYEXAMPLEKEYwJalrXUtnFEMI12",  # 40 chars, but no key context
        '{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}',
        "AROAEXAMPLEID12345678 AIDAEXAMPLEID1234567",
    ],
)
def test_scanner_ignores_ordinary_cloud_text(text: str) -> None:
    assert scan_text(text) == []


@pytest.mark.parametrize(
    "text",
    [
        "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",  # 40
        "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYCANARYKEY",  # 39: truncated
        '"SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEYPADDED=="',  # padded
    ],
)
def test_keys_next_to_key_context_are_caught_whatever_their_length(text: str) -> None:
    assert scan_text(text) == ["aws_secret_access_key"]


def test_scanner_reports_kind_and_path_never_value() -> None:
    hits = list(scan({"a": [{"b": "token FwoGZXIvYXdzEJr0123456789abcdef"}]}))
    assert [(h.kind, h.path) for h in hits] == [("aws_session_token", "/a/0/b")]


def test_key_ids_are_allowed_only_in_access_key_id_fields() -> None:
    key = "AKIAABCDEFGHIEXAMPLE"
    assert list(scan({"AccessKeyId": key})) == []
    assert list(scan({f"iam:GetAccessKeyLastUsed@{key}": [{}]})) == []
    assert [h.kind for h in scan({"Note": key})] == ["aws_access_key_id"]
    assert [h.kind for h in scan({f"iam:ListAccessKeys@{key}": [{}]})] == ["aws_access_key_id"]


# --- normaliser allowlist ---------------------------------------------------------------


def test_normaliser_copies_only_allowlisted_fields() -> None:
    api = FakeApi(
        {
            ("iam:GetAccountAuthorizationDetails", None): [
                {
                    "UserDetailList": [
                        {
                            "UserName": "u",
                            "Arn": "arn:aws:iam::111122223333:user/u",
                            "LoginProfilePassword": "should-never-be-stored",
                            "Tags": [{"Key": "secret", "Value": "should-never-be-stored"}],
                        }
                    ]
                }
            ],
            ("iam:ListAccessKeys", "u"): [
                {"AccessKeyMetadata": [{"AccessKeyId": "AKIAABCDEFGHIEXAMPLE", "Status": "Active"}]}
            ],
        }
    )
    items = normalise(collect(api, lambda: NOW), key_hasher("k" * 40))
    text = repr([(i.natural_key, i.name, i.attributes) for i in items])
    assert "should-never-be-stored" not in text
    assert "AKIAABCDEFGHIEXAMPLE" not in text
    key = next(i for i in items if i.kind == "access_key")
    assert key.attributes["last4"] == "MPLE" and len(key.natural_key) == 64


def test_key_hash_is_keyed() -> None:
    assert key_hasher("a" * 40)("AKIAXX") != key_hasher("b" * 40)("AKIAXX")


def test_aws_mode_redacts_secret_shaped_metadata_in_place() -> None:
    from app.domain.inventory.normalise import Item
    from app.services.runs import _redact

    key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"  # gitleaks:allow (AWS docs example)
    leaked = f"note: aws_secret_access_key={key}"
    items = [Item("role", "arn:r", "arn:r", "r", {"description": leaked, "nested": [leaked]})]
    redacted, count = _redact(items)
    assert count == 2
    text = repr(redacted[0].attributes)
    assert "wJalrXUtnFEMI" not in text and "[REDACTED:aws_secret_access_key]" in text
    assert redacted[0].natural_key == "arn:r"
