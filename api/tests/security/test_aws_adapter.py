"""AWS adapter contract (M3), against botocore Stubber responses built from the scenario bundles.
No network: every socket connection fails the test.

Proves: exact AssumeRole parameters (session policy, ExternalId, 900 s); pagination across 3+
pages; page-cap truncation recorded; AccessDenied -> denied; Throttling -> throttled; identity
from GetCallerIdentity; and that AWS mode yields the *same* inventory as fixture mode."""

from __future__ import annotations

import logging
import socket
from datetime import UTC, datetime
from typing import Any

import pytest

from app.collector import collect as collect_mod
from app.collector.aws.session import CLIENT_CONFIG
from app.collector.base import CallFailedError
from app.collector.collect import collect, coverage
from app.collector.fixture.api import FixtureCloudApi
from app.domain.inventory.normalise import key_hasher, normalise
from tests.aws_support import CANARY, Harness, load

KEY = key_hasher("contract-" + "k" * 40)
NAMES = [
    "s1-passrole-escalation",
    "s2-external-trust",
    "s3-group-wildcard-stale-key",
    "s4-public-bucket-no-trail",
    "s5-partial-coverage",
    "s6-remediated",
]


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("network access attempted in an AWS contract test")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE"):
        monkeypatch.delenv(name, raising=False)


def _items(api: Any) -> tuple[list[Any], dict[str, Any]]:
    collection = collect(api, lambda: datetime(2026, 11, 29, tzinfo=UTC))
    return normalise(collection, KEY), coverage(collection)


@pytest.mark.parametrize("name", NAMES)
def test_aws_mode_collects_exactly_what_fixture_mode_does(name: str) -> None:
    bundle = load(name)
    harness = Harness(bundle)
    aws_items, aws_cov = _items(harness.build())
    fixture_items, fixture_cov = _items(FixtureCloudApi(bundle))
    assert aws_cov == fixture_cov
    assert aws_items == fixture_items
    harness.assert_all_consumed()  # every stubbed call was made, and no other


def test_assume_role_passes_the_session_policy_external_id_and_900_seconds() -> None:
    harness = Harness(load("s1-passrole-escalation"))
    api = harness.build()
    identity = api.identity()  # Stubber asserts the exact AssumeRole parameters
    assert identity.account_id == "111122223333" and identity.synthetic is False
    assert identity.role_arn.startswith("arn:aws:sts::111122223333:assumed-role/")
    assert identity.alias == "acme-s1"
    assert harness.issued_credentials == [CANARY]  # the assumed credentials were used


def test_pagination_follows_three_pages() -> None:
    harness = Harness(load("s1-passrole-escalation"))
    collection = collect(harness.build(), lambda: datetime.now(UTC))
    call = next(c for c in collection.calls if c.operation == "iam:GetAccountAuthorizationDetails")
    assert (call.outcome, call.pages) == ("ok", 3)


def test_page_cap_truncates_and_stops_requesting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(collect_mod, "MAX_PAGES", 2)
    bundle = load("s1-passrole-escalation")
    # Only two pages are stubbed: a third request would fail the Stubber.
    harness = Harness(bundle, max_pages=2)
    api = harness.build()
    collection = collect(api, lambda: datetime.now(UTC))
    call = next(c for c in collection.calls if c.operation == "iam:GetAccountAuthorizationDetails")
    assert (call.outcome, call.pages) == ("truncated", 2)


def test_access_denied_and_throttling_map_to_coverage_gaps() -> None:
    harness = Harness(load("s5-partial-coverage"))
    collection = collect(harness.build(), lambda: datetime.now(UTC))
    outcomes = {
        (c.operation, c.outcome, c.error_code) for c in collection.calls if c.outcome != "ok"
    }
    assert ("s3:GetBucketPolicy", "denied", "AccessDenied") in outcomes
    assert ("cloudtrail:GetEventSelectors", "throttled", "Throttling") in outcomes


def test_retries_and_timeouts_are_fixed() -> None:
    options = vars(CLIENT_CONFIG)  # botocore's stubs do not declare Config attributes
    assert options["retries"] == {"total_max_attempts": 5, "mode": "adaptive"}
    assert (options["connect_timeout"], options["read_timeout"]) == (5, 15)


def test_assume_role_denied_is_reported_by_code_only() -> None:
    harness = Harness(load("s1-passrole-escalation"), assume_error="AccessDenied")
    api = harness.build()
    with pytest.raises(CallFailedError) as exc:
        api.identity()
    assert exc.value.code == "AccessDenied"
    assert harness.issued_credentials == []


def test_the_caller_identity_is_reported_as_returned() -> None:
    harness = Harness(load("s1-passrole-escalation"), caller_account="444455556666")
    assert harness.build().identity().account_id == "444455556666"


def test_temporary_credentials_never_reach_the_logs(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    harness = Harness(load("s5-partial-coverage"))
    items, _ = _items(harness.build())
    text = caplog.text + repr([(i.name, i.arn, i.attributes) for i in items])
    for secret in CANARY.values():
        assert secret not in text
