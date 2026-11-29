"""Read-only by construction, layer L3 (ADR-003): the botocore hook refuses every operation
outside the allowlist before signing and before any network I/O, the client factory refuses
other services, regions and endpoints, and the assumed-role session cannot assume further
roles. A mutation test shows the hook is what stops the calls.

AC: no write/remediation operation exists; AWS collection uses read-only permissions."""

from __future__ import annotations

import socket
from collections.abc import Callable
from typing import Any

import pytest

from app.collector.aws.policy import SOURCE_OPERATIONS, target_operations
from app.collector.aws.session import ReadOnlySession, ReadOnlyViolationError

FAKE = {
    "AccessKeyId": "AKIAGUARDTESTSEXAMPLE"[:20],
    "SecretAccessKey": "not-a-real-secret",
    "SessionToken": "not-a-real-token",
}
REGION = "eu-west-1"

WRITES: list[tuple[str, Callable[[Any], Any]]] = [
    ("iam", lambda c: c.delete_user(UserName="dev-alice")),
    ("iam", lambda c: c.create_access_key(UserName="dev-alice")),
    ("iam", lambda c: c.attach_role_policy(RoleName="r", PolicyArn="arn:aws:iam::aws:policy/x")),
    ("iam", lambda c: c.put_role_policy(RoleName="r", PolicyName="p", PolicyDocument="{}")),
    ("iam", lambda c: c.update_assume_role_policy(RoleName="r", PolicyDocument="{}")),
    ("iam", lambda c: c.get_credential_report()),
    ("s3", lambda c: c.put_bucket_policy(Bucket="b", Policy="{}")),
    ("s3", lambda c: c.delete_bucket(Bucket="b")),
    ("s3", lambda c: c.get_object(Bucket="b", Key="k")),
    ("s3", lambda c: c.put_public_access_block(Bucket="b", PublicAccessBlockConfiguration={})),
    (
        "s3control",
        lambda c: c.put_public_access_block(
            AccountId="111122223333", PublicAccessBlockConfiguration={}
        ),
    ),
    ("cloudtrail", lambda c: c.stop_logging(Name="t")),
    ("cloudtrail", lambda c: c.delete_trail(Name="t")),
    ("cloudtrail", lambda c: c.lookup_events()),
    (
        "sts",
        lambda c: c.assume_role(RoleArn="arn:aws:iam::111122223333:role/x", RoleSessionName="x"),
    ),
    ("sts", lambda c: c.get_session_token()),
]


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    attempts: list[Any] = []

    def refuse(sock: socket.socket, address: Any) -> None:
        attempts.append(address)
        raise ConnectionRefusedError("network blocked in test")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    return attempts


@pytest.mark.parametrize(
    ("service", "call"), WRITES, ids=[f"{s}-{i}" for i, (s, _) in enumerate(WRITES)]
)
def test_every_write_style_call_is_refused_before_the_network(
    service: str, call: Callable[[Any], Any], no_network: list[Any]
) -> None:
    session = ReadOnlySession(target_operations(), credentials=FAKE)
    with pytest.raises(ReadOnlyViolationError):
        call(session.client(service, REGION))
    assert no_network == []


def test_the_source_session_can_only_assume_roles_and_ask_who_it_is(no_network: list[Any]) -> None:
    session = ReadOnlySession(SOURCE_OPERATIONS, credentials=FAKE)
    with pytest.raises(ReadOnlyViolationError):
        session.client("iam", REGION).get_account_authorization_details()
    with pytest.raises(ReadOnlyViolationError):
        session.client("s3", REGION).list_buckets()
    assert no_network == []


def test_allowed_reads_pass_the_guard_and_only_then_reach_the_network(
    no_network: list[Any],
) -> None:
    session = ReadOnlySession(target_operations(), credentials=FAKE)
    with pytest.raises(Exception) as exc:  # any network failure is fine here
        session.client("iam", REGION).get_account_password_policy()
    assert not isinstance(exc.value, ReadOnlyViolationError)
    assert no_network, "an allowed read should have reached the (blocked) network"


def test_without_the_hook_a_write_would_reach_the_network(no_network: list[Any]) -> None:
    """Mutation check: remove the hook and the same write gets as far as a connection
    attempt. The suite above therefore depends on the hook, not on luck."""
    session = ReadOnlySession(target_operations(), credentials=FAKE, register_guard=False)
    with pytest.raises(Exception) as exc:
        session.client("iam", REGION).delete_user(UserName="dev-alice")
    assert not isinstance(exc.value, ReadOnlyViolationError)
    assert no_network


@pytest.mark.parametrize(
    "service", ["ec2", "lambda", "secretsmanager", "ssm", "kms", "organizations"]
)
def test_other_services_cannot_get_a_client(service: str) -> None:
    session = ReadOnlySession(target_operations(), credentials=FAKE)
    with pytest.raises(ReadOnlyViolationError):
        session.client(service, REGION)


@pytest.mark.parametrize(
    "region", ["mars-north-1", "", "us-gov-west-1", "cn-north-1", "eu-west-1/../x"]
)
def test_regions_come_from_a_static_list(region: str) -> None:
    session = ReadOnlySession(target_operations(), credentials=FAKE)
    with pytest.raises(ReadOnlyViolationError):
        session.client("iam", region)


def test_there_is_no_way_to_pass_an_endpoint_or_config() -> None:
    session = ReadOnlySession(target_operations(), credentials=FAKE)
    with pytest.raises(TypeError):
        session.client("s3", REGION, endpoint_url="http://169.254.169.254")  # type: ignore[call-arg]
    client = session.client("s3", REGION)
    assert "amazonaws.com" in client.meta.endpoint_url
