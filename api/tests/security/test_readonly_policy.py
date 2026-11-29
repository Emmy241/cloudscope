"""Read-only by construction, layers L1-L2 (ADR-003): the documented IAM policy is explicit,
read-only and exactly the adapter's allowlist; the same document is the AssumeRole session
policy. AC: AWS collection uses and documents read-only permissions."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import botocore.session
import pytest

from app.collector.aws import api as aws_api
from app.collector.aws.policy import (
    api_operation,
    iam_action,
    readonly_policy,
    session_policy_json,
    target_operations,
)
from app.collector.operations import OPERATIONS

DOCS = Path(__file__).parents[3] / "docs" / "aws"
READ_ONLY_ACTION = re.compile(r"^(iam|s3|cloudtrail):(Get|List|Describe)[A-Za-z]+$")
# Read-shaped actions that would still expose data or secrets: never allowed.
DENIED = {
    "s3:GetObject",
    "s3:GetObjectAcl",
    "s3:GetObjectVersion",
    "s3:ListBucket",
    "iam:GetCredentialReport",
    "iam:GenerateCredentialReport",
    "iam:GetLoginProfile",
    "iam:GetSSHPublicKey",
    "iam:ListSSHPublicKeys",
    "iam:GetServiceSpecificCredential",
    "secretsmanager:GetSecretValue",
    "ssm:GetParameter",
    "ssm:GetParameters",
    "kms:Decrypt",
    "sts:AssumeRole",
    "sts:GetSessionToken",
    "cloudtrail:LookupEvents",
}


def _doc(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((DOCS / name).read_text(encoding="utf-8"))
    return data


def _actions(policy: dict[str, Any]) -> list[str]:
    return [a for s in policy["Statement"] for a in s["Action"]]


def test_the_documented_policy_is_exactly_the_generated_one() -> None:
    assert _doc("cloudscope-readonly-policy.json") == readonly_policy()


def test_every_action_is_explicit_and_read_only() -> None:
    policy = readonly_policy()
    for statement in policy["Statement"]:
        assert statement["Effect"] == "Allow"
        assert statement["Resource"] == "*"
        assert "NotAction" not in statement and "NotResource" not in statement
    for action in _actions(policy):
        assert "*" not in action and "?" not in action, action
        assert READ_ONLY_ACTION.fullmatch(action), action
        assert action not in DENIED, action


def test_policy_and_adapter_allowlist_match_both_ways() -> None:
    assert set(_actions(readonly_policy())) == {iam_action(op) for op in OPERATIONS}
    assert set(aws_api._CALLS) == set(OPERATIONS)


def test_every_allowlisted_operation_exists_in_the_aws_service_models() -> None:
    """A misnamed operation would be refused by the guard at run time (fail closed) but would
    still be a bug: check every one against botocore's own models."""
    session = botocore.session.get_session()
    for service, operation in target_operations():
        model = session.get_service_model(service)
        assert operation in model.operation_names, (service, operation)


def test_adapter_methods_are_read_only_names() -> None:
    for operation, (method, _, _) in aws_api._CALLS.items():
        assert re.fullmatch(r"(get|list|describe)_[a-z_]+", method), (operation, method)
        _service, api_name = api_operation(operation)
        assert re.sub(r"(?<!^)(?=[A-Z])", "_", api_name).lower() == method, operation


def test_session_policy_is_the_same_document_and_fits_aws_limits() -> None:
    assert json.loads(session_policy_json()) == readonly_policy()
    assert len(session_policy_json()) < 2048


def test_source_identity_may_only_assume_one_role() -> None:
    (statement,) = _doc("source-identity-policy.json")["Statement"]
    assert statement["Action"] == "sts:AssumeRole"
    assert re.fullmatch(r"arn:aws:iam::\d{12}:role/[\w+=,.@/-]+", statement["Resource"])


@pytest.mark.parametrize("name", ["trust-policy.example.json"])
def test_trust_policy_example_requires_the_external_id(name: str) -> None:
    (statement,) = _doc(name)["Statement"]
    assert statement["Action"] == "sts:AssumeRole"
    assert "sts:ExternalId" in statement["Condition"]["StringEquals"]
    assert statement["Principal"]["AWS"] != "*"
