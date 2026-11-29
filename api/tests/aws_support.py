"""botocore Stubber harness: turns a scenario bundle into the exact sequence of AWS responses
the collector will request (ADR-006: the same bundles drive fixture mode and AWS contract
tests). No network, no real credentials. Every stubbed client is created from a guarded
ReadOnlySession, so the read-only hook is active in every contract test."""

from __future__ import annotations

import copy
import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from botocore.stub import ANY, Stubber

from app.collector.aws import api as aws_api
from app.collector.aws.policy import SOURCE_OPERATIONS, session_policy_json
from app.collector.aws.session import ReadOnlySession
from app.collector.base import CallFailedError, Identity
from app.collector.collect import collect
from app.collector.fixture.api import FixtureCloudApi
from app.collector.fixture.bundle import Bundle, validate_bytes
from app.collector.operations import OPERATIONS

SCENARIOS = Path(__file__).parents[1] / "fixtures" / "scenarios"
REGION = "eu-west-1"
ROLE_ARN = "arn:aws:iam::111122223333:role/CloudScopeReadOnly"
EXTERNAL_ID = "cloudscope-test-external-id"
# Canary temporary credentials: they must never reach the DB, logs or audit trail.
CANARY = {
    "AccessKeyId": "ASIACANARYCREDEXAMPLE"[:20],
    "SecretAccessKey": "canary-secret-access-key-never-store-me-0000",
    "SessionToken": "canary-session-token-never-store-me-1111",
}
FAKE_SOURCE = {
    "AccessKeyId": "AKIASOURCEFAKEEXAMPLE"[:20],
    "SecretAccessKey": "fake-source-secret",
    "SessionToken": "fake-source-token",
}
POLICY_FIELDS = ("PolicyDocument", "AssumeRolePolicyDocument", "Document")
PAGINATED = {"iam:ListAccountAliases", "iam:GetAccountAuthorizationDetails", "iam:ListAccessKeys"}


def load(name: str) -> Bundle:
    return validate_bytes((SCENARIOS / name / "bundle.json").read_bytes())


def _as_api_strings(node: Any) -> Any:
    """IAM returns policy documents as (URL-encoded) JSON strings; boto3 decodes them. Stub
    responses must therefore carry strings, exactly as the wire would."""
    if isinstance(node, dict):
        return {
            k: (json.dumps(v) if k in POLICY_FIELDS and isinstance(v, dict) else _as_api_strings(v))
            for k, v in node.items()
        }
    if isinstance(node, list):
        return [_as_api_strings(v) for v in node]
    return node


def call_order(bundle: Bundle) -> list[tuple[str, str | None]]:
    collection = collect(FixtureCloudApi(bundle), lambda: datetime.now(UTC))
    return [(c.operation, c.target) for c in collection.calls]


@dataclass
class Harness:
    bundle: Bundle
    max_pages: int | None = None
    assume_error: str | None = None
    caller_account: str = "111122223333"
    external_id: str = EXTERNAL_ID
    collection: bool = True
    stubbers: list[Stubber] = field(default_factory=list)
    issued_credentials: list[dict[str, str]] = field(default_factory=list)
    source: ReadOnlySession | None = None
    target: ReadOnlySession | None = None

    def factory(
        self, allowed: frozenset[tuple[str, str]], credentials: dict[str, str] | None
    ) -> ReadOnlySession:
        if allowed == SOURCE_OPERATIONS:
            assert self.source is not None
            return self.source
        assert credentials is not None
        self.issued_credentials.append(dict(credentials))
        assert self.target is not None
        return self.target

    def _stub(self, session: ReadOnlySession, service: str) -> Stubber:
        stubber = Stubber(session.client(service, REGION))
        self.stubbers.append(stubber)
        return stubber

    def build(self) -> aws_api.AwsReadOnlyApi:
        self.source = ReadOnlySession(SOURCE_OPERATIONS, credentials=FAKE_SOURCE)
        sts_source = self._stub(self.source, "sts")
        expected_assume = {
            "RoleArn": ROLE_ARN,
            "RoleSessionName": ANY,
            "ExternalId": self.external_id,
            "DurationSeconds": 900,
            "Policy": session_policy_json(),
        }
        if self.assume_error:
            sts_source.add_client_error(
                "assume_role",
                service_error_code=self.assume_error,
                http_status_code=403,
                expected_params=expected_assume,
            )
        else:
            sts_source.add_response(
                "assume_role",
                {
                    "Credentials": {**CANARY, "Expiration": datetime(2026, 11, 29, 11, tzinfo=UTC)},
                    "AssumedRoleUser": {
                        "AssumedRoleId": "AROACLOUDSCOPEEXAMPLE:cloudscope",
                        "Arn": "arn:aws:sts::111122223333:assumed-role/CloudScopeReadOnly/cs",
                    },
                },
                expected_assume,
            )

        from app.collector.aws.policy import target_operations

        self.target = ReadOnlySession(target_operations(), credentials=CANARY)
        stubs = {
            svc: self._stub(self.target, svc)
            for svc in ("sts", "iam", "s3", "s3control", "cloudtrail")
        }
        if not self.assume_error:
            stubs["sts"].add_response(
                "get_caller_identity",
                {
                    "UserId": "AROACLOUDSCOPEEXAMPLE:cloudscope",
                    "Account": self.caller_account,
                    "Arn": "arn:aws:sts::111122223333:assumed-role/CloudScopeReadOnly/cs",
                },
                {},
            )
            alias_pages = self.bundle.responses.get(("iam:ListAccountAliases", None), [{}])
            stubs["iam"].add_response("list_account_aliases", copy.deepcopy(alias_pages[0]), {})
            if self.collection and self.caller_account == "111122223333":
                self._stub_collection(stubs)
        for stubber in self.stubbers:
            stubber.activate()
        return aws_api.AwsReadOnlyApi(
            role_arn=ROLE_ARN,
            external_id=self.external_id,
            regions=(REGION,),
            session_name="cloudscope-test",
            session_factory=self.factory,
        )

    def _stub_collection(self, stubs: dict[str, Stubber]) -> None:
        for operation, target in call_order(self.bundle):
            op = OPERATIONS[operation]
            method = aws_api._CALLS[operation][0]
            stubber = stubs[op.service]
            code = self.bundle.errors.get((operation, target))
            if code is not None:
                status = 403 if "Denied" in code else 400 if "Throttl" in code else 404
                stubber.add_client_error(method, service_error_code=code, http_status_code=status)
                continue
            pages = self.bundle.responses.get((operation, target), [])
            if operation not in PAGINATED:
                pages = pages[:1]
            if self.max_pages is not None and operation == "iam:GetAccountAuthorizationDetails":
                pages = pages[: self.max_pages]
            for page in pages:
                stubber.add_response(method, _as_api_strings(copy.deepcopy(page)))

    def assert_all_consumed(self) -> None:
        for stubber in self.stubbers:
            stubber.assert_no_pending_responses()
            stubber.deactivate()


def identity_of(api: aws_api.AwsReadOnlyApi) -> Identity | CallFailedError:
    try:
        return api.identity()
    except CallFailedError as exc:
        return exc


def iterate(api: aws_api.AwsReadOnlyApi, operation: str) -> Iterator[dict[str, Any]]:
    return api.pages(operation)
