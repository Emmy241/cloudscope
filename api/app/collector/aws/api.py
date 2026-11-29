"""AwsReadOnlyApi: the `CloudApi` for a real account (ADR-005, ADR-006).

* The source session may only call `sts:AssumeRole` and `sts:GetCallerIdentity`.
* AssumeRole always passes the read-only session policy, the account's ExternalId and a
  900-second duration, so the credentials are read-only even if the target role is not.
* The assumed-role session may only call the allowlisted operations (and GetCallerIdentity);
  it cannot assume further roles.
* Temporary credentials live in this object's memory for one run and are never persisted,
  logged or audited. Error messages are dropped; only the AWS error code is kept.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterator
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from app.collector.aws.policy import SOURCE_OPERATIONS, session_policy_json, target_operations
from app.collector.aws.session import ReadOnlySession
from app.collector.base import CallFailedError, Identity
from app.collector.operations import OPERATIONS

log = logging.getLogger("cloudscope.aws")

SESSION_SECONDS = 900

# operation -> (client method, paginated, parameter builder from (target, account_id))
_Params = Callable[[str | None, str], dict[str, Any]]
_CALLS: dict[str, tuple[str, bool, _Params]] = {
    "iam:ListAccountAliases": ("list_account_aliases", True, lambda t, a: {}),
    "iam:GetAccountAuthorizationDetails": (
        "get_account_authorization_details",
        True,
        lambda t, a: {
            "Filter": ["User", "Role", "Group", "LocalManagedPolicy", "AWSManagedPolicy"]
        },
    ),
    "iam:ListAccessKeys": ("list_access_keys", True, lambda t, a: {"UserName": t}),
    "iam:GetAccessKeyLastUsed": (
        "get_access_key_last_used",
        False,
        lambda t, a: {"AccessKeyId": t},
    ),
    "iam:GetAccountPasswordPolicy": ("get_account_password_policy", False, lambda t, a: {}),
    "s3control:GetPublicAccessBlock": (
        "get_public_access_block",
        False,
        lambda t, a: {"AccountId": a},
    ),
    "s3:ListBuckets": ("list_buckets", False, lambda t, a: {}),
    "s3:GetBucketLocation": ("get_bucket_location", False, lambda t, a: {"Bucket": t}),
    "s3:GetBucketPublicAccessBlock": ("get_public_access_block", False, lambda t, a: {"Bucket": t}),
    "s3:GetBucketPolicyStatus": ("get_bucket_policy_status", False, lambda t, a: {"Bucket": t}),
    "s3:GetBucketPolicy": ("get_bucket_policy", False, lambda t, a: {"Bucket": t}),
    "s3:GetBucketAcl": ("get_bucket_acl", False, lambda t, a: {"Bucket": t}),
    "s3:GetBucketEncryption": ("get_bucket_encryption", False, lambda t, a: {"Bucket": t}),
    "s3:GetBucketTagging": ("get_bucket_tagging", False, lambda t, a: {"Bucket": t}),
    "cloudtrail:DescribeTrails": (
        "describe_trails",
        False,
        lambda t, a: {"includeShadowTrails": True},
    ),
    "cloudtrail:GetTrailStatus": ("get_trail_status", False, lambda t, a: {"Name": t}),
    "cloudtrail:GetEventSelectors": ("get_event_selectors", False, lambda t, a: {"TrailName": t}),
}

SessionFactory = Callable[[frozenset[tuple[str, str]], dict[str, str] | None], ReadOnlySession]


def default_session_factory(
    allowed: frozenset[tuple[str, str]], credentials: dict[str, str] | None
) -> ReadOnlySession:
    return ReadOnlySession(allowed, credentials=credentials)


def _code(exc: ClientError) -> str:
    return str(exc.response.get("Error", {}).get("Code") or "UnknownError")[:64]


class AwsReadOnlyApi:
    def __init__(
        self,
        *,
        role_arn: str,
        external_id: str,
        regions: tuple[str, ...],
        session_name: str,
        session_factory: SessionFactory = default_session_factory,
    ) -> None:
        self._role_arn = role_arn
        self._external_id = external_id
        self._regions = regions
        self._session_name = session_name
        self._factory = session_factory
        self._target: ReadOnlySession | None = None
        self._identity: Identity | None = None

    def _assume(self) -> ReadOnlySession:
        if self._target is None:
            source = self._factory(SOURCE_OPERATIONS, None)
            sts = source.client("sts", self._regions[0])
            try:
                response = sts.assume_role(
                    RoleArn=self._role_arn,
                    RoleSessionName=self._session_name,
                    ExternalId=self._external_id,
                    DurationSeconds=SESSION_SECONDS,
                    Policy=session_policy_json(),
                )
            except ClientError as exc:
                raise CallFailedError(_code(exc)) from None
            except BotoCoreError:
                raise CallFailedError("NetworkError") from None
            credentials = {
                k: response["Credentials"][k]
                for k in ("AccessKeyId", "SecretAccessKey", "SessionToken")
            }
            self._target = self._factory(target_operations(), credentials)
            del credentials, response
        return self._target

    def identity(self) -> Identity:
        if self._identity is None:
            target = self._assume()
            try:
                caller = target.client("sts", self._regions[0]).get_caller_identity()
                aliases = target.client("iam", self._regions[0]).list_account_aliases()
            except ClientError as exc:
                raise CallFailedError(_code(exc)) from None
            except BotoCoreError:
                raise CallFailedError("NetworkError") from None
            alias_list = aliases.get("AccountAliases") or []
            self._identity = Identity(
                account_id=str(caller["Account"]),
                role_arn=str(caller["Arn"]),
                alias=str(alias_list[0]) if alias_list else None,
                regions=self._regions,
                synthetic=False,
            )
        return self._identity

    def pages(self, operation: str, target: str | None = None) -> Iterator[dict[str, Any]]:
        if operation not in OPERATIONS or operation not in _CALLS:
            raise CallFailedError("UnauthorizedOperation")
        identity = self.identity()
        method, paginated, build = _CALLS[operation]
        service = OPERATIONS[operation].service
        client = self._assume().client(service, self._regions[0])
        params = build(target, identity.account_id)
        try:
            if paginated and client.can_paginate(method):
                for page in client.get_paginator(method).paginate(**params):
                    page.pop("ResponseMetadata", None)
                    yield page
            else:
                response = getattr(client, method)(**params)
                response.pop("ResponseMetadata", None)
                yield response
        except ClientError as exc:
            raise CallFailedError(_code(exc)) from None
        except BotoCoreError:
            log.warning("aws call failed", extra={"operation": operation})
            raise CallFailedError("NetworkError") from None
