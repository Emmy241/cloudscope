"""The complete list of cloud operations CloudScope may perform (PLAN §1.4). Every one is a
read: Get, List or Describe. Fixture bundles may only contain these operations, the AWS adapter
(M3) refuses anything else before signing, and the documented IAM policy is derived from them.

`absent_codes` are error codes that mean "this configuration does not exist" (a fact, recorded
as an `ok` call with nothing found), as opposed to a coverage gap.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

Target = Literal["account", "user", "access_key", "bucket", "trail"]


@dataclass(frozen=True)
class Operation:
    name: str  # "<service>:<Operation>" as in IAM policy action names
    target: Target
    absent_codes: frozenset[str] = frozenset()

    @property
    def service(self) -> str:
        return self.name.split(":", 1)[0]

    @property
    def action(self) -> str:
        return self.name.split(":", 1)[1]


_OPS = [
    Operation("iam:ListAccountAliases", "account"),
    Operation("iam:GetAccountAuthorizationDetails", "account"),
    Operation("iam:ListAccessKeys", "user"),
    Operation("iam:GetAccessKeyLastUsed", "access_key"),
    Operation("iam:GetAccountPasswordPolicy", "account", frozenset({"NoSuchEntity"})),
    Operation(
        "s3control:GetPublicAccessBlock",
        "account",
        frozenset({"NoSuchPublicAccessBlockConfiguration"}),
    ),
    Operation("s3:ListBuckets", "account"),
    Operation("s3:GetBucketLocation", "bucket"),
    Operation(
        "s3:GetBucketPublicAccessBlock",
        "bucket",
        frozenset({"NoSuchPublicAccessBlockConfiguration"}),
    ),
    Operation("s3:GetBucketPolicyStatus", "bucket", frozenset({"NoSuchBucketPolicy"})),
    Operation("s3:GetBucketPolicy", "bucket", frozenset({"NoSuchBucketPolicy"})),
    Operation("s3:GetBucketAcl", "bucket"),
    Operation(
        "s3:GetBucketEncryption",
        "bucket",
        frozenset({"ServerSideEncryptionConfigurationNotFoundError"}),
    ),
    # Added in M2 (PLAN updated): only the `cloudscope:sensitive` tag is ever kept.
    Operation("s3:GetBucketTagging", "bucket", frozenset({"NoSuchTagSet"})),
    Operation("cloudtrail:DescribeTrails", "account"),
    Operation("cloudtrail:GetTrailStatus", "trail"),
    Operation("cloudtrail:GetEventSelectors", "trail"),
]

OPERATIONS: dict[str, Operation] = {op.name: op for op in _OPS}

# Error codes a call may end with. Anything else is recorded as `error`.
DENIED_CODES = frozenset({"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"})
THROTTLED_CODES = frozenset(
    {"Throttling", "ThrottlingException", "TooManyRequestsException", "RequestLimitExceeded"}
)
KNOWN_ERROR_CODES = (
    DENIED_CODES
    | THROTTLED_CODES
    | frozenset().union(*(op.absent_codes for op in _OPS))
    | frozenset({"InternalError", "ServiceUnavailable"})
)
