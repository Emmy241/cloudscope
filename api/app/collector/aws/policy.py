"""The read-only IAM policy, generated from the operation allowlist (ADR-003, layers L1-L2).

One source of truth: `app/collector/operations.py`. This module maps each API operation to the
IAM action that authorises it (they differ for some S3 calls) and renders the policy that:
* the target role is documented to carry (`docs/aws/cloudscope-readonly-policy.json`, checked
  equal by `test_readonly_policy.py`), and
* `AssumeRole` always passes inline as the session policy, so effective permissions are the
  intersection with whatever the target role really has.
"""

from __future__ import annotations

import json
from typing import Any

from app.collector.operations import OPERATIONS

# API operation -> IAM action, where they differ. Everything else is "<service>:<Operation>".
IAM_ACTION_OVERRIDES = {
    "s3:ListBuckets": "s3:ListAllMyBuckets",
    "s3:GetBucketEncryption": "s3:GetEncryptionConfiguration",
    "s3control:GetPublicAccessBlock": "s3:GetAccountPublicAccessBlock",
}

# Calls the source identity / any identity may make without a policy grant.
IDENTITY_OPERATIONS = frozenset({("sts", "GetCallerIdentity")})
SOURCE_OPERATIONS = frozenset({("sts", "AssumeRole"), ("sts", "GetCallerIdentity")})


def iam_action(operation: str) -> str:
    return IAM_ACTION_OVERRIDES.get(operation, operation)


# Logical operation -> botocore API operation name, where they differ. S3's bucket-level call is
# `GetPublicAccessBlock` (same name as the account-level s3control call); its IAM action is
# `s3:GetBucketPublicAccessBlock`. Found by the guard refusing it in the Stubber contract test.
API_OPERATION_OVERRIDES = {
    "s3:GetBucketPublicAccessBlock": "GetPublicAccessBlock",
}


def api_operation(operation: str) -> tuple[str, str]:
    service, action = operation.split(":", 1)
    return service, API_OPERATION_OVERRIDES.get(operation, action)


def target_operations() -> frozenset[tuple[str, str]]:
    """(botocore service name, API operation) pairs the assumed-role session may call."""
    return frozenset(api_operation(name) for name in OPERATIONS) | IDENTITY_OPERATIONS


def readonly_policy() -> dict[str, Any]:
    actions = sorted({iam_action(name) for name in OPERATIONS})
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "CloudScopeReadOnly",
                "Effect": "Allow",
                "Action": actions,
                "Resource": "*",
            }
        ],
    }


def session_policy_json() -> str:
    """Compact JSON for AssumeRole's `Policy` (AWS caps packed session policies)."""
    return json.dumps(readonly_policy(), separators=(",", ":"), sort_keys=True)
