"""Builds the synthetic scenario bundles (PLAN §1.9) in boto3 response shape.

    uv run python -m fixtures.build_scenarios           # check committed bundles are current
    uv run python -m fixtures.build_scenarios --write   # regenerate (review the diff in the PR)

All data is synthetic. Account IDs are AWS documentation examples (111122223333 analysed,
444455556666 external, 999988887777 CloudScope's own source account). Access key IDs end in
EXAMPLE, the AWS documentation convention for non-functional keys.
"""

from __future__ import annotations

import copy
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

ACCOUNT = "111122223333"
EXTERNAL = "444455556666"
SOURCE = "999988887777"
REGION = "eu-west-1"
COLLECTED_AT = "2026-11-29T10:00:00Z"
ROOT = Path(__file__).parent / "scenarios"
TRAIL_ARN = f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/org-trail"

ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
READONLY_ARN = "arn:aws:iam::aws:policy/ReadOnlyAccess"
DEPLOY_ARN = f"arn:aws:iam::{ACCOUNT}:policy/acme-app-deploy"


def arn(kind: str, name: str) -> str:
    return f"arn:aws:iam::{ACCOUNT}:{kind}/{name}"


def doc(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(action: Any, resource: Any = "*", **extra: Any) -> dict[str, Any]:
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def trust(principal: dict[str, Any], condition: dict[str, Any] | None = None) -> dict[str, Any]:
    statement: dict[str, Any] = {
        "Effect": "Allow",
        "Principal": principal,
        "Action": "sts:AssumeRole",
    }
    if condition:
        statement["Condition"] = condition
    return doc(statement)


def user(
    name: str,
    *,
    policies: Sequence[str] = (),
    inline: dict[str, Any] | None = None,
    groups: Sequence[str] = (),
) -> dict[str, Any]:
    return {
        "Path": "/",
        "UserName": name,
        "UserId": "AIDA" + name.upper().replace("-", "")[:9].ljust(9, "X") + "EXAMPLE",
        "Arn": arn("user", name),
        "CreateDate": "2025-01-15T09:00:00Z",
        "UserPolicyList": [
            {"PolicyName": k, "PolicyDocument": v} for k, v in (inline or {}).items()
        ],
        "GroupList": list(groups),
        "AttachedManagedPolicies": [
            {"PolicyName": p.rsplit("/", 1)[1], "PolicyArn": p} for p in policies
        ],
        "Tags": [],
    }


def group(
    name: str, *, policies: Sequence[str] = (), inline: dict[str, Any] | None = None
) -> dict[str, Any]:
    return {
        "Path": "/",
        "GroupName": name,
        "GroupId": "AGPA" + name.upper().replace("-", "")[:9].ljust(9, "X") + "EXAMPLE",
        "Arn": arn("group", name),
        "CreateDate": "2025-01-15T09:00:00Z",
        "GroupPolicyList": [
            {"PolicyName": k, "PolicyDocument": v} for k, v in (inline or {}).items()
        ],
        "AttachedManagedPolicies": [
            {"PolicyName": p.rsplit("/", 1)[1], "PolicyArn": p} for p in policies
        ],
    }


def role(
    name: str,
    trust_doc: dict[str, Any],
    *,
    policies: Sequence[str] = (),
    inline: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "Path": "/",
        "RoleName": name,
        "RoleId": "AROA" + name.upper().replace("-", "")[:9].ljust(9, "X") + "EXAMPLE",
        "Arn": arn("role", name),
        "CreateDate": "2025-01-15T09:00:00Z",
        "AssumeRolePolicyDocument": trust_doc,
        "InstanceProfileList": [],
        "RolePolicyList": [
            {"PolicyName": k, "PolicyDocument": v} for k, v in (inline or {}).items()
        ],
        "AttachedManagedPolicies": [
            {"PolicyName": p.rsplit("/", 1)[1], "PolicyArn": p} for p in policies
        ],
        "Tags": [],
        "RoleLastUsed": {"LastUsedDate": "2026-11-20T08:00:00Z", "Region": REGION},
    }


def managed(policy_arn: str, document: dict[str, Any], attachments: int) -> dict[str, Any]:
    name = policy_arn.rsplit("/", 1)[1]
    return {
        "PolicyName": name,
        "PolicyId": "ANPA" + name.upper().replace("-", "")[:9].ljust(9, "X") + "EXAMPLE",
        "Arn": policy_arn,
        "Path": "/",
        "DefaultVersionId": "v1",
        "AttachmentCount": attachments,
        "IsAttachable": True,
        "PolicyVersionList": [{"Document": document, "VersionId": "v1", "IsDefaultVersion": True}],
    }


ALL_BPA = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}
NO_BPA = dict.fromkeys(ALL_BPA, False)
PRIVATE_ACL = {
    "Owner": {"ID": "owner-canonical-id-example"},
    "Grants": [
        {
            "Grantee": {"ID": "owner-canonical-id-example", "Type": "CanonicalUser"},
            "Permission": "FULL_CONTROL",
        }
    ],
}


def aes(algorithm: str = "AES256") -> dict[str, Any]:
    return {
        "ServerSideEncryptionConfiguration": {
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": algorithm}}]
        }
    }


class Account:
    """Mutable description of the synthetic account; `bundle()` renders boto3 shapes."""

    def __init__(self) -> None:
        self.users: dict[str, dict[str, Any]] = {
            "ops-bob": user("ops-bob", policies=[READONLY_ARN], groups=["developers"]),
        }
        self.groups: dict[str, dict[str, Any]] = {
            "developers": group("developers", policies=[READONLY_ARN]),
        }
        self.roles: dict[str, dict[str, Any]] = {
            "CloudScopeReadOnly": role(
                "CloudScopeReadOnly",
                trust(
                    {"AWS": f"arn:aws:iam::{SOURCE}:root"},
                    {"StringEquals": {"sts:ExternalId": "cloudscope-external-id-example"}},
                ),
                policies=[READONLY_ARN],
            ),
            "app-deploy": role(
                "app-deploy", trust({"Service": "codebuild.amazonaws.com"}), policies=[DEPLOY_ARN]
            ),
        }
        self.policies: dict[str, dict[str, Any]] = {
            ADMIN_ARN: managed(ADMIN_ARN, doc(allow("*")), 0),
            READONLY_ARN: managed(
                READONLY_ARN,
                doc(
                    allow(["s3:Get*", "s3:List*", "iam:Get*", "iam:List*", "cloudtrail:Describe*"])
                ),
                3,
            ),
            DEPLOY_ARN: managed(
                DEPLOY_ARN,
                doc(allow(["s3:PutObject", "s3:GetObject"], "arn:aws:s3:::acme-app-logs/*")),
                1,
            ),
        }
        self.keys: dict[str, list[dict[str, Any]]] = {
            "ops-bob": [
                {
                    "UserName": "ops-bob",
                    "AccessKeyId": "AKIAOPSBOB111EXAMPLE",
                    "Status": "Active",
                    "CreateDate": "2026-10-01T09:00:00Z",
                    "_last_used": "2026-11-28T17:00:00Z",
                }
            ]
        }
        self.password_policy: dict[str, Any] | None = {
            "MinimumPasswordLength": 14,
            "RequireSymbols": True,
            "RequireNumbers": True,
            "RequireUppercaseCharacters": True,
            "RequireLowercaseCharacters": True,
            "AllowUsersToChangePassword": True,
            "ExpirePasswords": False,
            "PasswordReusePrevention": 24,
        }
        self.account_bpa: dict[str, bool] | None = dict(ALL_BPA)
        self.buckets: dict[str, dict[str, Any]] = {
            "acme-app-logs": {
                "bpa": dict(ALL_BPA),
                "policy": None,
                "public": False,
                "acl": PRIVATE_ACL,
                "enc": aes(),
                "tags": None,
            },
            "customer-exports": {
                "bpa": dict(ALL_BPA),
                "policy": None,
                "public": False,
                "acl": PRIVATE_ACL,
                "enc": aes("aws:kms"),
                "tags": [
                    {"Key": "cloudscope:sensitive", "Value": "true"},
                    {"Key": "team", "Value": "data"},
                ],
            },
        }
        self.trails: dict[str, dict[str, Any]] = {
            TRAIL_ARN: {
                "name": "org-trail",
                "multi": True,
                "lfv": True,
                "logging": True,
                "mgmt": True,
                "bucket": "acme-cloudtrail-logs",
            }
        }
        self.errors: dict[str, str] = {}
        self.split_details = True

    def attachment_counts(self) -> None:
        counts = dict.fromkeys(self.policies, 0)
        for principal in [*self.users.values(), *self.groups.values(), *self.roles.values()]:
            for attached in principal["AttachedManagedPolicies"]:
                counts[attached["PolicyArn"]] = counts.get(attached["PolicyArn"], 0) + 1
        for policy_arn, count in counts.items():
            self.policies[policy_arn]["AttachmentCount"] = count

    def bundle(self, scenario: str, title: str, description: str) -> dict[str, Any]:
        self.attachment_counts()
        responses: dict[str, list[dict[str, Any]]] = {}
        responses["iam:ListAccountAliases"] = [
            {"AccountAliases": [f"acme-{scenario.split('-')[0]}"], "IsTruncated": False}
        ]
        users, groups = list(self.users.values()), list(self.groups.values())
        roles, policies = list(self.roles.values()), list(self.policies.values())
        if self.split_details:
            responses["iam:GetAccountAuthorizationDetails"] = [
                {
                    "UserDetailList": users,
                    "GroupDetailList": groups,
                    "RoleDetailList": [],
                    "Policies": [],
                    "IsTruncated": True,
                    "Marker": "page-2",
                },
                {
                    "UserDetailList": [],
                    "GroupDetailList": [],
                    "RoleDetailList": roles,
                    "Policies": [],
                    "IsTruncated": True,
                    "Marker": "page-3",
                },
                {
                    "UserDetailList": [],
                    "GroupDetailList": [],
                    "RoleDetailList": [],
                    "Policies": policies,
                    "IsTruncated": False,
                },
            ]
        else:
            responses["iam:GetAccountAuthorizationDetails"] = [
                {
                    "UserDetailList": users,
                    "GroupDetailList": groups,
                    "RoleDetailList": roles,
                    "Policies": policies,
                    "IsTruncated": False,
                }
            ]
        for name in self.users:
            keys = self.keys.get(name, [])
            responses[f"iam:ListAccessKeys@{name}"] = [
                {
                    "AccessKeyMetadata": [
                        {k: v for k, v in key.items() if not k.startswith("_")} for key in keys
                    ],
                    "IsTruncated": False,
                }
            ]
            for key in keys:
                used: dict[str, Any] = {"Region": "N/A", "ServiceName": "N/A"}
                if key.get("_last_used"):
                    used = {
                        "LastUsedDate": key["_last_used"],
                        "ServiceName": "s3",
                        "Region": REGION,
                    }
                responses[f"iam:GetAccessKeyLastUsed@{key['AccessKeyId']}"] = [
                    {"UserName": name, "AccessKeyLastUsed": used}
                ]
        if self.password_policy is None:
            self.errors.setdefault("iam:GetAccountPasswordPolicy", "NoSuchEntity")
        else:
            responses["iam:GetAccountPasswordPolicy"] = [{"PasswordPolicy": self.password_policy}]
        if self.account_bpa is None:
            self.errors.setdefault(
                "s3control:GetPublicAccessBlock", "NoSuchPublicAccessBlockConfiguration"
            )
        else:
            responses["s3control:GetPublicAccessBlock"] = [
                {"PublicAccessBlockConfiguration": self.account_bpa}
            ]
        responses["s3:ListBuckets"] = [
            {
                "Buckets": [
                    {"Name": n, "CreationDate": "2025-03-01T09:00:00Z"} for n in self.buckets
                ],
                "Owner": {"ID": "owner-canonical-id-example"},
            }
        ]
        for name, b in self.buckets.items():
            responses[f"s3:GetBucketLocation@{name}"] = [{"LocationConstraint": REGION}]
            if b["bpa"] is None:
                self.errors.setdefault(
                    f"s3:GetBucketPublicAccessBlock@{name}", "NoSuchPublicAccessBlockConfiguration"
                )
            else:
                responses[f"s3:GetBucketPublicAccessBlock@{name}"] = [
                    {"PublicAccessBlockConfiguration": b["bpa"]}
                ]
            if b["policy"] is None:
                self.errors.setdefault(f"s3:GetBucketPolicyStatus@{name}", "NoSuchBucketPolicy")
                self.errors.setdefault(f"s3:GetBucketPolicy@{name}", "NoSuchBucketPolicy")
            else:
                responses[f"s3:GetBucketPolicyStatus@{name}"] = [
                    {"PolicyStatus": {"IsPublic": b["public"]}}
                ]
                responses[f"s3:GetBucketPolicy@{name}"] = [
                    {"Policy": json.dumps(b["policy"], separators=(",", ":"))}
                ]
            responses[f"s3:GetBucketAcl@{name}"] = [b["acl"]]
            if b["enc"] is None:
                self.errors.setdefault(
                    f"s3:GetBucketEncryption@{name}",
                    "ServerSideEncryptionConfigurationNotFoundError",
                )
            else:
                responses[f"s3:GetBucketEncryption@{name}"] = [b["enc"]]
            if b["tags"] is None:
                self.errors.setdefault(f"s3:GetBucketTagging@{name}", "NoSuchTagSet")
            else:
                responses[f"s3:GetBucketTagging@{name}"] = [{"TagSet": b["tags"]}]
        responses["cloudtrail:DescribeTrails"] = [
            {
                "trailList": [
                    {
                        "Name": t["name"],
                        "S3BucketName": t["bucket"],
                        "IsMultiRegionTrail": t["multi"],
                        "HomeRegion": REGION,
                        "TrailARN": trail_arn,
                        "LogFileValidationEnabled": t["lfv"],
                        "IsOrganizationTrail": False,
                    }
                    for trail_arn, t in self.trails.items()
                ]
            }
        ]
        for trail_arn, t in self.trails.items():
            responses[f"cloudtrail:GetTrailStatus@{trail_arn}"] = [{"IsLogging": t["logging"]}]
            responses[f"cloudtrail:GetEventSelectors@{trail_arn}"] = [
                {
                    "TrailARN": trail_arn,
                    "EventSelectors": [
                        {
                            "ReadWriteType": "All",
                            "IncludeManagementEvents": t["mgmt"],
                            "DataResources": [],
                        }
                    ],
                }
            ]
        for error_key in list(self.errors):
            responses.pop(error_key, None)
        return {
            "schema_version": "1.0",
            "scenario": scenario,
            "title": title,
            "description": description,
            "identity": {
                "account_id": ACCOUNT,
                "role_arn": arn("role", "CloudScopeReadOnly"),
                "alias": f"acme-{scenario.split('-')[0]}",
                "regions": [REGION],
            },
            "collected_at": COLLECTED_AT,
            "responses": dict(sorted(responses.items())),
            "errors": dict(sorted(self.errors.items())),
        }


# --- scenario edits ------------------------------------------------------------------------


def s1(a: Account) -> None:
    a.users["dev-alice"] = user(
        "dev-alice",
        groups=["developers"],
        inline={
            "lambda-deploy": doc(
                allow("iam:PassRole"),
                allow(["lambda:CreateFunction", "lambda:InvokeFunction"]),
            )
        },
    )
    a.roles["ops-automation"] = role(
        "ops-automation", trust({"Service": "lambda.amazonaws.com"}), policies=[ADMIN_ARN]
    )


def s2(a: Account) -> None:
    a.roles["vendor-sync"] = role(
        "vendor-sync",
        trust({"AWS": f"arn:aws:iam::{EXTERNAL}:root"}),
        inline={"read-exports": doc(allow("s3:GetObject", "arn:aws:s3:::customer-exports/*"))},
    )


def s3(a: Account) -> None:
    a.groups["legacy-admins"] = group("legacy-admins", inline={"everything": doc(allow("*"))})
    a.users["ci-legacy"] = user("ci-legacy", groups=["legacy-admins"])
    a.keys["ci-legacy"] = [
        {
            "UserName": "ci-legacy",
            "AccessKeyId": "AKIACILEGACY1EXAMPLE",
            "Status": "Active",
            "CreateDate": "2025-10-25T09:00:00Z",
            "_last_used": "2025-11-01T12:00:00Z",
        }
    ]


def s4(a: Account) -> None:
    a.account_bpa = dict(NO_BPA)
    a.buckets["marketing-assets"] = {
        "bpa": None,
        "policy": doc(
            {
                "Sid": "PublicRead",
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::marketing-assets/*",
            }
        ),
        "public": True,
        "acl": PRIVATE_ACL,
        "enc": aes(),
        "tags": None,
    }
    trail_arn = f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/app-trail"
    a.trails = {
        trail_arn: {
            "name": "app-trail",
            "multi": False,
            "lfv": False,
            "logging": False,
            "mgmt": True,
            "bucket": "acme-cloudtrail-logs",
        }
    }


def s5(a: Account) -> None:
    s1(a)
    a.errors["s3:GetBucketPolicy@customer-exports"] = "AccessDenied"
    a.errors["s3:GetBucketPolicyStatus@customer-exports"] = "AccessDenied"
    a.errors["s3:GetBucketPublicAccessBlock@customer-exports"] = "AccessDenied"
    a.errors["s3control:GetPublicAccessBlock"] = "AccessDenied"
    a.errors[f"cloudtrail:GetEventSelectors@{TRAIL_ARN}"] = "Throttling"


def s6(a: Account) -> None:
    """s1-s4 with their fixes applied."""
    s1(a)
    s2(a)
    s3(a)
    a.users["dev-alice"]["UserPolicyList"] = [
        {"PolicyName": "lambda-deploy", "PolicyDocument": doc(allow("lambda:InvokeFunction"))}
    ]
    a.roles["vendor-sync"]["AssumeRolePolicyDocument"] = trust(
        {"AWS": f"arn:aws:iam::{EXTERNAL}:root"},
        {"StringEquals": {"sts:ExternalId": "vendor-external-id-example"}},
    )
    a.groups["legacy-admins"]["GroupPolicyList"] = [
        {
            "PolicyName": "everything",
            "PolicyDocument": doc(allow("s3:GetObject", "arn:aws:s3:::acme-app-logs/*")),
        }
    ]
    a.keys["ci-legacy"][0]["Status"] = "Inactive"
    a.buckets["marketing-assets"] = {
        "bpa": dict(ALL_BPA),
        "policy": None,
        "public": False,
        "acl": PRIVATE_ACL,
        "enc": aes(),
        "tags": None,
    }


SCENARIOS = {
    "s1-passrole-escalation": (
        s1,
        "PassRole escalation",
        "dev-alice can pass ops-automation (AdministratorAccess) to a Lambda function she creates and invokes.",
    ),
    "s2-external-trust": (
        s2,
        "External account trust",
        "vendor-sync trusts account 444455556666 with no ExternalId and can read the sensitive bucket customer-exports.",
    ),
    "s3-group-wildcard-stale-key": (
        s3,
        "Group wildcard and stale key",
        "ci-legacy has a 400-day-old active key and is in legacy-admins, whose inline policy allows everything.",
    ),
    "s4-public-bucket-no-trail": (
        s4,
        "Public bucket, no effective trail",
        "Account Block Public Access is off, marketing-assets allows anonymous reads, and the only trail is single-region with logging stopped.",
    ),
    "s5-partial-coverage": (
        s5,
        "Partial coverage",
        "Scenario s1 where Block Public Access and the bucket policy of customer-exports were denied and the trail's event selectors were throttled.",
    ),
    "s6-remediated": (s6, "Remediated", "Scenarios s1 to s4 with their fixes applied."),
}


def build() -> dict[str, dict[str, Any]]:
    out = {}
    for name, (edit, title, description) in SCENARIOS.items():
        account = Account()
        edit(account)
        out[name] = account.bundle(name, title, description)
    return out


def render(bundle: dict[str, Any]) -> str:
    return json.dumps(bundle, indent=1, sort_keys=False) + "\n"


def main(argv: list[str]) -> int:
    stale = []
    for name, bundle in build().items():
        path = ROOT / name / "bundle.json"
        text = render(copy.deepcopy(bundle))
        if "--write" in argv:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            stale.append(name)
    if stale:
        print("stale bundles (run with --write and review the diff):", ", ".join(stale))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
