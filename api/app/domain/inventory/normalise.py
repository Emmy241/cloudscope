"""Normaliser: raw response pages -> typed inventory items (PLAN §1.10, threat T6).

Every kind copies an explicit field allowlist into a strict model (unknown fields are an
error), never the raw response. Notably:
* access key IDs are kept only as their last 4 characters plus an HMAC (for diffing);
* of all bucket tags, only `cloudscope:sensitive` is kept (tag values are free text);
* buckets and trails list the calls that did not answer (`gaps`), so later rules can say
  `not_assessed` instead of treating missing data as a pass.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.parse import unquote

from pydantic import BaseModel, ConfigDict

from app.collector.base import Collection
from app.domain.inventory.secrets import scan

SENSITIVE_TAG = "cloudscope:sensitive"
PASSWORD_POLICY_FIELDS = (
    "MinimumPasswordLength",
    "RequireSymbols",
    "RequireNumbers",
    "RequireUppercaseCharacters",
    "RequireLowercaseCharacters",
    "AllowUsersToChangePassword",
    "ExpirePasswords",
    "MaxPasswordAge",
    "PasswordReusePrevention",
    "HardExpiry",
)
BPA_FIELDS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


class _Attrs(BaseModel):
    model_config = ConfigDict(extra="forbid")


class UserAttrs(_Attrs):
    user_id: str | None
    path: str | None
    created: str | None
    attached_policies: list[str]
    inline_policies: list[str]
    groups: list[str]
    permissions_boundary: str | None


class GroupAttrs(_Attrs):
    group_id: str | None
    path: str | None
    attached_policies: list[str]
    inline_policies: list[str]


class RoleAttrs(_Attrs):
    role_id: str | None
    path: str | None
    created: str | None
    trust_policy: dict[str, Any] | None
    attached_policies: list[str]
    inline_policies: list[str]
    permissions_boundary: str | None
    last_used: str | None


class ManagedPolicyAttrs(_Attrs):
    policy_id: str | None
    aws_managed: bool
    attachment_count: int | None
    default_version: str | None
    document: dict[str, Any] | None


class InlinePolicyAttrs(_Attrs):
    principal_arn: str
    principal_kind: str
    policy_name: str
    document: dict[str, Any] | None


class AccessKeyAttrs(_Attrs):
    user: str
    last4: str
    status: str | None
    created: str | None
    last_used: str | None
    last_used_service: str | None
    gaps: list[str]


class PasswordPolicyAttrs(_Attrs):
    present: bool | None
    settings: dict[str, Any]
    gaps: list[str]


class AccountBpaAttrs(_Attrs):
    present: bool | None
    settings: dict[str, bool]
    gaps: list[str]


class BucketAttrs(_Attrs):
    region: str | None
    public_access_block: dict[str, bool] | None
    policy_is_public: bool | None
    policy: dict[str, Any] | None
    acl_grants: list[dict[str, str | None]] | None
    encryption: list[str] | None
    sensitive: bool
    gaps: list[str]


class TrailAttrs(_Attrs):
    home_region: str | None
    multi_region: bool | None
    log_file_validation: bool | None
    logging: bool | None
    management_events: bool | None
    s3_bucket: str | None
    gaps: list[str]


@dataclass(frozen=True)
class Item:
    kind: str
    natural_key: str
    arn: str | None
    name: str
    attributes: dict[str, Any]


class NormaliseError(ValueError):
    pass


def _str(value: Any) -> str | None:
    if isinstance(value, datetime):
        return value.isoformat()
    return value if isinstance(value, str) else None


def _doc(value: Any) -> dict[str, Any] | None:
    """Policy documents arrive as dicts (boto3 decodes IAM's URL-encoded JSON) or strings."""
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(unquote(value) if value.startswith("%7B") else value)
        except ValueError:
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def _arns(items: Any, field: str = "PolicyArn") -> list[str]:
    if not isinstance(items, list):
        return []
    return sorted(i[field] for i in items if isinstance(i, dict) and isinstance(i.get(field), str))


def _names(items: Any, field: str = "PolicyName") -> list[str]:
    return _arns(items, field)


def _inline(principal_arn: str, kind: str, items: Any) -> list[Item]:
    out = []
    for policy in items if isinstance(items, list) else []:
        if not isinstance(policy, dict) or not isinstance(policy.get("PolicyName"), str):
            continue
        attrs = InlinePolicyAttrs(
            principal_arn=principal_arn,
            principal_kind=kind,
            policy_name=policy["PolicyName"],
            document=_doc(policy.get("PolicyDocument")),
        )
        out.append(
            Item(
                "inline_policy",
                f"{principal_arn}#{policy['PolicyName']}",
                None,
                policy["PolicyName"],
                attrs.model_dump(),
            )
        )
    return out


def _gaps(collection: Collection, target: str | None, operations: tuple[str, ...]) -> list[str]:
    gaps = []
    for operation in operations:
        record = collection.outcome(operation, target)
        if record is None or record.outcome != "ok":
            gaps.append(operation)
    return gaps


def _iam(collection: Collection, key_mac: Callable[[str], str]) -> list[Item]:
    items: list[Item] = []
    for page in collection.all_pages("iam:GetAccountAuthorizationDetails"):
        for u in page.get("UserDetailList", []):
            if not isinstance(u, dict) or not isinstance(u.get("Arn"), str):
                continue
            boundary = u.get("PermissionsBoundary") or {}
            attrs = UserAttrs(
                user_id=_str(u.get("UserId")),
                path=_str(u.get("Path")),
                created=_str(u.get("CreateDate")),
                attached_policies=_arns(u.get("AttachedManagedPolicies")),
                inline_policies=_names(u.get("UserPolicyList")),
                groups=sorted(g for g in u.get("GroupList", []) if isinstance(g, str)),
                permissions_boundary=_str(boundary.get("PermissionsBoundaryArn")),
            )
            items.append(
                Item("user", u["Arn"], u["Arn"], str(u.get("UserName")), attrs.model_dump())
            )
            items += _inline(u["Arn"], "user", u.get("UserPolicyList"))
        for g in page.get("GroupDetailList", []):
            if not isinstance(g, dict) or not isinstance(g.get("Arn"), str):
                continue
            attrs_g = GroupAttrs(
                group_id=_str(g.get("GroupId")),
                path=_str(g.get("Path")),
                attached_policies=_arns(g.get("AttachedManagedPolicies")),
                inline_policies=_names(g.get("GroupPolicyList")),
            )
            items.append(
                Item("group", g["Arn"], g["Arn"], str(g.get("GroupName")), attrs_g.model_dump())
            )
            items += _inline(g["Arn"], "group", g.get("GroupPolicyList"))
        for r in page.get("RoleDetailList", []):
            if not isinstance(r, dict) or not isinstance(r.get("Arn"), str):
                continue
            boundary = r.get("PermissionsBoundary") or {}
            last_used = r.get("RoleLastUsed") or {}
            attrs_r = RoleAttrs(
                role_id=_str(r.get("RoleId")),
                path=_str(r.get("Path")),
                created=_str(r.get("CreateDate")),
                trust_policy=_doc(r.get("AssumeRolePolicyDocument")),
                attached_policies=_arns(r.get("AttachedManagedPolicies")),
                inline_policies=_names(r.get("RolePolicyList")),
                permissions_boundary=_str(boundary.get("PermissionsBoundaryArn")),
                last_used=_str(last_used.get("LastUsedDate")),
            )
            items.append(
                Item("role", r["Arn"], r["Arn"], str(r.get("RoleName")), attrs_r.model_dump())
            )
            items += _inline(r["Arn"], "role", r.get("RolePolicyList"))
        for p in page.get("Policies", []):
            if not isinstance(p, dict) or not isinstance(p.get("Arn"), str):
                continue
            default = _str(p.get("DefaultVersionId"))
            document = None
            for version in p.get("PolicyVersionList", []):
                if isinstance(version, dict) and version.get("IsDefaultVersion"):
                    document = _doc(version.get("Document"))
            count = p.get("AttachmentCount")
            attrs_p = ManagedPolicyAttrs(
                policy_id=_str(p.get("PolicyId")),
                aws_managed=p["Arn"].startswith("arn:aws:iam::aws:policy/"),
                attachment_count=count if isinstance(count, int) else None,
                default_version=default,
                document=document,
            )
            items.append(
                Item(
                    "managed_policy",
                    p["Arn"],
                    p["Arn"],
                    str(p.get("PolicyName")),
                    attrs_p.model_dump(),
                )
            )

    users = {i.name: i.natural_key for i in items if i.kind == "user"}
    for user in users:
        for page in collection.all_pages("iam:ListAccessKeys", user):
            for key in page.get("AccessKeyMetadata", []):
                key_id = key.get("AccessKeyId") if isinstance(key, dict) else None
                if not isinstance(key_id, str) or len(key_id) < 8:
                    continue
                used_page = collection.first("iam:GetAccessKeyLastUsed", key_id) or {}
                used = used_page.get("AccessKeyLastUsed") or {}
                attrs_k = AccessKeyAttrs(
                    user=user,
                    last4=key_id[-4:],
                    status=_str(key.get("Status")),
                    created=_str(key.get("CreateDate")),
                    last_used=_str(used.get("LastUsedDate")),
                    last_used_service=_str(used.get("ServiceName")),
                    gaps=_gaps(collection, key_id, ("iam:GetAccessKeyLastUsed",)),
                )
                items.append(
                    Item(
                        "access_key", key_mac(key_id), None, f"…{key_id[-4:]}", attrs_k.model_dump()
                    )
                )
    return items


def _account(collection: Collection) -> list[Item]:
    items = []
    pp = collection.outcome("iam:GetAccountPasswordPolicy")
    page = collection.first("iam:GetAccountPasswordPolicy") or {}
    policy = page.get("PasswordPolicy") or {}
    present = None if pp is None or pp.outcome != "ok" else not pp.absent
    attrs = PasswordPolicyAttrs(
        present=present,
        settings={f: policy[f] for f in PASSWORD_POLICY_FIELDS if f in policy},
        gaps=_gaps(collection, None, ("iam:GetAccountPasswordPolicy",)),
    )
    items.append(
        Item("password_policy", "account", None, "Account password policy", attrs.model_dump())
    )

    bpa_call = collection.outcome("s3control:GetPublicAccessBlock")
    bpa_page = collection.first("s3control:GetPublicAccessBlock") or {}
    config = bpa_page.get("PublicAccessBlockConfiguration") or {}
    attrs_b = AccountBpaAttrs(
        present=None if bpa_call is None or bpa_call.outcome != "ok" else not bpa_call.absent,
        settings={f: bool(config[f]) for f in BPA_FIELDS if f in config},
        gaps=_gaps(collection, None, ("s3control:GetPublicAccessBlock",)),
    )
    items.append(
        Item("account_bpa", "account", None, "Account S3 Block Public Access", attrs_b.model_dump())
    )
    return items


def _buckets(collection: Collection) -> list[Item]:
    items = []
    names = [
        b["Name"]
        for page in collection.all_pages("s3:ListBuckets")
        for b in page.get("Buckets", [])
        if isinstance(b, dict) and isinstance(b.get("Name"), str)
    ]
    for name in names:
        location = collection.first("s3:GetBucketLocation", name) or {}
        bpa = (collection.first("s3:GetBucketPublicAccessBlock", name) or {}).get(
            "PublicAccessBlockConfiguration"
        )
        status_page = collection.first("s3:GetBucketPolicyStatus", name)
        status_call = collection.outcome("s3:GetBucketPolicyStatus", name)
        policy_page = collection.first("s3:GetBucketPolicy", name) or {}
        acl_call = collection.outcome("s3:GetBucketAcl", name)
        acl_page = collection.first("s3:GetBucketAcl", name) or {}
        enc_call = collection.outcome("s3:GetBucketEncryption", name)
        enc_page = collection.first("s3:GetBucketEncryption", name) or {}
        tags = (collection.first("s3:GetBucketTagging", name) or {}).get("TagSet", [])

        if status_page:
            is_public = bool((status_page.get("PolicyStatus") or {}).get("IsPublic"))
        elif status_call is not None and status_call.outcome == "ok" and status_call.absent:
            is_public = False
        else:
            is_public = None
        grants = None
        if acl_call is not None and acl_call.outcome == "ok":
            grants = []
            for g in acl_page.get("Grants", []):
                grantee = g.get("Grantee", {}) if isinstance(g, dict) else {}
                grants.append(
                    {
                        "grantee_type": _str(grantee.get("Type")),
                        "grantee_uri": _str(grantee.get("URI")),
                        "permission": _str(g.get("Permission")) if isinstance(g, dict) else None,
                    }
                )
        encryption = None
        if enc_call is not None and enc_call.outcome == "ok":
            rules = (enc_page.get("ServerSideEncryptionConfiguration") or {}).get("Rules", [])
            encryption = sorted(
                str(r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"])
                for r in rules
                if isinstance(r, dict)
                and isinstance(r.get("ApplyServerSideEncryptionByDefault"), dict)
                and "SSEAlgorithm" in r["ApplyServerSideEncryptionByDefault"]
            )
        sensitive = any(
            isinstance(t, dict) and t.get("Key") == SENSITIVE_TAG and t.get("Value") == "true"
            for t in tags
        )
        attrs = BucketAttrs(
            region=_str(location.get("LocationConstraint")) or "us-east-1",
            public_access_block=(
                {f: bool(bpa[f]) for f in BPA_FIELDS if f in bpa} if isinstance(bpa, dict) else None
            ),
            policy_is_public=is_public,
            policy=_doc(policy_page.get("Policy")),
            acl_grants=grants,
            encryption=encryption,
            sensitive=sensitive,
            gaps=_gaps(
                collection,
                name,
                (
                    "s3:GetBucketLocation",
                    "s3:GetBucketPublicAccessBlock",
                    "s3:GetBucketPolicyStatus",
                    "s3:GetBucketPolicy",
                    "s3:GetBucketAcl",
                    "s3:GetBucketEncryption",
                    "s3:GetBucketTagging",
                ),
            ),
        )
        items.append(Item("bucket", name, f"arn:aws:s3:::{name}", name, attrs.model_dump()))
    return items


def _trails(collection: Collection) -> list[Item]:
    items = []
    for page in collection.all_pages("cloudtrail:DescribeTrails"):
        for t in page.get("trailList", []):
            if not isinstance(t, dict) or not isinstance(t.get("TrailARN"), str):
                continue
            arn = t["TrailARN"]
            status_call = collection.outcome("cloudtrail:GetTrailStatus", arn)
            status = collection.first("cloudtrail:GetTrailStatus", arn) or {}
            selectors_call = collection.outcome("cloudtrail:GetEventSelectors", arn)
            selectors = collection.first("cloudtrail:GetEventSelectors", arn) or {}
            management = None
            if selectors_call is not None and selectors_call.outcome == "ok":
                basic = selectors.get("EventSelectors", [])
                advanced = selectors.get("AdvancedEventSelectors", [])
                management = any(
                    isinstance(s, dict) and s.get("IncludeManagementEvents", False) for s in basic
                ) or bool(advanced)
            attrs = TrailAttrs(
                home_region=_str(t.get("HomeRegion")),
                multi_region=t.get("IsMultiRegionTrail")
                if isinstance(t.get("IsMultiRegionTrail"), bool)
                else None,
                log_file_validation=(
                    t.get("LogFileValidationEnabled")
                    if isinstance(t.get("LogFileValidationEnabled"), bool)
                    else None
                ),
                logging=(
                    bool(status.get("IsLogging"))
                    if status_call is not None and status_call.outcome == "ok"
                    else None
                ),
                management_events=management,
                s3_bucket=_str(t.get("S3BucketName")),
                gaps=_gaps(
                    collection, arn, ("cloudtrail:GetTrailStatus", "cloudtrail:GetEventSelectors")
                ),
            )
            items.append(Item("trail", arn, arn, str(t.get("Name")), attrs.model_dump()))
    return items


def key_hasher(secret_key: str) -> Callable[[str], str]:
    def mac(key_id: str) -> str:
        return hmac.new(
            secret_key.encode(), b"access-key:" + key_id.encode(), hashlib.sha256
        ).hexdigest()

    return mac


def normalise(collection: Collection, key_mac: Callable[[str], str]) -> list[Item]:
    items = (
        _iam(collection, key_mac)
        + _account(collection)
        + _buckets(collection)
        + _trails(collection)
    )
    seen: set[tuple[str, str]] = set()
    unique = []
    for item in items:
        if (item.kind, item.natural_key) not in seen:
            seen.add((item.kind, item.natural_key))
            unique.append(item)
    return unique


def secret_hits(items: list[Item]) -> list[str]:
    """Secret-shaped strings in normalised items (kinds and locations only)."""
    hits = []
    for item in items:
        for hit in scan({"name": item.name, "arn": item.arn, "attributes": item.attributes}):
            hits.append(f"{item.kind}:{hit.kind}")
    return sorted(set(hits))


def counts(items: list[Item]) -> dict[str, int]:
    out: dict[str, int] = {}
    for item in items:
        out[item.kind] = out.get(item.kind, 0) + 1
    return dict(sorted(out.items()))


__all__ = ["Item", "NormaliseError", "counts", "key_hasher", "normalise", "secret_hits"]
