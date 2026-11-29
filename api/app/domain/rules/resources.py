"""Resource rules: public S3 (CS-S3-001), bucket encryption (CS-S3-002), CloudTrail
(CS-LOG-001)."""

from __future__ import annotations

from typing import Any

from app.domain.policy.evaluator import condition_keys, statements
from app.domain.rules.base import InventoryView, Item, RuleResult
from app.domain.rules.iam import Rule, _strings

BPA = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
PUBLIC_URIS = (
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
)
BUCKET_OPS = {
    "bpa": "s3:GetBucketPublicAccessBlock",
    "status": "s3:GetBucketPolicyStatus",
    "policy": "s3:GetBucketPolicy",
    "acl": "s3:GetBucketAcl",
}


def _flags(settings: dict[str, Any] | None) -> dict[str, bool]:
    settings = settings or {}
    return {flag: bool(settings.get(flag)) for flag in BPA}


class PublicBucket(Rule):
    id = "CS-S3-001"
    title = "S3 bucket can be reached by anyone"
    severity = "high"
    rationale = (
        "S3 Block Public Access overrides public bucket policies and ACLs. Without it, a "
        'policy granting Principal "*" or an ACL grant to AllUsers or AuthenticatedUsers '
        "exposes the bucket to the internet."
    )
    evidence_fields = (
        "account and bucket Block Public Access flags",
        "bucket policy statement or ACL grant",
        "policy status",
    )
    remediation = (
        "Turn on all four Block Public Access settings at the account level (and on the bucket). "
        "If content must be public, serve it through a CDN with origin access control instead "
        "of a public bucket policy."
    )
    example = {
        "BlockPublicAcls": True,
        "IgnorePublicAcls": True,
        "BlockPublicPolicy": True,
        "RestrictPublicBuckets": True,
    }
    verification = "Re-run the analysis: CS-S3-001 should pass for this bucket."

    def evaluate(self, view: InventoryView) -> list[RuleResult]:
        account = next(iter(view.kind("account_bpa")), None)
        account_known = account is not None and account.attributes.get("present") is not None
        account_flags = _flags(account.attributes.get("settings") if account else None)
        results = []
        for bucket in view.kind("bucket"):
            gaps = set(bucket.attributes.get("gaps", []))
            bpa_known = BUCKET_OPS["bpa"] not in gaps
            bucket_flags = _flags(bucket.attributes.get("public_access_block"))
            if (account_known and all(account_flags.values())) or (
                bpa_known and all(bucket_flags.values())
            ):
                results.append(
                    RuleResult(self.id, bucket.name, "passed", "Block Public Access is fully on.")
                )
                continue
            if not account_known or not bpa_known:
                missing = [
                    level
                    for level, known in (("account", account_known), ("bucket", bpa_known))
                    if not known
                ]
                results.append(
                    RuleResult(
                        self.id,
                        bucket.name,
                        "not_assessed",
                        "Block Public Access settings were not collected "
                        + f"({' and '.join(missing)}), so exposure cannot be decided.",
                    )
                )
                continue
            blocks_policy = any(
                f["BlockPublicPolicy"] or f["RestrictPublicBuckets"]
                for f in (account_flags, bucket_flags)
            )
            blocks_acl = any(f["IgnorePublicAcls"] for f in (account_flags, bucket_flags))
            grants, unknown = self._public_grants(bucket, gaps)
            effective = [
                g
                for g in grants
                if (g["via"] == "acl" and not blocks_acl)
                or (g["via"] != "acl" and not blocks_policy)
            ]
            if not effective and unknown:
                results.append(
                    RuleResult(
                        self.id,
                        bucket.name,
                        "not_assessed",
                        "Block Public Access is not fully on and the policy or ACL was not "
                        "collected: " + ", ".join(sorted(unknown)),
                    )
                )
                continue
            bpa_fact = {
                "text": "Block Public Access is not fully on: account "
                + ", ".join(f"{k}={v}" for k, v in account_flags.items())
                + "; bucket "
                + (
                    ", ".join(f"{k}={v}" for k, v in bucket_flags.items())
                    if bucket.attributes.get("public_access_block") is not None
                    else "not configured"
                )
                + ".",
                "evidence": view.evidence(bucket, "/public_access_block", BUCKET_OPS["bpa"]),
            }
            if not effective:
                finding = self.draft(
                    severity="low",
                    confidence="high",
                    title=f"{bucket.name} is not protected by Block Public Access",
                    principal_arn=None,
                    resource_arn=bucket.arn,
                    facts=[bpa_fact],
                    inferences=[
                        {
                            "text": "No public grant was found, but nothing would stop one "
                            "being added: exposure is not blocked.",
                            "assumptions": ["Object-level ACLs are not collected."],
                        }
                    ],
                    discriminator="not-blocked",
                )
                results.append(RuleResult(self.id, bucket.name, "finding", finding=finding))
                continue
            sensitive = bool(bucket.attributes.get("sensitive"))
            conditional = all(g["conditional"] for g in effective)
            finding = self.draft(
                severity="critical" if sensitive else "high",
                confidence="medium" if conditional else "high",
                title=f"{bucket.name} is publicly accessible",
                principal_arn=None,
                resource_arn=bucket.arn,
                facts=[bpa_fact, *(g["fact"] for g in effective)],
                inferences=[
                    {
                        "text": "Anyone on the internet can "
                        + ("read or write" if any(g["write"] for g in effective) else "read")
                        + " objects in this bucket"
                        + (" (tagged sensitive)." if sensitive else "."),
                        "assumptions": [
                            "Object-level ACLs and object ownership settings are not collected."
                        ]
                        + (["Policy conditions are not evaluated."] if conditional else []),
                    }
                ],
                discriminator="public",
            )
            results.append(RuleResult(self.id, bucket.name, "finding", finding=finding))
        return results

    def _public_grants(self, bucket: Item, gaps: set[str]) -> tuple[list[dict[str, Any]], set[str]]:
        view_ops = BUCKET_OPS
        grants: list[dict[str, Any]] = []
        unknown: set[str] = set()
        if view_ops["policy"] in gaps:
            unknown.add(view_ops["policy"])
        for index, statement in enumerate(statements(bucket.attributes.get("policy"))):
            principal = statement.get("Principal")
            public = principal == "*" or (
                isinstance(principal, dict) and "*" in _strings(principal.get("AWS"))
            )
            if statement.get("Effect") == "Allow" and public:
                actions = [a.lower() for a in _strings(statement.get("Action"))]
                grants.append(
                    {
                        "via": "policy",
                        "conditional": bool(condition_keys(statement)),
                        "write": any(
                            a.startswith(("s3:put", "s3:delete")) or a in ("s3:*", "*")
                            for a in actions
                        ),
                        "fact": {
                            "text": f"Bucket policy statement {index} allows "
                            f'{", ".join(_strings(statement.get("Action")))} to Principal "*".',
                            "evidence": {
                                "item": bucket.arn,
                                "kind": "bucket",
                                "pointer": f"/policy/Statement/{index}",
                                "source_operation": view_ops["policy"],
                            },
                        },
                    }
                )
        if bucket.attributes.get("policy_is_public") and not grants:
            grants.append(
                {
                    "via": "status",
                    "conditional": False,
                    "write": False,
                    "fact": {
                        "text": "S3 reports the bucket policy as public (PolicyStatus.IsPublic).",
                        "evidence": {
                            "item": bucket.arn,
                            "kind": "bucket",
                            "pointer": "/policy_is_public",
                            "source_operation": view_ops["status"],
                        },
                    },
                }
            )
        if view_ops["acl"] in gaps:
            unknown.add(view_ops["acl"])
        for index, grant in enumerate(bucket.attributes.get("acl_grants") or []):
            if grant.get("grantee_uri") in PUBLIC_URIS:
                grants.append(
                    {
                        "via": "acl",
                        "conditional": False,
                        "write": grant.get("permission") in ("WRITE", "WRITE_ACP", "FULL_CONTROL"),
                        "fact": {
                            "text": f"ACL grants {grant.get('permission')} to "
                            f"{str(grant.get('grantee_uri')).rsplit('/', 1)[-1]}.",
                            "evidence": {
                                "item": bucket.arn,
                                "kind": "bucket",
                                "pointer": f"/acl_grants/{index}",
                                "source_operation": view_ops["acl"],
                            },
                        },
                    }
                )
        return grants, unknown


class BucketEncryption(Rule):
    id = "CS-S3-002"
    title = "S3 bucket has no default encryption configuration"
    severity = "low"
    rationale = (
        "A default encryption configuration states how new objects are encrypted. Since January "
        "2023 AWS applies SSE-S3 to new objects anyway, so a missing configuration mainly means "
        "the choice (for example SSE-KMS with your own key) has not been made explicit."
    )
    evidence_fields = ("GetBucketEncryption result or error",)
    remediation = "Set a default encryption configuration, ideally SSE-KMS with a managed key."
    example = {
        "Rules": [
            {
                "ApplyServerSideEncryptionByDefault": {
                    "SSEAlgorithm": "aws:kms",
                    "KMSMasterKeyID": "alias/example-key",
                },
                "BucketKeyEnabled": True,
            }
        ]
    }
    verification = "Re-run the analysis: CS-S3-002 should pass for this bucket."

    def evaluate(self, view: InventoryView) -> list[RuleResult]:
        results = []
        for bucket in view.kind("bucket"):
            encryption = bucket.attributes.get("encryption")
            if encryption is None:
                results.append(
                    RuleResult(
                        self.id,
                        bucket.name,
                        "not_assessed",
                        "s3:GetBucketEncryption did not answer.",
                    )
                )
            elif encryption:
                results.append(RuleResult(self.id, bucket.name, "passed"))
            else:
                finding = self.draft(
                    severity="low",
                    confidence="high",
                    title=f"{bucket.name} has no default encryption configuration",
                    principal_arn=None,
                    resource_arn=bucket.arn,
                    facts=[
                        {
                            "text": "GetBucketEncryption returned "
                            "ServerSideEncryptionConfigurationNotFoundError.",
                            "evidence": view.evidence(
                                bucket, "/encryption", "s3:GetBucketEncryption"
                            ),
                        }
                    ],
                    inferences=[
                        {
                            "text": "New objects get AWS's default SSE-S3, not a key you control.",
                            "assumptions": [
                                "AWS's default encryption for new objects applies (since 2023)."
                            ],
                        }
                    ],
                )
                results.append(RuleResult(self.id, bucket.name, "finding", finding=finding))
        return results


class InsufficientTrail(Rule):
    id = "CS-LOG-001"
    title = "Account activity may go unrecorded"
    severity = "medium"
    rationale = (
        "Without a multi-region trail that is logging management events with log-file "
        "validation, actions in the account (including an attacker's) may leave no "
        "trustworthy record."
    )
    evidence_fields = ("DescribeTrails", "GetTrailStatus", "GetEventSelectors")
    remediation = (
        "Create (or fix) one multi-region trail that is logging, includes management events "
        "and has log-file validation on, delivering to a protected bucket."
    )
    example = {
        "IsMultiRegionTrail": True,
        "EnableLogFileValidation": True,
        "EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True}],
    }
    verification = "Re-run the analysis: CS-LOG-001 should pass."

    REQUIREMENTS = (
        ("multi_region", "is single-region"),
        ("logging", "is not logging"),
        ("log_file_validation", "has log-file validation off"),
        ("management_events", "excludes management events"),
    )

    def evaluate(self, view: InventoryView) -> list[RuleResult]:
        if not view.call_ok("cloudtrail:DescribeTrails"):
            outcome = view.call_outcome("cloudtrail:DescribeTrails")
            return [
                RuleResult(
                    self.id,
                    "account",
                    "not_assessed",
                    f"cloudtrail:DescribeTrails was {outcome}.",
                )
            ]
        trails = view.kind("trail")
        if any(all(t.attributes.get(f) is True for f, _ in self.REQUIREMENTS) for t in trails):
            return [RuleResult(self.id, "account", "passed")]
        undecided = [
            t
            for t in trails
            if not any(t.attributes.get(f) is False for f, _ in self.REQUIREMENTS)
            and any(t.attributes.get(f) is None for f, _ in self.REQUIREMENTS)
        ]
        if undecided:
            return [
                RuleResult(
                    self.id,
                    "account",
                    "not_assessed",
                    "Trail status or event selectors were not collected for: "
                    + ", ".join(t.name for t in undecided),
                )
            ]
        facts = [
            {
                "text": f"Trail {t.name} "
                + "; ".join(text for f, text in self.REQUIREMENTS if t.attributes.get(f) is False)
                + ".",
                "evidence": view.evidence(t, None, "cloudtrail:DescribeTrails"),
            }
            for t in trails
        ] or [
            {
                "text": "No trails exist in the account.",
                "evidence": {
                    "item": "account",
                    "kind": "trail",
                    "pointer": None,
                    "source_operation": "cloudtrail:DescribeTrails",
                },
            }
        ]
        finding = self.draft(
            severity="medium",
            confidence="high",
            title="No trail records all management activity across regions",
            principal_arn=None,
            resource_arn=f"arn:aws:cloudtrail:::{view.account_id}",
            facts=facts,
            inferences=[
                {
                    "text": "Account activity, including an intruder's, may not be recorded or "
                    "may be recorded without integrity protection.",
                    "assumptions": [
                        "Organisation trails managed from another account are not visible here."
                    ],
                }
            ],
        )
        return [RuleResult(self.id, "account", "finding", finding=finding)]
