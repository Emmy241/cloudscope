"""Hygiene rules: stale access keys (CS-IAM-004), password policy (CS-ACCT-001)."""

from __future__ import annotations

from datetime import datetime, timedelta

from app.domain.rules.base import InventoryView, RuleResult, sentence
from app.domain.rules.iam import Rule

STALE = timedelta(days=90)
PASSWORD_BASELINE = {
    "MinimumPasswordLength": 14,
    "PasswordReusePrevention": 24,
}
PASSWORD_REQUIRED = (
    "RequireSymbols",
    "RequireNumbers",
    "RequireUppercaseCharacters",
    "RequireLowercaseCharacters",
)


def _parse(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


class StaleAccessKey(Rule):
    id = "CS-IAM-004"
    title = "Active access key is old or unused"
    severity = "medium"
    rationale = (
        "Long-lived access keys are the credential most often leaked. A key older than 90 days "
        "or unused for 90 days should be rotated or removed."
    )
    evidence_fields = ("key last 4 characters", "created", "last used")
    remediation = (
        "Rotate the key (create a new one, switch the workload, deactivate and delete the old "
        "one), or delete it if unused. Prefer roles over long-lived keys."
    )
    verification = "Re-run the analysis: CS-IAM-004 should pass for this key."

    def evaluate(self, view: InventoryView) -> list[RuleResult]:
        results = []
        for key in view.kind("access_key"):
            attrs = key.attributes
            # The natural key is the key ID's HMAC: unique without revealing the ID.
            subject = key.natural_key
            if attrs.get("status") != "Active":
                results.append(RuleResult(self.id, subject, "passed", "Key is inactive."))
                continue
            created = _parse(attrs.get("created"))
            last_used = _parse(attrs.get("last_used"))
            reasons = []
            if created is not None and view.collected_at - created > STALE:
                reasons.append(f"created {(view.collected_at - created).days} days ago")
            if not reasons and "iam:GetAccessKeyLastUsed" in attrs.get("gaps", []):
                results.append(
                    RuleResult(self.id, subject, "not_assessed", "Last use was not collected.")
                )
                continue
            if last_used is not None and view.collected_at - last_used > STALE:
                reasons.append(f"last used {(view.collected_at - last_used).days} days ago")
            if created is None:
                results.append(
                    RuleResult(self.id, subject, "not_assessed", "Creation date unknown.")
                )
                continue
            if not reasons:
                results.append(RuleResult(self.id, subject, "passed"))
                continue
            user = next((u for u in view.kind("user") if u.name == attrs.get("user")), None)
            finding = self.draft(
                severity="medium",
                confidence="high",
                title=f"Active key …{attrs.get('last4')} of {attrs.get('user')} is stale",
                principal_arn=user.arn if user else None,
                resource_arn=None,
                facts=[
                    {
                        "text": f"Access key …{attrs.get('last4')} is active and was "
                        + " and ".join(reasons)
                        + f" (as of {view.collected_at.date().isoformat()}).",
                        "evidence": view.evidence(key, None, "iam:ListAccessKeys"),
                    }
                ],
                inferences=[],
                discriminator=key.natural_key,
            )
            results.append(RuleResult(self.id, subject, "finding", finding=finding))
        return results


class WeakPasswordPolicy(Rule):
    id = "CS-ACCT-001"
    title = "Account password policy is missing or weaker than the baseline"
    severity = "medium"
    rationale = (
        "The account password policy governs every IAM user's console password. The baseline "
        "is a minimum length of 14, all four character classes and reuse prevention of 24."
    )
    evidence_fields = ("GetAccountPasswordPolicy result or NoSuchEntity",)
    remediation = "Set an account password policy at least as strong as the baseline."
    example = {
        "MinimumPasswordLength": 14,
        "RequireSymbols": True,
        "RequireNumbers": True,
        "RequireUppercaseCharacters": True,
        "RequireLowercaseCharacters": True,
        "PasswordReusePrevention": 24,
    }
    verification = "Re-run the analysis: CS-ACCT-001 should pass."

    def evaluate(self, view: InventoryView) -> list[RuleResult]:
        item = next(iter(view.kind("password_policy")), None)
        if item is None or item.attributes.get("present") is None:
            return [
                RuleResult(
                    self.id, "account", "not_assessed", "The password policy was not collected."
                )
            ]
        settings = item.attributes.get("settings", {})
        weaknesses = []
        if not item.attributes.get("present"):
            weaknesses.append("no password policy is set")
        else:
            for field, minimum in PASSWORD_BASELINE.items():
                if int(settings.get(field) or 0) < minimum:
                    weaknesses.append(
                        f"{field} is {settings.get(field, 'unset')} (baseline {minimum})"
                    )
            weaknesses += [
                f"{field} is off" for field in PASSWORD_REQUIRED if not settings.get(field)
            ]
        if not weaknesses:
            return [RuleResult(self.id, "account", "passed")]
        finding = self.draft(
            severity="medium" if not item.attributes.get("present") else "low",
            confidence="high",
            title="The account password policy is weaker than the baseline",
            principal_arn=None,
            resource_arn=f"arn:aws:iam::{view.account_id}:root",
            facts=[
                {
                    "text": sentence("; ".join(weaknesses)) + ".",
                    "evidence": view.evidence(item, "/settings", "iam:GetAccountPasswordPolicy"),
                }
            ],
            inferences=[],
        )
        return [RuleResult(self.id, "account", "finding", finding=finding)]
