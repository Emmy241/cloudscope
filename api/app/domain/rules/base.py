"""Rule model and the inventory view rules read (PLAN §1.7).

A rule produces one `RuleResult` per subject (principal, bucket, key, or the account):
`finding`, `passed`, `not_assessed` (a required input is missing from coverage, with the
reason) or `error`. `not_assessed` is never counted as `passed`.

Findings keep observed facts (each with an evidence reference: item, JSON pointer, source
operation, collection time) apart from inferences (each with its assumptions).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

from app.domain.inventory.normalise import Item
from app.domain.policy.evaluator import Decision, StatementRef

__all__ = ["InventoryView", "Item", "RuleResult", "view_of"]

Outcome = Literal["finding", "passed", "not_assessed", "error"]
Severity = Literal["info", "low", "medium", "high", "critical"]
Confidence = Literal["low", "medium", "high"]

GAAD = "iam:GetAccountAuthorizationDetails"
SOURCE_BY_KIND = {
    "user": GAAD,
    "group": GAAD,
    "role": GAAD,
    "managed_policy": GAAD,
    "inline_policy": GAAD,
    "access_key": "iam:ListAccessKeys",
    "password_policy": "iam:GetAccountPasswordPolicy",
    "account_bpa": "s3control:GetPublicAccessBlock",
    "trail": "cloudtrail:DescribeTrails",
}


@dataclass
class FindingDraft:
    rule_id: str
    rule_version: str
    severity: Severity
    confidence: Confidence
    title: str
    rationale: str
    principal_arn: str | None
    resource_arn: str | None
    facts: list[dict[str, Any]]
    inferences: list[dict[str, Any]]
    remediation: str
    example: dict[str, Any] | None
    verification: str
    discriminator: str = ""

    @property
    def fingerprint(self) -> str:
        key = "|".join(
            [self.rule_id, self.principal_arn or "", self.resource_arn or "", self.discriminator]
        )
        return hashlib.sha256(key.encode()).hexdigest()


@dataclass
class RuleResult:
    rule_id: str
    subject_key: str
    outcome: Outcome
    reason: str | None = None
    finding: FindingDraft | None = None


@dataclass
class InventoryView:
    account_id: str
    collected_at: datetime
    items: list[Item]
    call_outcomes: dict[tuple[str, str | None], str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.by_kind: dict[str, list[Item]] = {}
        self.by_key: dict[tuple[str, str], Item] = {}
        for item in self.items:
            self.by_kind.setdefault(item.kind, []).append(item)
            self.by_key[(item.kind, item.natural_key)] = item
        self.groups_by_name = {i.name: i for i in self.kind("group")}

    def kind(self, kind: str) -> list[Item]:
        return self.by_kind.get(kind, [])

    def get(self, kind: str, key: str) -> Item | None:
        return self.by_key.get((kind, key))

    def call_ok(self, operation: str, target: str | None = None) -> bool:
        return self.call_outcomes.get((operation, target)) == "ok"

    def call_outcome(self, operation: str, target: str | None = None) -> str:
        return self.call_outcomes.get((operation, target), "not collected")

    # --- identity policies -----------------------------------------------------------------

    def _policies_of(
        self, principal: Item, via: str | None = None
    ) -> list[tuple[str, dict[str, Any] | None, str]]:
        """(source, document, path) for a principal's own attached and inline policies."""
        out: list[tuple[str, dict[str, Any] | None, str]] = []
        path = via or principal.name
        for policy_arn in principal.attributes.get("attached_policies", []):
            managed = self.get("managed_policy", policy_arn)
            out.append((policy_arn, managed.attributes.get("document") if managed else None, path))
        for name in principal.attributes.get("inline_policies", []):
            key = f"{principal.natural_key}#{name}"
            inline = self.get("inline_policy", key)
            out.append((key, inline.attributes.get("document") if inline else None, path))
        return out

    def policies(self, principal: Item) -> list[tuple[str, dict[str, Any] | None, str]]:
        """A user's policies include those of its groups (with the group in the path)."""
        out = self._policies_of(principal)
        if principal.kind == "user":
            for group_name in principal.attributes.get("groups", []):
                group = self.groups_by_name.get(group_name)
                if group is not None:
                    out += self._policies_of(group, via=f"{principal.name} → group {group_name}")
        return out

    def documents(self, principal: Item) -> list[tuple[str, dict[str, Any] | None]]:
        return [(source, document) for source, document, _ in self.policies(principal)]

    def path_of(self, principal: Item, source: str) -> str:
        for src, _, path in self.policies(principal):
            if src == source:
                return path
        return principal.name

    def evidence(
        self, item: Item, pointer: str | None = None, operation: str | None = None
    ) -> dict[str, Any]:
        return {
            "item": item.arn or item.natural_key,
            "kind": item.kind,
            "pointer": pointer,
            "source_operation": operation or SOURCE_BY_KIND.get(item.kind, "unknown"),
            "collected_at": self.collected_at.isoformat(),
        }

    def statement_evidence(self, ref: StatementRef) -> dict[str, Any]:
        """Evidence for a policy statement: the managed or inline policy item it lives in."""
        item = self.get("managed_policy", ref.source) or self.get("inline_policy", ref.source)
        return {
            "item": ref.source,
            "kind": item.kind if item else "policy",
            "pointer": "/document" + ref.pointer,
            "sid": ref.sid,
            "source_operation": GAAD,
            "collected_at": self.collected_at.isoformat(),
        }


def view_of(
    account_id: str,
    collected_at: datetime,
    items: list[Item],
    calls: list[tuple[str, str | None, str]],
) -> InventoryView:
    """Build a view from normalised items and (operation, target, outcome) call records."""
    return InventoryView(
        account_id, collected_at, items, {(op, target): outcome for op, target, outcome in calls}
    )


def confidence_of(decision: Decision, principal: Item | None = None) -> Confidence:
    """high: unconditional, no boundary; medium: conditions not evaluated; low: a permissions
    boundary is present (not modelled)."""
    if principal is not None and principal.attributes.get("permissions_boundary"):
        return "low"
    return "medium" if decision.effect == "conditional" else "high"


def assumptions(decision: Decision, principal: Item | None = None) -> list[str]:
    out = ["Service control policies and resource control policies are not evaluated."]
    if decision.condition_keys:
        out.append("Conditions not evaluated: " + ", ".join(decision.condition_keys) + ".")
    if principal is not None and principal.attributes.get("permissions_boundary"):
        out.append(
            "A permissions boundary is attached and not modelled: "
            + str(principal.attributes["permissions_boundary"])
        )
    return out


def sentence(text: str) -> str:
    """Upper-case the first letter only (str.capitalize would lower-case field names)."""
    return text[:1].upper() + text[1:]


def lowest(*values: Confidence) -> Confidence:
    order = {"low": 0, "medium": 1, "high": 2}
    return min(values, key=lambda v: order[v])
