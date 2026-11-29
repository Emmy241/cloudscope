"""IAM rules: wildcard admin (CS-IAM-001), risky PassRole (CS-IAM-002), broad trust
(CS-IAM-003)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.domain.policy.evaluator import Decision, StatementRef, evaluate, statements
from app.domain.rules.base import (
    GAAD,
    FindingDraft,
    InventoryView,
    Item,
    RuleResult,
    assumptions,
    confidence_of,
    lowest,
    sentence,
)

ADMIN_ACTIONS = ("*", "iam:*", "sts:*")
PROBE = {"*": "iam:CreateUser", "iam:*": "iam:CreateUser", "sts:*": "sts:AssumeRole"}


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


@dataclass(frozen=True)
class AdminCheck:
    admin: bool
    decision: Decision
    refs: tuple[StatementRef, ...]
    unknown_documents: tuple[str, ...]


def admin_check(view: InventoryView, principal: Item) -> AdminCheck:
    """Admin-equivalent: an Allow of `*` (or `iam:*` / `sts:*`) on Resource `*`, not explicitly
    denied. Documents that were not collected make a negative answer unknown."""
    docs = view.documents(principal)
    unknown = tuple(source for source, document in docs if document is None)
    refs: list[StatementRef] = []
    probes: set[str] = set()
    for source, document in docs:
        for index, statement in enumerate(statements(document)):
            if statement.get("Effect") != "Allow" or "*" not in _strings(statement.get("Resource")):
                continue
            for action in _strings(statement.get("Action")):
                if action.lower() in ADMIN_ACTIONS:
                    refs.append(StatementRef(source, index, statement.get("Sid")))
                    probes.add(PROBE[action.lower()])
    decision = Decision("not_applicable")
    for probe in sorted(probes):
        candidate = evaluate(docs, probe)
        if candidate.allowed:
            decision = candidate
            break
    return AdminCheck(decision.allowed, decision, tuple(refs), unknown)


class Rule:
    id = ""
    version = "1.0"
    title = ""
    severity = "info"
    rationale = ""
    evidence_fields: tuple[str, ...] = ()
    remediation = ""
    example: dict[str, Any] | None = None
    verification = ""

    def evaluate(self, view: InventoryView) -> list[RuleResult]:  # pragma: no cover - abstract
        raise NotImplementedError

    def draft(self, **fields: Any) -> FindingDraft:
        return FindingDraft(
            rule_id=self.id,
            rule_version=self.version,
            rationale=self.rationale,
            remediation=self.remediation,
            example=self.example,
            verification=self.verification,
            **fields,
        )

    def gaad_missing(self, view: InventoryView) -> list[RuleResult] | None:
        if not view.call_ok(GAAD):
            return [
                RuleResult(
                    self.id,
                    "account",
                    "not_assessed",
                    f"{GAAD} was {view.call_outcome(GAAD)}: IAM policies are unknown.",
                )
            ]
        return None


class WildcardAdmin(Rule):
    id = "CS-IAM-001"
    title = "Principal is admin-equivalent through a wildcard policy"
    severity = "high"
    rationale = (
        "A policy that allows every action (or every IAM or STS action) on every resource makes "
        "the principal equivalent to an account administrator, so its credentials or any path "
        "to it are a full account compromise."
    )
    evidence_fields = ("policy ARN or inline policy", "statement pointer", "attachment path")
    remediation = (
        "Replace the wildcard statement with the specific actions and resources the principal "
        "needs. Keep administrator access on a small, monitored break-glass role."
    )
    example = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject"],
                "Resource": "arn:aws:s3:::example-bucket/*",
            }
        ],
    }
    verification = "Re-run the analysis: CS-IAM-001 should pass for this principal."

    def evaluate(self, view: InventoryView) -> list[RuleResult]:
        missing = self.gaad_missing(view)
        if missing:
            return missing
        results = []
        for principal in [*view.kind("user"), *view.kind("role")]:
            check = admin_check(view, principal)
            subject = principal.natural_key
            if not check.admin:
                if check.unknown_documents:
                    results.append(
                        RuleResult(
                            self.id,
                            subject,
                            "not_assessed",
                            "Policy documents not collected: " + ", ".join(check.unknown_documents),
                        )
                    )
                else:
                    results.append(RuleResult(self.id, subject, "passed"))
                continue
            facts = [
                {
                    "text": f'{ref.source} allows a wildcard action on Resource "*" '
                    f"(via {view.path_of(principal, ref.source)}).",
                    "evidence": view.statement_evidence(ref),
                }
                for ref in check.refs
            ]
            finding = self.draft(
                severity="high",
                confidence=confidence_of(check.decision, principal),
                title=f"{principal.name} is admin-equivalent",
                principal_arn=principal.arn,
                resource_arn=f"arn:aws:iam::{view.account_id}:root",
                facts=facts,
                inferences=[
                    {
                        "text": f"{principal.name} can perform any action in account "
                        f"{view.account_id}.",
                        "assumptions": assumptions(check.decision, principal),
                    }
                ],
            )
            results.append(RuleResult(self.id, subject, "finding", finding=finding))
        return results


COMPUTE_PATHS: dict[str, tuple[str, ...]] = {
    "lambda.amazonaws.com": ("lambda:CreateFunction", "lambda:InvokeFunction"),
    "ec2.amazonaws.com": ("ec2:RunInstances",),
    "cloudformation.amazonaws.com": ("cloudformation:CreateStack",),
    "glue.amazonaws.com": ("glue:CreateDevEndpoint",),
}


def trusted_services(role: Item) -> list[tuple[str, int]]:
    """(service principal, statement index) pairs the role's trust policy allows."""
    out = []
    for index, statement in enumerate(statements(role.attributes.get("trust_policy"))):
        if statement.get("Effect") != "Allow":
            continue
        principal = statement.get("Principal")
        if isinstance(principal, dict):
            for service in _strings(principal.get("Service")):
                out.append((service, index))
    return out


class RiskyPassRole(Rule):
    id = "CS-IAM-002"
    title = "Principal can pass a more privileged role to a compute service it controls"
    severity = "critical"
    rationale = (
        "iam:PassRole together with permission to launch compute (Lambda, EC2, CloudFormation, "
        "Glue) lets a principal run code as the passed role, so it gains that role's "
        "permissions, a classic privilege-escalation path."
    )
    evidence_fields = (
        "iam:PassRole statement",
        "compute-launch statements",
        "passed role's trust policy statement",
    )
    remediation = (
        "Scope iam:PassRole to the specific roles the principal must pass, never `*`, and add "
        "the `iam:PassedToService` condition. Do not let non-admin principals pass "
        "administrator roles."
    )
    example = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "iam:PassRole",
                "Resource": "arn:aws:iam::111122223333:role/app-lambda-execution",
                "Condition": {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}},
            }
        ],
    }
    verification = "Re-run the analysis: CS-IAM-002 should pass and the attack path disappear."

    def evaluate(self, view: InventoryView) -> list[RuleResult]:
        missing = self.gaad_missing(view)
        if missing:
            return missing
        admin_roles = [r for r in view.kind("role") if admin_check(view, r).admin]
        results = []
        for principal in [*view.kind("user"), *view.kind("role")]:
            if admin_check(view, principal).admin:
                results.append(
                    RuleResult(self.id, principal.natural_key, "passed", "Already admin.")
                )
                continue
            docs = view.documents(principal)
            found = []
            for role in admin_roles:
                if role.natural_key == principal.natural_key or role.arn is None:
                    continue
                pass_decision = evaluate(docs, "iam:PassRole", role.arn)
                if not pass_decision.allowed:
                    continue
                for service, trust_index in trusted_services(role):
                    needed = COMPUTE_PATHS.get(service)
                    if not needed:
                        continue
                    launches = [evaluate(docs, action) for action in needed]
                    if all(d.allowed for d in launches):
                        found.append((role, service, trust_index, pass_decision, launches))
            if not found:
                unknown = [source for source, document in docs if document is None]
                if unknown:
                    results.append(
                        RuleResult(
                            self.id,
                            principal.natural_key,
                            "not_assessed",
                            "Policy documents not collected: " + ", ".join(unknown),
                        )
                    )
                else:
                    results.append(RuleResult(self.id, principal.natural_key, "passed"))
                continue
            for role, service, trust_index, pass_decision, launches in found:
                labelled: dict[StatementRef, list[str]] = {}
                for ref in pass_decision.allows:
                    labelled.setdefault(ref, []).append("iam:PassRole")
                for action, decision in zip(COMPUTE_PATHS[service], launches, strict=True):
                    for ref in decision.allows:
                        labelled.setdefault(ref, []).append(action)
                facts = [
                    {
                        "text": f"{ref.source} statement {ref.pointer} allows "
                        + ", ".join(actions)
                        + f" (via {view.path_of(principal, ref.source)}).",
                        "evidence": view.statement_evidence(ref),
                    }
                    for ref, actions in labelled.items()
                ]
                facts.append(
                    {
                        "text": f"{role.name} trusts {service} and is admin-equivalent.",
                        "evidence": view.evidence(role, f"/trust_policy/Statement/{trust_index}"),
                    }
                )
                confidence = lowest(
                    confidence_of(pass_decision, principal),
                    *(confidence_of(d) for d in launches),
                )
                finding = self.draft(
                    severity="critical",
                    confidence=confidence,
                    title=f"{principal.name} can escalate to {role.name} through {service}",
                    principal_arn=principal.arn,
                    resource_arn=role.arn,
                    facts=facts,
                    inferences=[
                        {
                            "text": f"{principal.name} can create a {service.split('.')[0]} "
                            f"resource running as {role.name} and so gain its administrator "
                            "permissions.",
                            "assumptions": [
                                *assumptions(pass_decision, principal),
                                "The compute service accepts the role (its trust policy names it).",
                            ],
                        }
                    ],
                    discriminator=service,
                )
                results.append(
                    RuleResult(self.id, principal.natural_key, "finding", finding=finding)
                )
        return results


MITIGATING_KEYS = {"sts:externalid", "aws:principalorgid", "aws:principalaccount"}


class BroadTrust(Rule):
    id = "CS-IAM-003"
    title = "Role trust policy is broader than it should be"
    severity = "high"
    rationale = (
        "A role's trust policy decides who can become it. Trusting everyone, a whole external "
        "account without an ExternalId or organisation condition, or the whole own account for "
        "an administrator role, lets unintended principals assume it."
    )
    evidence_fields = ("trust policy statement pointer", "principal", "conditions")
    remediation = (
        "Name the exact principals that may assume the role. For third parties require "
        "`sts:ExternalId`; for your organisation use `aws:PrincipalOrgID`."
    )
    example = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::444455556666:root"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"sts:ExternalId": "unique-external-id"}},
            }
        ],
    }
    verification = "Re-run the analysis: CS-IAM-003 should pass for this role."

    def evaluate(self, view: InventoryView) -> list[RuleResult]:
        missing = self.gaad_missing(view)
        if missing:
            return missing
        results = []
        for role in view.kind("role"):
            trust = role.attributes.get("trust_policy")
            if trust is None:
                results.append(
                    RuleResult(
                        self.id, role.natural_key, "not_assessed", "Trust policy not collected."
                    )
                )
                continue
            admin = admin_check(view, role).admin
            problems = []
            for index, statement in enumerate(statements(trust)):
                if statement.get("Effect") != "Allow":
                    continue
                actions = [a.lower() for a in _strings(statement.get("Action"))]
                if not any(a in ("sts:assumerole", "sts:*", "*") for a in actions):
                    continue
                condition_keys = {
                    k.lower()
                    for block in (statement.get("Condition") or {}).values()
                    if isinstance(block, dict)
                    for k in block
                }
                mitigated = bool(condition_keys & MITIGATING_KEYS)
                principal = statement.get("Principal")
                aws_principals = (
                    ["*"]
                    if principal == "*"
                    else _strings((principal or {}).get("AWS"))
                    if isinstance(principal, dict)
                    else []
                )
                for p in aws_principals:
                    account = p.split(":")[4] if p.startswith("arn:aws:iam::") else p
                    if p == "*":
                        severity = "medium" if mitigated else "critical"
                        problems.append((index, p, severity, 'anyone (Principal "*")', mitigated))
                    elif account != view.account_id and not mitigated:
                        problems.append(
                            (index, p, "high", f"the whole external account {account}", False)
                        )
                    elif (
                        account == view.account_id
                        and p.endswith(":root")
                        and admin
                        and not mitigated
                    ):
                        problems.append(
                            (index, p, "medium", "every principal in this account", False)
                        )
            if not problems:
                results.append(RuleResult(self.id, role.natural_key, "passed"))
                continue
            for index, principal_text, severity, who, mitigated in problems:
                finding = self.draft(
                    severity=severity,
                    confidence="medium" if mitigated else "high",
                    title=f"{role.name} can be assumed by {who}",
                    principal_arn=principal_text if principal_text.startswith("arn:") else None,
                    resource_arn=role.arn,
                    facts=[
                        {
                            "text": f"Trust statement {index} allows sts:AssumeRole for "
                            f"{principal_text} with no ExternalId or organisation condition."
                            if not mitigated
                            else f"Trust statement {index} allows sts:AssumeRole for "
                            f"{principal_text}, limited only by conditions.",
                            "evidence": view.evidence(role, f"/trust_policy/Statement/{index}"),
                        }
                    ],
                    inferences=[
                        {
                            "text": f"{sentence(who)} can obtain {role.name}'s permissions"
                            + (" (an administrator role)." if admin else "."),
                            "assumptions": [
                                "The other side still needs its own permission to call "
                                "sts:AssumeRole.",
                                "Service control policies are not evaluated.",
                            ],
                        }
                    ],
                    discriminator=f"{index}:{principal_text}",
                )
                results.append(RuleResult(self.id, role.natural_key, "finding", finding=finding))
        return results
