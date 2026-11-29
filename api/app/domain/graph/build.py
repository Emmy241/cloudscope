"""Attack-path graph builder (PLAN §1.8, ADR-008).

Nodes: users, groups, roles, policies, buckets, trails, external principals (an external
account, `*`, a service) and one synthetic `account_admin` node.

Observed edges are read straight from collected documents and cite the item, JSON pointer and
source operation:

* MEMBER_OF: user to group;
* HAS_POLICY: principal to policy;
* TRUSTS: role to each principal in its trust policy;
* BUCKET_GRANTS: bucket to each principal its policy or ACL grants.

Inferred edges come from a rule or from the policy evaluator. Each carries its rule ID, its
assumptions and a confidence:

* ADMIN_EQUIVALENT: a principal's own policies are admin-equivalent (CS-IAM-001 logic);
* CAN_PASS_ROLE_TO: from CS-IAM-002 findings;
* CAN_ASSUME: from CS-IAM-003 findings for an external principal or `*`; within the
  account, the evaluator plus the trust policy;
* CAN_READ / CAN_WRITE: the evaluator, for target buckets only;
* PUBLIC_ACCESS: from CS-S3-001 findings.

Only reachability edges are walked by the path search. MEMBER_OF is walked; HAS_POLICY,
TRUSTS and BUCKET_GRANTS describe structure and are not.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Literal

from app.domain.policy.evaluator import Decision, action_matches, evaluate, statements
from app.domain.rules.base import (
    GAAD,
    FindingDraft,
    InventoryView,
    Item,
    RuleResult,
    assumptions,
    confidence_of,
)
from app.domain.rules.iam import ADMIN_ACTIONS, PROBE, _strings

Provenance = Literal["observed", "inferred"]
ADMIN = "account_admin"
OBSERVED_KINDS = ("MEMBER_OF", "HAS_POLICY", "TRUSTS", "BUCKET_GRANTS")
INFERRED_KINDS = (
    "CAN_ASSUME",
    "CAN_PASS_ROLE_TO",
    "ADMIN_EQUIVALENT",
    "CAN_READ",
    "CAN_WRITE",
    "PUBLIC_ACCESS",
)
TRAVERSABLE = frozenset({"MEMBER_OF", *INFERRED_KINDS})
EVALUATOR = "evaluator"
CONFIDENCE_ORDER = {"low": 0, "medium": 1, "high": 2}


@dataclass
class Node:
    key: str
    kind: str
    label: str
    attrs: dict[str, Any] = field(default_factory=dict)


@dataclass
class Edge:
    source: str
    target: str
    kind: str
    provenance: Provenance
    confidence: str
    evidence: list[dict[str, Any]]
    rule_id: str | None = None
    assumptions: list[str] = field(default_factory=list)
    label: str = ""
    # MEMBER_OF -> ADMIN_EQUIVALENT through a group is only walked for these members (a deny
    # elsewhere can cancel a group's admin grant for one member).
    valid_for: frozenset[str] | None = None

    @property
    def key(self) -> str:
        raw = "|".join([self.kind, self.source, self.target, self.label])
        return hashlib.sha256(raw.encode()).hexdigest()[:24]


@dataclass
class Graph:
    nodes: dict[str, Node] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)
    entries: dict[str, str] = field(default_factory=dict)  # node key -> entry basis
    targets: set[str] = field(default_factory=set)
    _keys: set[str] = field(default_factory=set)

    def node(self, key: str, kind: str, label: str, **attrs: Any) -> str:
        if key not in self.nodes:
            self.nodes[key] = Node(key, kind, label, attrs)
        return key

    def add(self, edge: Edge) -> None:
        if edge.key not in self._keys:
            self._keys.add(edge.key)
            self.edges.append(edge)

    def out_edges(self) -> dict[str, list[Edge]]:
        out: dict[str, list[Edge]] = {}
        for edge in self.edges:
            if edge.kind in TRAVERSABLE:
                out.setdefault(edge.source, []).append(edge)
        for edges in out.values():
            edges.sort(key=lambda e: (e.kind != "ADMIN_EQUIVALENT", e.kind, e.target, e.label))
        return out


def _external(graph: Graph, principal: str, account_id: str) -> str | None:
    """Map a policy principal string to a node; None for this account's own ARNs."""
    if principal == "*":
        return graph.node("external:*", "external_principal", "Anyone (*)")
    if principal.endswith(".amazonaws.com"):
        return graph.node(f"service:{principal}", "external_principal", f"Service {principal}")
    if principal.isdigit() and len(principal) == 12:
        principal = f"arn:aws:iam::{principal}:root"
    if principal.startswith("arn:aws:iam::"):
        account = principal.split(":")[4]
        if account != account_id:
            return graph.node(
                f"external:{account}", "external_principal", f"External account {account}"
            )
    return None


def _from_finding(
    kind: str, source: str, target: str, draft: FindingDraft, label: str = ""
) -> Edge:
    return Edge(
        source=source,
        target=target,
        kind=kind,
        provenance="inferred",
        confidence=draft.confidence,
        evidence=[f["evidence"] for f in draft.facts],
        rule_id=draft.rule_id,
        assumptions=sorted({a for i in draft.inferences for a in i.get("assumptions", [])}),
        label=label,
    )


def _own_admin(view: InventoryView, principal: Item) -> tuple[Decision, list[dict[str, Any]]]:
    """Admin-equivalence from the principal's *own* policies (not its groups')."""
    docs = [(src, doc) for src, doc, _ in view._policies_of(principal)]
    evidence: list[dict[str, Any]] = []
    probes: set[str] = set()
    for source, document in docs:
        for index, statement in enumerate(statements(document)):
            if statement.get("Effect") != "Allow" or "*" not in _strings(statement.get("Resource")):
                continue
            for action in _strings(statement.get("Action")):
                if action.lower() in ADMIN_ACTIONS:
                    probes.add(PROBE[action.lower()])
                    item = view.get("managed_policy", source) or view.get("inline_policy", source)
                    evidence.append(
                        {
                            "item": source,
                            "kind": item.kind if item else "policy",
                            "pointer": f"/document/Statement/{index}",
                            "source_operation": GAAD,
                            "collected_at": view.collected_at.isoformat(),
                        }
                    )
    for probe in sorted(probes):
        decision = evaluate(docs, probe)
        if decision.allowed:
            return decision, evidence
    return Decision("not_applicable"), []


def _full_admin(view: InventoryView, principal: Item) -> bool:
    docs = view.documents(principal)
    return any(evaluate(docs, probe).allowed for probe in sorted(set(PROBE.values())))


def build_graph(view: InventoryView, results: list[RuleResult]) -> Graph:
    graph = Graph()
    account = view.account_id
    graph.node(ADMIN, "account_admin", f"Account administrator ({account})")
    graph.targets.add(ADMIN)
    drafts = [r.finding for r in results if r.finding is not None]

    users, groups, roles = view.kind("user"), view.kind("group"), view.kind("role")
    for item in [*users, *groups, *roles]:
        graph.node(item.natural_key, item.kind, item.name)
    for kind in ("managed_policy", "inline_policy"):
        for item in view.kind(kind):
            graph.node(item.natural_key, "policy", item.name)
    for bucket in view.kind("bucket"):
        graph.node(
            bucket.natural_key,
            "bucket",
            bucket.name,
            sensitive=bool(bucket.attributes.get("sensitive")),
        )
    for trail in view.kind("trail"):
        graph.node(trail.natural_key, "trail", trail.name)

    # --- observed ---------------------------------------------------------------------------
    for user in users:
        for index, group_name in enumerate(user.attributes.get("groups", [])):
            group = view.groups_by_name.get(group_name)
            if group is None:
                continue
            graph.add(
                Edge(
                    user.natural_key,
                    group.natural_key,
                    "MEMBER_OF",
                    "observed",
                    "high",
                    [view.evidence(user, f"/groups/{index}", GAAD)],
                )
            )
    for principal in [*users, *groups, *roles]:
        attrs = principal.attributes
        for field_name in ("attached_policies", "inline_policies"):
            for index, name in enumerate(attrs.get(field_name, [])):
                key = (
                    name if field_name == "attached_policies" else f"{principal.natural_key}#{name}"
                )
                if key not in graph.nodes:
                    graph.node(key, "policy", name.rsplit("/", 1)[-1])
                graph.add(
                    Edge(
                        principal.natural_key,
                        key,
                        "HAS_POLICY",
                        "observed",
                        "high",
                        [view.evidence(principal, f"/{field_name}/{index}", GAAD)],
                    )
                )
    for role in roles:
        for index, statement in enumerate(statements(role.attributes.get("trust_policy"))):
            if statement.get("Effect") != "Allow":
                continue
            grantee = statement.get("Principal")
            names = (
                ["*"]
                if grantee == "*"
                else [*_strings(grantee.get("AWS")), *_strings(grantee.get("Service"))]
                if isinstance(grantee, dict)
                else []
            )
            for name in names:
                target = _external(graph, name, account) or (
                    name if name in graph.nodes else graph.node(name, "principal", name)
                )
                graph.add(
                    Edge(
                        role.natural_key,
                        target,
                        "TRUSTS",
                        "observed",
                        "high",
                        [view.evidence(role, f"/trust_policy/Statement/{index}", GAAD)],
                    )
                )
    for bucket in view.kind("bucket"):
        for index, statement in enumerate(statements(bucket.attributes.get("policy"))):
            if statement.get("Effect") != "Allow":
                continue
            grantee = statement.get("Principal")
            names = (
                ["*"]
                if grantee == "*"
                else _strings(grantee.get("AWS"))
                if isinstance(grantee, dict)
                else []
            )
            for name in names:
                target = _external(graph, name, account) or (
                    name if name in graph.nodes else graph.node(name, "principal", name)
                )
                graph.add(
                    Edge(
                        bucket.natural_key,
                        target,
                        "BUCKET_GRANTS",
                        "observed",
                        "high",
                        [view.evidence(bucket, f"/policy/Statement/{index}", "s3:GetBucketPolicy")],
                    )
                )
        for index, grant in enumerate(bucket.attributes.get("acl_grants") or []):
            if str(grant.get("grantee_uri", "")).endswith(("/AllUsers", "/AuthenticatedUsers")):
                graph.add(
                    Edge(
                        bucket.natural_key,
                        graph.node("external:*", "external_principal", "Anyone (*)"),
                        "BUCKET_GRANTS",
                        "observed",
                        "high",
                        [view.evidence(bucket, f"/acl_grants/{index}", "s3:GetBucketAcl")],
                        label=str(grant.get("permission") or ""),
                    )
                )

    # --- inferred: admin ----------------------------------------------------------------------
    admin_users = frozenset(u.natural_key for u in users if _full_admin(view, u))
    for principal in [*users, *groups, *roles]:
        decision, evidence = _own_admin(view, principal)
        if not decision.allowed:
            continue
        if principal.kind == "user" and principal.natural_key not in admin_users:
            continue
        graph.add(
            Edge(
                principal.natural_key,
                ADMIN,
                "ADMIN_EQUIVALENT",
                "inferred",
                confidence_of(decision, principal if principal.kind != "group" else None),
                evidence,
                rule_id="CS-IAM-001",
                assumptions=assumptions(decision, principal),
                valid_for=admin_users if principal.kind == "group" else None,
            )
        )

    # --- inferred: from findings ---------------------------------------------------------------
    public_buckets: set[str] = set()
    for draft in drafts:
        if draft.rule_id == "CS-IAM-002" and draft.principal_arn and draft.resource_arn:
            graph.add(
                _from_finding(
                    "CAN_PASS_ROLE_TO",
                    draft.principal_arn,
                    draft.resource_arn,
                    draft,
                    label=draft.discriminator,
                )
            )
        elif draft.rule_id == "CS-IAM-003" and draft.resource_arn:
            who = draft.discriminator.split(":", 1)[1] if ":" in draft.discriminator else "*"
            source = _external(graph, who, account)
            if source is not None:  # own-account trust is modelled by the evaluator below
                graph.add(_from_finding("CAN_ASSUME", source, draft.resource_arn, draft))
        elif (
            draft.rule_id == "CS-S3-001" and draft.discriminator == "public" and draft.resource_arn
        ):
            bucket_key = draft.resource_arn.removeprefix("arn:aws:s3:::")
            public_buckets.add(bucket_key)
            graph.add(
                _from_finding(
                    "PUBLIC_ACCESS",
                    graph.node("external:*", "external_principal", "Anyone (*)"),
                    bucket_key,
                    draft,
                )
            )

    # --- inferred: evaluator --------------------------------------------------------------------
    principals = [*users, *roles]
    docs_of = {p.natural_key: view.documents(p) for p in principals}
    _assume_within_account(view, graph, principals, docs_of)
    target_buckets = [
        b
        for b in view.kind("bucket")
        if b.attributes.get("sensitive") or b.natural_key in public_buckets
    ]
    for bucket in target_buckets:
        graph.targets.add(bucket.natural_key)
        objects = f"arn:aws:s3:::{bucket.name}/*"
        for principal in principals:
            if principal.natural_key in admin_users or (
                principal.kind == "role" and _full_admin(view, principal)
            ):
                continue  # admin dominates: the path goes to account_admin instead
            for kind, action in (("CAN_READ", "s3:GetObject"), ("CAN_WRITE", "s3:PutObject")):
                decision = evaluate(docs_of[principal.natural_key], action, objects)
                if not decision.allowed:
                    continue
                graph.add(
                    Edge(
                        principal.natural_key,
                        bucket.natural_key,
                        kind,
                        "inferred",
                        confidence_of(decision, principal),
                        [view.statement_evidence(ref) for ref in decision.allows],
                        rule_id=EVALUATOR,
                        assumptions=[
                            *assumptions(decision, principal),
                            f"Evaluated {action} on {objects} from identity policies only; "
                            "the bucket policy is not evaluated for this principal.",
                        ],
                    )
                )

    # --- entry points -------------------------------------------------------------------------
    active_keys = {
        k.attributes.get("user")
        for k in view.kind("access_key")
        if k.attributes.get("status") == "Active"
    }
    for user in users:
        graph.entries[user.natural_key] = (
            "active access key"
            if user.name in active_keys
            else "assumed console sign-in (login profiles are never collected)"
        )
    for key, node in graph.nodes.items():
        if node.kind == "external_principal" and not key.startswith("service:"):
            graph.entries[key] = "external principal"
    return graph


def _assume_within_account(
    view: InventoryView,
    graph: Graph,
    principals: list[Item],
    docs_of: dict[str, list[tuple[str, dict[str, Any] | None]]],
) -> None:
    """CAN_ASSUME inside the account: the principal's identity policy allows sts:AssumeRole on
    the role, and the role's trust policy names that principal or the account root."""
    root = f"arn:aws:iam::{view.account_id}:root"
    can_try = {
        key
        for key, docs in docs_of.items()
        if any(
            s.get("Effect") == "Allow" and action_matches(s, "sts:AssumeRole")
            for _, doc in docs
            for s in statements(doc)
        )
    }
    if not can_try:
        return
    for role in view.kind("role"):
        if role.arn is None:
            continue
        trusted: dict[str, tuple[int, list[str]]] = {}
        for index, statement in enumerate(statements(role.attributes.get("trust_policy"))):
            if statement.get("Effect") != "Allow":
                continue
            principal = statement.get("Principal")
            if not isinstance(principal, dict):
                continue
            conds = sorted(
                {
                    str(k)
                    for b in (statement.get("Condition") or {}).values()
                    if isinstance(b, dict)
                    for k in b
                }
            )
            for name in _strings(principal.get("AWS")):
                trusted.setdefault(name, (index, conds))
        for principal in principals:
            key = principal.natural_key
            if key not in can_try or key == role.natural_key:
                continue
            match = trusted.get(principal.arn or "") or trusted.get(root)
            if match is None:
                continue
            decision = evaluate(docs_of[key], "sts:AssumeRole", role.arn)
            if not decision.allowed:
                continue
            trust_index, trust_conditions = match
            confidence = confidence_of(decision, principal)
            if trust_conditions:
                confidence = min(confidence, "medium", key=lambda c: CONFIDENCE_ORDER[c])
            graph.add(
                Edge(
                    key,
                    role.natural_key,
                    "CAN_ASSUME",
                    "inferred",
                    confidence,
                    [
                        *(view.statement_evidence(ref) for ref in decision.allows),
                        view.evidence(role, f"/trust_policy/Statement/{trust_index}", GAAD),
                    ],
                    rule_id=EVALUATOR,
                    assumptions=[
                        *assumptions(decision, principal),
                        *(
                            [
                                "Trust policy conditions not evaluated: "
                                + ", ".join(trust_conditions)
                                + "."
                            ]
                            if trust_conditions
                            else []
                        ),
                    ],
                )
            )
