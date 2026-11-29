"""Request/response models. Request models forbid unknown fields so clients cannot smuggle
attributes such as ``role``, ``workspace_id`` or ``user_id`` (mass assignment)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from app.models import ActorType, AuditOutcome, WorkspaceRole

# Login identifier, not a deliverable address: synthetic accounts use the reserved .local TLD.
# Pydantic checks the pattern before to_lower, so the pattern must accept upper case.
Email = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        to_lower=True,
        max_length=254,
        pattern=r"^[^@\s]{1,64}@[A-Za-z0-9.-]{1,189}\.[A-Za-z]{2,63}$",
    ),
]


def _contains_nul(value: object) -> bool:
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if "\x00" in item:
                return True
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list | tuple):
            stack.extend(item)
    return False


class StrictModel(BaseModel):
    """Base for request bodies: unknown fields are rejected (mass assignment), and so is any
    NUL character anywhere in the payload (PostgreSQL text cannot store NUL; APIShield's
    fuzzing found that a NUL otherwise surfaces as a 500)."""

    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="before")
    @classmethod
    def _reject_nul(cls, data: object) -> object:
        if _contains_nul(data):
            raise ValueError("text must not contain NUL characters")
        return data


class LoginRequest(StrictModel):
    email: Email
    password: str = Field(min_length=1, max_length=256)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    email: str
    display_name: str


class SessionOut(BaseModel):
    user: UserOut
    csrf_token: str
    expires_at: datetime


class WorkspaceOut(BaseModel):
    id: uuid.UUID
    name: str
    slug: str
    is_demo: bool
    created_at: datetime
    my_role: WorkspaceRole
    my_permissions: list[str]


class MemberAdd(StrictModel):
    email: Email
    role: WorkspaceRole


class MemberUpdate(StrictModel):
    role: WorkspaceRole


class RemovalPreviewOut(BaseModel):
    """Dry-run result (ADR-009): exactly what would change, and how to confirm it."""

    impact: dict[str, object]
    confirm_token: str
    expires_at: datetime
    confirm_with: str = Field(description="Type this value to confirm")


class MemberRemoval(StrictModel):
    confirm_token: str = Field(max_length=128)
    confirm: str = Field(max_length=254)


class MemberOut(BaseModel):
    user_id: uuid.UUID
    email: str
    display_name: str
    role: WorkspaceRole
    added_at: datetime


class AuditEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    occurred_at: datetime
    actor_type: ActorType
    actor_id: uuid.UUID | None
    action: str
    outcome: AuditOutcome
    resource_type: str | None
    resource_id: str | None
    correlation_id: str | None
    details: dict[str, Any]


# --- M2: scenarios, bundles, accounts, preflight, runs, inventory ---------------------------

Label = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=80, pattern=r"^[\w .:()-]+$"),
]


class ScenarioOut(BaseModel):
    key: str
    title: str
    description: str
    account_id: str
    regions: list[str]
    synthetic: bool = True


class BundleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    scenario: str
    title: str
    account_id: str
    sha256: str
    size_bytes: int
    created_at: datetime


class AccountCreate(StrictModel):
    label: Label
    mode: Literal["fixture", "aws"] = "fixture"
    # fixture mode: exactly one of these
    scenario_key: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9-]{1,63}$")
    fixture_bundle_id: uuid.UUID | None = None
    # AWS mode: the role CloudScope assumes, and up to four regions
    role_arn: str | None = Field(default=None, max_length=600)
    regions: list[Annotated[str, StringConstraints(pattern=r"^[a-z]{2}-[a-z]+-\d$")]] | None = (
        Field(default=None, max_length=4)
    )


class PreflightOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    status: str
    caller_account_id: str | None
    caller_arn: str | None
    alias: str | None
    regions: list[str]
    synthetic: bool
    error_code: str | None = None
    checked_at: datetime
    expires_at: datetime


class RunSummaryOut(BaseModel):
    id: uuid.UUID
    number: int
    status: str
    requested_at: datetime
    finished_at: datetime | None


class AccountOut(BaseModel):
    id: uuid.UUID
    label: str
    mode: str
    aws_account_id: str
    role_arn: str | None
    regions: list[str]
    source: str
    external_id_last4: str | None = None
    created_at: datetime
    health: str = Field(description="ready | preflight_required | preflight_failed")
    preflight: PreflightOut | None
    latest_run: RunSummaryOut | None


class AccountCreatedOut(AccountOut):
    """Only the registration response carries the ExternalId and trust policy (shown once)."""

    external_id: str | None = None
    trust_policy: dict[str, Any] | None = None


class RunStart(StrictModel):
    confirm_account_id: str = Field(max_length=32)


class CallOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    position: int
    operation: str
    target: str | None
    region: str | None
    outcome: str
    pages: int
    items: int
    error_code: str | None
    absent: bool


class RunOut(BaseModel):
    id: uuid.UUID
    account_id: uuid.UUID
    account_label: str
    number: int
    status: str
    mode: str
    scope: dict[str, Any]
    requested_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    collector_version: str | None
    coverage: dict[str, Any] | None
    failure_reason: str | None
    inventory_counts: dict[str, int] | None
    collected_at: datetime | None
    rule_pack_version: str | None = None
    rule_pack_hash: str | None = None
    findings_by_severity: dict[str, int] | None = None
    path_search: dict[str, Any] | None = None


class RunDetailOut(RunOut):
    calls: list[CallOut]


class InventoryItemOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    kind: str
    natural_key: str
    arn: str | None
    name: str
    attributes: dict[str, Any]


class InventoryPageOut(BaseModel):
    items: list[InventoryItemOut]
    total: int
    counts: dict[str, int]


class AccountRemoval(StrictModel):
    confirm_token: str = Field(max_length=128)
    confirm: str = Field(max_length=32)


class FindingSummaryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    rule_id: str
    rule_version: str
    severity: str
    confidence: str
    principal_arn: str | None
    resource_arn: str | None
    title: str
    fingerprint: str


class FindingOut(FindingSummaryOut):
    """Facts (observed, each with an evidence reference) and inferences (each with its
    assumptions) are separate lists, never mixed."""

    run_id: uuid.UUID
    rationale: str
    facts: list[dict[str, Any]] = Field(validation_alias="facts_json")
    inferences: list[dict[str, Any]] = Field(validation_alias="inferences_json")
    remediation: str
    example: dict[str, Any] | None = Field(validation_alias="example_json")
    verification: str
    collected_at: datetime | None = None


class FindingsPageOut(BaseModel):
    items: list[FindingSummaryOut]
    total: int
    by_severity: dict[str, int]
    rule_pack_version: str | None
    rule_pack_hash: str | None


class RuleResultOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    rule_id: str
    subject_key: str
    outcome: str
    reason: str | None
    finding_id: uuid.UUID | None


class RuleResultsOut(BaseModel):
    items: list[RuleResultOut]
    summary: dict[str, dict[str, int]]


class RuleOut(BaseModel):
    id: str
    version: str
    title: str
    severity: str
    rationale: str
    evidence_fields: list[str]
    remediation: str
    verification: str


class RulePackOut(BaseModel):
    version: str
    hash: str
    rules: list[RuleOut]


class GraphNodeOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    key: str
    kind: str
    label: str


class GraphEdgeOut(BaseModel):
    """`provenance` is `observed` (read from a collected document) or `inferred` (produced by
    `rule_id`, with `assumptions`). The two are never merged."""

    model_config = ConfigDict(from_attributes=True)
    key: str = Field(validation_alias="edge_key")
    source: str = Field(validation_alias="source_key")
    target: str = Field(validation_alias="target_key")
    kind: str
    provenance: str
    confidence: str
    rule_id: str | None
    label: str
    evidence: list[dict[str, Any]] = Field(validation_alias="evidence_json")
    assumptions: list[str] = Field(validation_alias="assumptions_json")


class AttackPathSummaryOut(BaseModel):
    id: uuid.UUID
    entry: GraphNodeOut
    target: GraphNodeOut
    entry_basis: str
    length: int
    confidence: str
    fingerprint: str


class AttackPathStepOut(BaseModel):
    index: int
    text: str
    edge: GraphEdgeOut


class AttackPathOut(AttackPathSummaryOut):
    steps: list[AttackPathStepOut]
    nodes: list[GraphNodeOut]


class AttackPathsPageOut(BaseModel):
    items: list[AttackPathSummaryOut]
    search: dict[str, Any] | None
