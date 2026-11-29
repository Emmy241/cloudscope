"""ORM models. Imported by migrations/env.py so every table registers on Base.metadata.

Every workspace-owned table carries ``workspace_id``. Humans reach a workspace only through
``workspace_members``, resolved server-side from the session. Nothing a client sends can
select a workspace or grant a role.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    JSON,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


class Permission(StrEnum):
    """What a workspace member may do. Checked server-side on every protected route."""

    WORKSPACE_READ = "workspace.read"
    ANALYSIS_RUN = "analysis.run"  # M2: register accounts, preflight, start runs, export
    MEMBERS_MANAGE = "members.manage"
    AUDIT_READ = "audit.read"
    DATA_DELETE = "data.delete"  # M2: delete accounts and runs (destructive-action protocol)


class WorkspaceRole(StrEnum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    OWNER = "owner"

    def can(self, permission: Permission) -> bool:
        return permission in ROLE_PERMISSIONS[self]


# A ladder (PLAN §1.13): viewer < analyst < owner. Analysts run read-only analyses; only
# owners manage members, read the audit trail and delete data.
ROLE_PERMISSIONS: dict[WorkspaceRole, frozenset[Permission]] = {
    WorkspaceRole.VIEWER: frozenset({Permission.WORKSPACE_READ}),
    WorkspaceRole.ANALYST: frozenset({Permission.WORKSPACE_READ, Permission.ANALYSIS_RUN}),
    WorkspaceRole.OWNER: frozenset(Permission),
}


def _uuid_pk() -> Mapped[uuid.UUID]:
    return mapped_column(primary_key=True, default=uuid.uuid4)


def _created_at() -> Mapped[datetime]:
    return mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


def _enum(cls: type[StrEnum], name: str) -> Enum:
    return Enum(cls, name=name, values_callable=lambda e: [m.value for m in e])


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = _uuid_pk()
    email: Mapped[str] = mapped_column(String(254), nullable=False)
    display_name: Mapped[str] = mapped_column(String(100), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(default=True, server_default=text("true"))
    created_at: Mapped[datetime] = _created_at()

    __table_args__ = (Index("uq_users_email_lower", func.lower(email), unique=True),)

    def __repr__(self) -> str:  # never include password_hash
        return f"User(id={self.id}, email={self.email!r})"


class Session(Base):
    """Server-side session. Only the SHA-256 of the session token is stored."""

    __tablename__ = "sessions"

    id: Mapped[uuid.UUID] = _uuid_pk()
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    created_at: Mapped[datetime] = _created_at()
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    user: Mapped[User] = relationship(lazy="joined")


class Workspace(Base):
    """An organisation. Created by the operator CLI only; there is no self-service."""

    __tablename__ = "workspaces"

    id: Mapped[uuid.UUID] = _uuid_pk()
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    slug: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    is_demo: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    created_at: Mapped[datetime] = _created_at()


class WorkspaceMember(Base):
    __tablename__ = "workspace_members"

    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    role: Mapped[WorkspaceRole] = mapped_column(
        _enum(WorkspaceRole, "workspace_role"), nullable=False
    )
    created_at: Mapped[datetime] = _created_at()

    user: Mapped[User] = relationship(lazy="joined")

    __table_args__ = (
        UniqueConstraint("workspace_id", "user_id", name="uq_workspace_members_pair"),
    )


class ActorType(StrEnum):
    USER = "user"
    SYSTEM = "system"  # the CLI and the run worker


class AuditOutcome(StrEnum):
    SUCCESS = "success"
    DENIED = "denied"
    FAILURE = "failure"


class AuditEvent(Base):
    """Append-only (database triggers + least-privilege role). No foreign keys, so history
    outlives the users, workspaces, accounts and runs it mentions, including deletions."""

    __tablename__ = "audit_events"

    id: Mapped[uuid.UUID] = _uuid_pk()
    occurred_at: Mapped[datetime] = _created_at()
    actor_type: Mapped[ActorType] = mapped_column(_enum(ActorType, "actor_type"), nullable=False)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(index=True)
    workspace_id: Mapped[uuid.UUID | None] = mapped_column(index=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[AuditOutcome] = mapped_column(
        _enum(AuditOutcome, "audit_outcome"), nullable=False
    )
    resource_type: Mapped[str | None] = mapped_column(String(64))
    resource_id: Mapped[str | None] = mapped_column(String(64))
    correlation_id: Mapped[str | None] = mapped_column(String(64))
    details: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)


# --- M2: cloud accounts, preflight, runs, snapshots, inventory ------------------------------

RUN_ACTIVE = ("queued", "running")
RUN_STATUSES = ("queued", "running", "completed", "partial", "failed", "cancelled")
CALL_OUTCOMES = ("ok", "denied", "throttled", "truncated", "error")
INVENTORY_KINDS = (
    "user",
    "group",
    "role",
    "managed_policy",
    "inline_policy",
    "access_key",
    "password_policy",
    "bucket",
    "account_bpa",
    "trail",
)


class FixtureBundle(Base):
    """An uploaded synthetic bundle (validated exactly like the built-in scenarios)."""

    __tablename__ = "fixture_bundles"

    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scenario: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    account_id: Mapped[str] = mapped_column(String(12), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(nullable=False)
    content: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    uploaded_by: Mapped[uuid.UUID | None] = mapped_column()
    created_at: Mapped[datetime] = _created_at()

    __table_args__ = (UniqueConstraint("workspace_id", "sha256", name="uq_fixture_bundles_sha"),)


class CloudAccount(Base):
    __tablename__ = "cloud_accounts"

    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True
    )
    label: Mapped[str] = mapped_column(String(80), nullable=False)
    mode: Mapped[str] = mapped_column(String(16), nullable=False)
    aws_account_id: Mapped[str] = mapped_column(String(12), nullable=False)
    scenario_key: Mapped[str | None] = mapped_column(String(64))
    fixture_bundle_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("fixture_bundles.id", ondelete="RESTRICT")
    )
    role_arn: Mapped[str | None] = mapped_column(String(600))
    regions: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    # AWS mode: the ExternalId is derived from the server secret (ADR-005); only its last
    # four characters are stored, for display.
    external_id_last4: Mapped[str | None] = mapped_column(String(4))
    created_by: Mapped[uuid.UUID | None] = mapped_column()
    created_at: Mapped[datetime] = _created_at()

    __table_args__ = (UniqueConstraint("workspace_id", "label", name="uq_cloud_accounts_label"),)


class PreflightCheck(Base):
    """Identity resolved before collection; a run needs one under 10 minutes old."""

    __tablename__ = "preflight_checks"

    id: Mapped[uuid.UUID] = _uuid_pk()
    account_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("cloud_accounts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False)  # ok | mismatch | failed
    caller_account_id: Mapped[str | None] = mapped_column(String(12))
    caller_arn: Mapped[str | None] = mapped_column(String(600))
    alias: Mapped[str | None] = mapped_column(String(63))
    regions: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    synthetic: Mapped[bool] = mapped_column(nullable=False)
    error_code: Mapped[str | None] = mapped_column(String(64))
    checked_by: Mapped[uuid.UUID | None] = mapped_column()
    checked_at: Mapped[datetime] = _created_at()
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class AnalysisRun(Base):
    __tablename__ = "analysis_runs"

    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(nullable=False, index=True)
    account_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("cloud_accounts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    number: Mapped[int] = mapped_column(nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="queued")
    mode: Mapped[str] = mapped_column(String(16), nullable=False)
    scope: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    preflight_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("preflight_checks.id", ondelete="SET NULL")
    )
    requested_by: Mapped[uuid.UUID | None] = mapped_column()
    requested_at: Mapped[datetime] = _created_at()
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    collector_version: Mapped[str | None] = mapped_column(String(16))
    coverage: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    failure_reason: Mapped[str | None] = mapped_column(String(120))
    rule_pack_version: Mapped[str | None] = mapped_column(String(16))
    rule_pack_hash: Mapped[str | None] = mapped_column(String(64))
    path_search: Mapped[dict[str, Any] | None] = mapped_column(JSON)

    __table_args__ = (
        UniqueConstraint("account_id", "number", name="uq_analysis_runs_number"),
        # One queued or running run per account, enforced by the database.
        Index(
            "ux_analysis_runs_one_active",
            "account_id",
            unique=True,
            postgresql_where=text("status IN ('queued', 'running')"),
        ),
    )


class CollectionCallRow(Base):
    __tablename__ = "collection_calls"

    id: Mapped[uuid.UUID] = _uuid_pk()
    run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    position: Mapped[int] = mapped_column(nullable=False)
    operation: Mapped[str] = mapped_column(String(64), nullable=False)
    target: Mapped[str | None] = mapped_column(String(600))
    region: Mapped[str | None] = mapped_column(String(32))
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)
    pages: Mapped[int] = mapped_column(nullable=False, default=0)
    items: Mapped[int] = mapped_column(nullable=False, default=0)
    error_code: Mapped[str | None] = mapped_column(String(64))
    absent: Mapped[bool] = mapped_column(nullable=False, default=False)


class Snapshot(Base):
    __tablename__ = "snapshots"

    id: Mapped[uuid.UUID] = _uuid_pk()
    run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    schema_version: Mapped[str] = mapped_column(String(8), nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    counts: Mapped[dict[str, int]] = mapped_column(JSON, nullable=False)
    identity: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)


class InventoryItem(Base):
    __tablename__ = "inventory_items"

    id: Mapped[uuid.UUID] = _uuid_pk()
    snapshot_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("snapshots.id", ondelete="CASCADE"), nullable=False
    )
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    natural_key: Mapped[str] = mapped_column(String(800), nullable=False)
    arn: Mapped[str | None] = mapped_column(String(2048))
    name: Mapped[str] = mapped_column(String(512), nullable=False)
    attributes: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)

    __table_args__ = (
        UniqueConstraint("snapshot_id", "kind", "natural_key", name="uq_inventory_items_key"),
        Index("ix_inventory_items_snapshot_kind", "snapshot_id", "kind"),
    )


class Finding(Base):
    """Observed facts and inferences are stored apart (PLAN §1.7); `fingerprint` is stable
    across runs, so snapshot comparison (M6) can match findings."""

    __tablename__ = "findings"

    id: Mapped[uuid.UUID] = _uuid_pk()
    run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    workspace_id: Mapped[uuid.UUID] = mapped_column(nullable=False, index=True)
    rule_id: Mapped[str] = mapped_column(String(16), nullable=False)
    rule_version: Mapped[str] = mapped_column(String(8), nullable=False)
    severity: Mapped[str] = mapped_column(String(8), nullable=False)
    confidence: Mapped[str] = mapped_column(String(8), nullable=False)
    principal_arn: Mapped[str | None] = mapped_column(String(2048))
    resource_arn: Mapped[str | None] = mapped_column(String(2048))
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    facts_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False)
    inferences_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False)
    remediation: Mapped[str] = mapped_column(Text, nullable=False)
    example_json: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    verification: Mapped[str] = mapped_column(Text, nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)

    __table_args__ = (UniqueConstraint("run_id", "fingerprint", name="uq_findings_fingerprint"),)


class RuleResultRow(Base):
    __tablename__ = "rule_results"

    id: Mapped[uuid.UUID] = _uuid_pk()
    run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), nullable=False
    )
    rule_id: Mapped[str] = mapped_column(String(16), nullable=False)
    subject_key: Mapped[str] = mapped_column(String(800), nullable=False)
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)
    reason: Mapped[str | None] = mapped_column(String(600))
    finding_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE")
    )

    __table_args__ = (Index("ix_rule_results_run_rule", "run_id", "rule_id"),)


class GraphNode(Base):
    __tablename__ = "graph_nodes"

    id: Mapped[uuid.UUID] = _uuid_pk()
    run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), nullable=False
    )
    key: Mapped[str] = mapped_column(String(2048), nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    label: Mapped[str] = mapped_column(String(512), nullable=False)
    attrs: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)

    __table_args__ = (UniqueConstraint("run_id", "key", name="uq_graph_nodes_key"),)


class GraphEdge(Base):
    __tablename__ = "graph_edges"

    id: Mapped[uuid.UUID] = _uuid_pk()
    run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    edge_key: Mapped[str] = mapped_column(String(24), nullable=False)
    source_key: Mapped[str] = mapped_column(String(2048), nullable=False)
    target_key: Mapped[str] = mapped_column(String(2048), nullable=False)
    kind: Mapped[str] = mapped_column(String(24), nullable=False)
    provenance: Mapped[str] = mapped_column(String(10), nullable=False)
    confidence: Mapped[str] = mapped_column(String(8), nullable=False)
    rule_id: Mapped[str | None] = mapped_column(String(16))
    label: Mapped[str] = mapped_column(String(200), nullable=False)
    evidence_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False)
    assumptions_json: Mapped[list[str]] = mapped_column(JSON, nullable=False)

    __table_args__ = (UniqueConstraint("run_id", "edge_key", name="uq_graph_edges_key"),)


class AttackPathRow(Base):
    __tablename__ = "attack_paths"

    id: Mapped[uuid.UUID] = _uuid_pk()
    run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    workspace_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    position: Mapped[int] = mapped_column(nullable=False)
    entry_node: Mapped[str] = mapped_column(String(2048), nullable=False)
    target_node: Mapped[str] = mapped_column(String(2048), nullable=False)
    entry_basis: Mapped[str] = mapped_column(String(200), nullable=False)
    length: Mapped[int] = mapped_column(nullable=False)
    confidence: Mapped[str] = mapped_column(String(8), nullable=False)
    steps_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)

    __table_args__ = (
        UniqueConstraint("run_id", "fingerprint", name="uq_attack_paths_fingerprint"),
    )
