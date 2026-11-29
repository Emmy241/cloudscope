"""Cloud accounts (fixture mode), uploaded bundles, preflight, analysis runs, collection calls,
snapshots and inventory items (M2).

Revision ID: 0003
Revises: 0002
Create Date: 2026-11-29
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _ts(name: str, *, default: bool = False, nullable: bool = False) -> sa.Column:  # type: ignore[type-arg]
    return sa.Column(
        name,
        sa.DateTime(timezone=True),
        nullable=nullable,
        server_default=sa.func.now() if default else None,
    )


def _fk(col: str, table: str, src: str, ondelete: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        [col], [f"{table}.id"], name=f"fk_{src}_{col}_{table}", ondelete=ondelete
    )


def upgrade() -> None:
    op.create_table(
        "fixture_bundles",
        sa.Column("id", sa.Uuid()),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("scenario", sa.String(64), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("account_id", sa.String(12), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("content", sa.JSON(), nullable=False),
        sa.Column("uploaded_by", sa.Uuid(), nullable=True),
        _ts("created_at", default=True),
        sa.PrimaryKeyConstraint("id", name="pk_fixture_bundles"),
        _fk("workspace_id", "workspaces", "fixture_bundles", "CASCADE"),
        sa.UniqueConstraint("workspace_id", "sha256", name="uq_fixture_bundles_sha"),
        sa.CheckConstraint("size_bytes <= 5242880", name="fixture_bundles_size_cap"),
    )
    op.create_index("ix_fixture_bundles_workspace_id", "fixture_bundles", ["workspace_id"])

    op.create_table(
        "cloud_accounts",
        sa.Column("id", sa.Uuid()),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("label", sa.String(80), nullable=False),
        sa.Column("mode", sa.String(16), nullable=False),
        sa.Column("aws_account_id", sa.String(12), nullable=False),
        sa.Column("scenario_key", sa.String(64), nullable=True),
        sa.Column("fixture_bundle_id", sa.Uuid(), nullable=True),
        sa.Column("role_arn", sa.String(600), nullable=True),
        sa.Column("regions", sa.JSON(), nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        _ts("created_at", default=True),
        sa.PrimaryKeyConstraint("id", name="pk_cloud_accounts"),
        _fk("workspace_id", "workspaces", "cloud_accounts", "CASCADE"),
        _fk("fixture_bundle_id", "fixture_bundles", "cloud_accounts", "RESTRICT"),
        sa.UniqueConstraint("workspace_id", "label", name="uq_cloud_accounts_label"),
        sa.CheckConstraint("mode IN ('fixture', 'aws')", name="cloud_accounts_mode"),
        sa.CheckConstraint("aws_account_id ~ '^[0-9]{12}$'", name="cloud_accounts_account_id"),
        sa.CheckConstraint(
            "mode <> 'fixture' OR (scenario_key IS NULL) <> (fixture_bundle_id IS NULL)",
            name="cloud_accounts_fixture_source",
        ),
    )
    op.create_index("ix_cloud_accounts_workspace_id", "cloud_accounts", ["workspace_id"])

    op.create_table(
        "preflight_checks",
        sa.Column("id", sa.Uuid()),
        sa.Column("account_id", sa.Uuid(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("caller_account_id", sa.String(12), nullable=True),
        sa.Column("caller_arn", sa.String(600), nullable=True),
        sa.Column("alias", sa.String(63), nullable=True),
        sa.Column("regions", sa.JSON(), nullable=False),
        sa.Column("synthetic", sa.Boolean(), nullable=False),
        sa.Column("checked_by", sa.Uuid(), nullable=True),
        _ts("checked_at", default=True),
        _ts("expires_at"),
        sa.PrimaryKeyConstraint("id", name="pk_preflight_checks"),
        _fk("account_id", "cloud_accounts", "preflight_checks", "CASCADE"),
        sa.CheckConstraint("status IN ('ok', 'mismatch', 'failed')", name="preflight_status"),
    )
    op.create_index("ix_preflight_checks_account_id", "preflight_checks", ["account_id"])

    op.create_table(
        "analysis_runs",
        sa.Column("id", sa.Uuid()),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("account_id", sa.Uuid(), nullable=False),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("mode", sa.String(16), nullable=False),
        sa.Column("scope", sa.JSON(), nullable=False),
        sa.Column("preflight_id", sa.Uuid(), nullable=True),
        sa.Column("requested_by", sa.Uuid(), nullable=True),
        _ts("requested_at", default=True),
        _ts("started_at", nullable=True),
        _ts("finished_at", nullable=True),
        sa.Column("collector_version", sa.String(16), nullable=True),
        sa.Column("coverage", sa.JSON(), nullable=True),
        sa.Column("failure_reason", sa.String(120), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_analysis_runs"),
        _fk("account_id", "cloud_accounts", "analysis_runs", "CASCADE"),
        _fk("preflight_id", "preflight_checks", "analysis_runs", "SET NULL"),
        sa.UniqueConstraint("account_id", "number", name="uq_analysis_runs_number"),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'partial', 'failed', 'cancelled')",
            name="analysis_runs_status",
        ),
    )
    op.create_index("ix_analysis_runs_workspace_id", "analysis_runs", ["workspace_id"])
    op.create_index("ix_analysis_runs_account_id", "analysis_runs", ["account_id"])
    op.create_index(
        "ux_analysis_runs_one_active",
        "analysis_runs",
        ["account_id"],
        unique=True,
        postgresql_where=sa.text("status IN ('queued', 'running')"),
    )

    op.create_table(
        "collection_calls",
        sa.Column("id", sa.Uuid()),
        sa.Column("run_id", sa.Uuid(), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("operation", sa.String(64), nullable=False),
        sa.Column("target", sa.String(600), nullable=True),
        sa.Column("region", sa.String(32), nullable=True),
        sa.Column("outcome", sa.String(16), nullable=False),
        sa.Column("pages", sa.Integer(), nullable=False),
        sa.Column("items", sa.Integer(), nullable=False),
        sa.Column("error_code", sa.String(64), nullable=True),
        sa.Column("absent", sa.Boolean(), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_collection_calls"),
        _fk("run_id", "analysis_runs", "collection_calls", "CASCADE"),
        sa.CheckConstraint(
            "outcome IN ('ok', 'denied', 'throttled', 'truncated', 'error')",
            name="collection_calls_outcome",
        ),
    )
    op.create_index("ix_collection_calls_run_id", "collection_calls", ["run_id"])

    op.create_table(
        "snapshots",
        sa.Column("id", sa.Uuid()),
        sa.Column("run_id", sa.Uuid(), nullable=False),
        sa.Column("schema_version", sa.String(8), nullable=False),
        sa.Column("content_sha256", sa.String(64), nullable=False),
        _ts("collected_at"),
        sa.Column("counts", sa.JSON(), nullable=False),
        sa.Column("identity", sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_snapshots"),
        _fk("run_id", "analysis_runs", "snapshots", "CASCADE"),
        sa.UniqueConstraint("run_id", name="uq_snapshots_run_id"),
    )

    op.create_table(
        "inventory_items",
        sa.Column("id", sa.Uuid()),
        sa.Column("snapshot_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("natural_key", sa.String(800), nullable=False),
        sa.Column("arn", sa.String(2048), nullable=True),
        sa.Column("name", sa.String(512), nullable=False),
        sa.Column("attributes", sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_inventory_items"),
        _fk("snapshot_id", "snapshots", "inventory_items", "CASCADE"),
        sa.UniqueConstraint("snapshot_id", "kind", "natural_key", name="uq_inventory_items_key"),
        sa.CheckConstraint(
            "kind IN ('user', 'group', 'role', 'managed_policy', 'inline_policy', "
            "'access_key', 'password_policy', 'bucket', 'account_bpa', 'trail')",
            name="inventory_items_kind",
        ),
    )
    op.create_index("ix_inventory_items_snapshot_kind", "inventory_items", ["snapshot_id", "kind"])


def downgrade() -> None:
    op.drop_table("inventory_items")
    op.drop_table("snapshots")
    op.drop_table("collection_calls")
    op.drop_index("ux_analysis_runs_one_active", table_name="analysis_runs")
    op.drop_table("analysis_runs")
    op.drop_table("preflight_checks")
    op.drop_table("cloud_accounts")
    op.drop_table("fixture_bundles")
