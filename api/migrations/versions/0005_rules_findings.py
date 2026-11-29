"""Rule pack on runs, findings and per-subject rule results (M4).

Revision ID: 0005
Revises: 0004
Create Date: 2026-11-29
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _fk(col: str, table: str, src: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        [col], [f"{table}.id"], name=f"fk_{src}_{col}_{table}", ondelete="CASCADE"
    )


def upgrade() -> None:
    op.add_column("analysis_runs", sa.Column("rule_pack_version", sa.String(16), nullable=True))
    op.add_column("analysis_runs", sa.Column("rule_pack_hash", sa.String(64), nullable=True))

    op.create_table(
        "findings",
        sa.Column("id", sa.Uuid()),
        sa.Column("run_id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("rule_id", sa.String(16), nullable=False),
        sa.Column("rule_version", sa.String(8), nullable=False),
        sa.Column("severity", sa.String(8), nullable=False),
        sa.Column("confidence", sa.String(8), nullable=False),
        sa.Column("principal_arn", sa.String(2048), nullable=True),
        sa.Column("resource_arn", sa.String(2048), nullable=True),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("facts_json", sa.JSON(), nullable=False),
        sa.Column("inferences_json", sa.JSON(), nullable=False),
        sa.Column("remediation", sa.Text(), nullable=False),
        sa.Column("example_json", sa.JSON(), nullable=True),
        sa.Column("verification", sa.Text(), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_findings"),
        _fk("run_id", "analysis_runs", "findings"),
        sa.UniqueConstraint("run_id", "fingerprint", name="uq_findings_fingerprint"),
        sa.CheckConstraint(
            "severity IN ('info', 'low', 'medium', 'high', 'critical')", name="findings_severity"
        ),
        sa.CheckConstraint("confidence IN ('low', 'medium', 'high')", name="findings_confidence"),
    )
    op.create_index("ix_findings_run_id", "findings", ["run_id"])
    op.create_index("ix_findings_workspace_id", "findings", ["workspace_id"])

    op.create_table(
        "rule_results",
        sa.Column("id", sa.Uuid()),
        sa.Column("run_id", sa.Uuid(), nullable=False),
        sa.Column("rule_id", sa.String(16), nullable=False),
        sa.Column("subject_key", sa.String(800), nullable=False),
        sa.Column("outcome", sa.String(16), nullable=False),
        sa.Column("reason", sa.String(600), nullable=True),
        sa.Column("finding_id", sa.Uuid(), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_rule_results"),
        _fk("run_id", "analysis_runs", "rule_results"),
        sa.ForeignKeyConstraint(
            ["finding_id"],
            ["findings.id"],
            name="fk_rule_results_finding_id_findings",
            ondelete="CASCADE",
        ),
        sa.CheckConstraint(
            "outcome IN ('finding', 'passed', 'not_assessed', 'error')",
            name="rule_results_outcome",
        ),
        # A not_assessed result always says why (PLAN §1.7).
        sa.CheckConstraint(
            "outcome NOT IN ('not_assessed', 'error') OR reason IS NOT NULL",
            name="rule_results_reason",
        ),
    )
    op.create_index("ix_rule_results_run_rule", "rule_results", ["run_id", "rule_id"])


def downgrade() -> None:
    op.drop_table("rule_results")
    op.drop_table("findings")
    op.drop_column("analysis_runs", "rule_pack_hash")
    op.drop_column("analysis_runs", "rule_pack_version")
