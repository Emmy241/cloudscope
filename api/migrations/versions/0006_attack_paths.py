"""Attack-path graph: nodes, edges, paths and search statistics (M5).

Revision ID: 0006
Revises: 0005
Create Date: 2026-11-29
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _run_fk(table: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["run_id"],
        ["analysis_runs.id"],
        name=f"fk_{table}_run_id_analysis_runs",
        ondelete="CASCADE",
    )


def upgrade() -> None:
    # {"edges_visited": n, "paths": n, "stopped_by": null | "max_paths" | "max_edges", ...}
    op.add_column("analysis_runs", sa.Column("path_search", sa.JSON(), nullable=True))

    op.create_table(
        "graph_nodes",
        sa.Column("id", sa.Uuid()),
        sa.Column("run_id", sa.Uuid(), nullable=False),
        sa.Column("key", sa.String(2048), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("label", sa.String(512), nullable=False),
        sa.Column("attrs", sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_graph_nodes"),
        _run_fk("graph_nodes"),
        sa.UniqueConstraint("run_id", "key", name="uq_graph_nodes_key"),
    )

    op.create_table(
        "graph_edges",
        sa.Column("id", sa.Uuid()),
        sa.Column("run_id", sa.Uuid(), nullable=False),
        sa.Column("edge_key", sa.String(24), nullable=False),
        sa.Column("source_key", sa.String(2048), nullable=False),
        sa.Column("target_key", sa.String(2048), nullable=False),
        sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("provenance", sa.String(10), nullable=False),
        sa.Column("confidence", sa.String(8), nullable=False),
        sa.Column("rule_id", sa.String(16), nullable=True),
        sa.Column("label", sa.String(200), nullable=False),
        sa.Column("evidence_json", sa.JSON(), nullable=False),
        sa.Column("assumptions_json", sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_graph_edges"),
        _run_fk("graph_edges"),
        sa.UniqueConstraint("run_id", "edge_key", name="uq_graph_edges_key"),
        sa.CheckConstraint("provenance IN ('observed', 'inferred')", name="graph_edges_provenance"),
        # An inferred edge always names what produced it (ADR-008).
        sa.CheckConstraint(
            "provenance = 'observed' OR rule_id IS NOT NULL", name="graph_edges_inferred_rule"
        ),
    )
    op.create_index("ix_graph_edges_run_id", "graph_edges", ["run_id"])

    op.create_table(
        "attack_paths",
        sa.Column("id", sa.Uuid()),
        sa.Column("run_id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("entry_node", sa.String(2048), nullable=False),
        sa.Column("target_node", sa.String(2048), nullable=False),
        sa.Column("entry_basis", sa.String(200), nullable=False),
        sa.Column("length", sa.Integer(), nullable=False),
        sa.Column("confidence", sa.String(8), nullable=False),
        sa.Column("steps_json", sa.JSON(), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_attack_paths"),
        _run_fk("attack_paths"),
        sa.UniqueConstraint("run_id", "fingerprint", name="uq_attack_paths_fingerprint"),
        sa.CheckConstraint("length BETWEEN 1 AND 6", name="attack_paths_length"),
    )
    op.create_index("ix_attack_paths_run_id", "attack_paths", ["run_id"])


def downgrade() -> None:
    op.drop_table("attack_paths")
    op.drop_table("graph_edges")
    op.drop_table("graph_nodes")
    op.drop_column("analysis_runs", "path_search")
