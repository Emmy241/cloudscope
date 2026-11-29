"""AWS mode: ExternalId suffix on accounts, error code on preflight checks (M3).

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-29
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("cloud_accounts", sa.Column("external_id_last4", sa.String(4), nullable=True))
    op.create_check_constraint(
        "cloud_accounts_aws_identity",
        "cloud_accounts",
        "mode <> 'aws' OR (role_arn IS NOT NULL AND external_id_last4 IS NOT NULL)",
    )
    op.add_column("preflight_checks", sa.Column("error_code", sa.String(64), nullable=True))


def downgrade() -> None:
    op.drop_column("preflight_checks", "error_code")
    op.drop_constraint("cloud_accounts_aws_identity", "cloud_accounts", type_="check")
    op.drop_column("cloud_accounts", "external_id_last4")
