"""Add coverage_json to vulnerability_scan_runs for Phase 4 M05 coverage transparency

Revision ID: a1b2c3d4e5f6
Revises: f3a9c8e1b204
Create Date: 2026-11-29 11:24:30.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "a1b2c3d4e5f6"
down_revision: Union[str, Sequence[str], None] = "f3a9c8e1b204"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("vulnerability_scan_runs", schema=None) as batch_op:
        batch_op.add_column(sa.Column("coverage_json", sa.Text(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("vulnerability_scan_runs", schema=None) as batch_op:
        batch_op.drop_column("coverage_json")
