"""mfa qr hardening

Revision ID: c2a7d9e4f112
Revises: b1f4c8e2a901
Create Date: 2026-11-26 14:30:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "c2a7d9e4f112"
down_revision: Union[str, Sequence[str], None] = "b1f4c8e2a901"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_table(inspector, table_name: str) -> bool:
    return table_name in inspector.get_table_names()


def _get_columns(inspector, table_name: str) -> set[str]:
    if not _has_table(inspector, table_name):
        return set()
    return {col["name"] for col in inspector.get_columns(table_name)}


def _add_col_if_missing(inspector, table_name: str, column: sa.Column) -> None:
    if column.name not in _get_columns(inspector, table_name):
        op.add_column(table_name, column)


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    _add_col_if_missing(inspector, "users", sa.Column("mfa_pending_expires_at", sa.DateTime(), nullable=True))
    _add_col_if_missing(inspector, "users", sa.Column("mfa_pending_last_step", sa.Integer(), nullable=True))
    _add_col_if_missing(inspector, "users", sa.Column("mfa_last_used_step", sa.Integer(), nullable=True))

    if not _has_table(inspector, "mfa_attempts"):
        op.create_table(
            "mfa_attempts",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("user_id", sa.String(length=36), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("action", sa.String(length=32), nullable=False),
            sa.Column("ip_address", sa.String(length=64), nullable=True),
            sa.Column("succeeded", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("reason", sa.String(length=255), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
        )
        op.create_index("ix_mfa_attempts_user_id", "mfa_attempts", ["user_id"], unique=False)
        op.create_index("ix_mfa_attempts_action", "mfa_attempts", ["action"], unique=False)
        op.create_index("ix_mfa_attempts_ip_address", "mfa_attempts", ["ip_address"], unique=False)
        op.create_index("ix_mfa_attempts_succeeded", "mfa_attempts", ["succeeded"], unique=False)
        op.create_index("ix_mfa_attempts_created_at", "mfa_attempts", ["created_at"], unique=False)


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if _has_table(inspector, "mfa_attempts"):
        op.drop_table("mfa_attempts")

    existing_cols = _get_columns(inspector, "users")
    for col_name in ("mfa_last_used_step", "mfa_pending_last_step", "mfa_pending_expires_at"):
        if col_name in existing_cols:
            op.drop_column("users", col_name)
