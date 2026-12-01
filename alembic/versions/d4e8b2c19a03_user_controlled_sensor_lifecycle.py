"""user_controlled_sensor_lifecycle

Revision ID: d4e8b2c19a03
Revises: c8e3f9a1b204
Create Date: 2026-11-28 15:25:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "d4e8b2c19a03"
down_revision: Union[str, Sequence[str], None] = "c8e3f9a1b204"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _get_columns(inspector, table_name: str) -> set[str]:
    if table_name not in inspector.get_table_names():
        return set()
    return {col["name"] for col in inspector.get_columns(table_name)}


def _add_col_if_missing(inspector, table_name: str, column: sa.Column) -> None:
    if column.name not in _get_columns(inspector, table_name):
        op.add_column(table_name, column)


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    _add_col_if_missing(inspector, "sensors", sa.Column("last_telemetry_at", sa.DateTime(), nullable=True))
    _add_col_if_missing(
        inspector,
        "sensors",
        sa.Column("monitoring_status", sa.String(length=32), nullable=False, server_default="Stopped"),
    )
    _add_col_if_missing(inspector, "sensors", sa.Column("monitoring_status_detail", sa.Text(), nullable=True))
    _add_col_if_missing(inspector, "sensors", sa.Column("monitoring_status_updated_at", sa.DateTime(), nullable=True))

    existing_indexes = {idx["name"] for idx in inspector.get_indexes("sensors")}
    if "ix_sensors_last_telemetry_at" not in existing_indexes:
        op.create_index("ix_sensors_last_telemetry_at", "sensors", ["last_telemetry_at"], unique=False)


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_indexes = {idx["name"] for idx in inspector.get_indexes("sensors")}
    if "ix_sensors_last_telemetry_at" in existing_indexes:
        op.drop_index("ix_sensors_last_telemetry_at", table_name="sensors")
    cols = _get_columns(inspector, "sensors")
    for name in ("monitoring_status_updated_at", "monitoring_status_detail", "monitoring_status", "last_telemetry_at"):
        if name in cols:
            op.drop_column("sensors", name)
