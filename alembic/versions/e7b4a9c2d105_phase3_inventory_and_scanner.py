"""phase3 inventory and scanner

Revision ID: e7b4a9c2d105
Revises: d4e8b2c19a03
Create Date: 2026-11-28 16:30:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "e7b4a9c2d105"
down_revision: Union[str, Sequence[str], None] = "d4e8b2c19a03"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_table(inspector, table_name: str) -> bool:
    return table_name in inspector.get_table_names()


def _get_columns(inspector, table_name: str) -> set[str]:
    if not _has_table(inspector, table_name):
        return set()
    return {col["name"] for col in inspector.get_columns(table_name)}


def _add_col_if_missing(inspector, table_name: str, column: sa.Column) -> None:
    if _has_table(inspector, table_name) and column.name not in _get_columns(inspector, table_name):
        op.add_column(table_name, column)


def _create_index_if_missing(inspector, index_name: str, table_name: str, columns: list[str]) -> None:
    existing = {idx["name"] for idx in inspector.get_indexes(table_name)}
    if index_name not in existing:
        op.create_index(index_name, table_name, columns, unique=False)


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    # 1. Extend networks
    for col in (
        sa.Column("gateway_ip", sa.String(length=45), nullable=True),
        sa.Column("gateway_mac", sa.String(length=50), nullable=True),
        sa.Column("interface_name", sa.String(length=100), nullable=True),
        sa.Column("wifi_ssid", sa.String(length=128), nullable=True),
        sa.Column("is_hotspot", sa.Boolean(), nullable=False, server_default=sa.false()),
    ):
        _add_col_if_missing(inspector, "networks", col)

    # 2. Extend network_devices
    for col in (
        sa.Column("last_sensor_id", sa.String(length=36), nullable=True),
        sa.Column("device_confidence", sa.Integer(), nullable=False, server_default="30"),
        sa.Column("classification_basis", sa.Text(), nullable=True),
        sa.Column("mac_is_randomized", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("open_ports_json", sa.Text(), nullable=True),
        sa.Column("is_trusted", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("trust_status", sa.String(length=32), nullable=False, server_default="Unknown"),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("is_online", sa.Boolean(), nullable=False, server_default=sa.true()),
    ):
        _add_col_if_missing(inspector, "network_devices", col)

    _create_index_if_missing(inspector, "ix_netdev_org_demo_mac", "network_devices", ["organization_id", "is_demo", "mac_address"])
    _create_index_if_missing(inspector, "ix_netdev_org_demo_ip", "network_devices", ["organization_id", "is_demo", "ip_address"])
    _create_index_if_missing(inspector, "ix_network_devices_is_trusted", "network_devices", ["is_trusted"])
    _create_index_if_missing(inspector, "ix_network_devices_trust_status", "network_devices", ["trust_status"])
    _create_index_if_missing(inspector, "ix_network_devices_last_sensor_id", "network_devices", ["last_sensor_id"])

    # 3. Extend network_integrations with is_demo
    _add_col_if_missing(
        inspector,
        "network_integrations",
        sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    _create_index_if_missing(inspector, "ix_network_integrations_is_demo", "network_integrations", ["is_demo"])

    # 4. Create scan_consents
    if not _has_table(inspector, "scan_consents"):
        op.create_table(
            "scan_consents",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("organization_id", sa.String(length=36), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("sensor_id", sa.String(length=36), sa.ForeignKey("sensors.id", ondelete="SET NULL"), nullable=True),
            sa.Column("network_id", sa.String(length=36), sa.ForeignKey("networks.id", ondelete="SET NULL"), nullable=True),
            sa.Column("cidr", sa.String(length=50), nullable=False),
            sa.Column("consent_text_version", sa.String(length=32), nullable=False, server_default="v1"),
            sa.Column("purpose", sa.Text(), nullable=False),
            sa.Column("consented_by_user_id", sa.String(length=36), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("consented_by_email", sa.String(length=255), nullable=True),
            sa.Column("rate_limit_hosts_per_sec", sa.Integer(), nullable=False, server_default="15"),
            sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("revoked_at", sa.DateTime(), nullable=True),
            sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("created_at", sa.DateTime(), nullable=False),
        )
        for idx_col in ("organization_id", "sensor_id", "network_id", "cidr", "is_active", "is_demo", "created_at"):
            op.create_index(f"ix_scan_consents_{idx_col}", "scan_consents", [idx_col], unique=False)

    # 5. Create network_scan_runs
    if not _has_table(inspector, "network_scan_runs"):
        op.create_table(
            "network_scan_runs",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("organization_id", sa.String(length=36), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("sensor_id", sa.String(length=36), sa.ForeignKey("sensors.id", ondelete="CASCADE"), nullable=False),
            sa.Column("consent_id", sa.String(length=36), sa.ForeignKey("scan_consents.id", ondelete="SET NULL"), nullable=True),
            sa.Column("command_id", sa.String(length=36), nullable=True),
            sa.Column("requested_by_user_id", sa.String(length=36), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("target_cidr", sa.String(length=50), nullable=False),
            sa.Column("scan_mode", sa.String(length=80), nullable=False, server_default="ARP+PING+MDNS+SSDP+PORTS"),
            sa.Column("status", sa.String(length=32), nullable=False, server_default="QUEUED"),
            sa.Column("error_message", sa.Text(), nullable=True),
            sa.Column("hosts_alive_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("new_devices_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("findings_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("rate_limit_applied", sa.Integer(), nullable=False, server_default="15"),
            sa.Column("started_at", sa.DateTime(), nullable=True),
            sa.Column("completed_at", sa.DateTime(), nullable=True),
            sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("created_at", sa.DateTime(), nullable=False),
        )
        for idx_col in ("organization_id", "sensor_id", "consent_id", "command_id", "status", "is_demo", "created_at"):
            op.create_index(f"ix_network_scan_runs_{idx_col}", "network_scan_runs", [idx_col], unique=False)

    # 6. Create device_connection_history
    if not _has_table(inspector, "device_connection_history"):
        op.create_table(
            "device_connection_history",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("organization_id", sa.String(length=36), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("device_id", sa.String(length=36), sa.ForeignKey("network_devices.id", ondelete="CASCADE"), nullable=False),
            sa.Column("scan_run_id", sa.String(length=36), sa.ForeignKey("network_scan_runs.id", ondelete="SET NULL"), nullable=True),
            sa.Column("ip_address", sa.String(length=45), nullable=False),
            sa.Column("mac_address", sa.String(length=50), nullable=True),
            sa.Column("event_type", sa.String(length=40), nullable=False),
            sa.Column("details_json", sa.Text(), nullable=True),
            sa.Column("observed_at", sa.DateTime(), nullable=False),
            sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.false()),
        )
        for idx_col in ("organization_id", "device_id", "scan_run_id", "event_type", "observed_at", "is_demo"):
            op.create_index(f"ix_device_connection_history_{idx_col}", "device_connection_history", [idx_col], unique=False)

    # 7. Create sensor_internet_context
    if not _has_table(inspector, "sensor_internet_context"):
        op.create_table(
            "sensor_internet_context",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("organization_id", sa.String(length=36), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("sensor_id", sa.String(length=36), sa.ForeignKey("sensors.id", ondelete="CASCADE"), nullable=False),
            sa.Column("public_ip", sa.String(length=45), nullable=True),
            sa.Column("asn", sa.String(length=64), nullable=True),
            sa.Column("isp_org", sa.String(length=255), nullable=True),
            sa.Column("approx_country", sa.String(length=100), nullable=True),
            sa.Column("approx_region", sa.String(length=100), nullable=True),
            sa.Column("approx_city", sa.String(length=100), nullable=True),
            sa.Column("geo_disclaimer", sa.Text(), nullable=True),
            sa.Column("lookup_source", sa.String(length=120), nullable=True),
            sa.Column("wifi_ssid", sa.String(length=128), nullable=True),
            sa.Column("wifi_bssid_masked", sa.String(length=64), nullable=True),
            sa.Column("wifi_security", sa.String(length=64), nullable=True),
            sa.Column("wifi_signal_percent", sa.Integer(), nullable=True),
            sa.Column("adapter_name", sa.String(length=120), nullable=True),
            sa.Column("gateway_ip", sa.String(length=45), nullable=True),
            sa.Column("subnet_cidr", sa.String(length=50), nullable=True),
            sa.Column("hotspot_active", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("limits_note", sa.Text(), nullable=True),
            sa.Column("observed_at", sa.DateTime(), nullable=False),
            sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.false()),
        )
        for idx_col in ("organization_id", "sensor_id", "observed_at", "is_demo"):
            op.create_index(f"ix_sensor_internet_context_{idx_col}", "sensor_internet_context", [idx_col], unique=False)


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    for tbl in ("sensor_internet_context", "device_connection_history", "network_scan_runs", "scan_consents"):
        if _has_table(inspector, tbl):
            op.drop_table(tbl)

    if _has_table(inspector, "network_integrations") and "is_demo" in _get_columns(inspector, "network_integrations"):
        for idx in inspector.get_indexes("network_integrations"):
            if idx["name"] == "ix_network_integrations_is_demo":
                op.drop_index("ix_network_integrations_is_demo", table_name="network_integrations")
        op.drop_column("network_integrations", "is_demo")

    if _has_table(inspector, "network_devices"):
        existing_idxs = {idx["name"] for idx in inspector.get_indexes("network_devices")}
        for idx_name in (
            "ix_netdev_org_demo_mac",
            "ix_netdev_org_demo_ip",
            "ix_network_devices_is_trusted",
            "ix_network_devices_trust_status",
            "ix_network_devices_last_sensor_id",
        ):
            if idx_name in existing_idxs:
                op.drop_index(idx_name, table_name="network_devices")
        cols = _get_columns(inspector, "network_devices")
        for col in (
            "is_online",
            "notes",
            "trust_status",
            "is_trusted",
            "open_ports_json",
            "mac_is_randomized",
            "classification_basis",
            "device_confidence",
            "last_sensor_id",
        ):
            if col in cols:
                op.drop_column("network_devices", col)

    if _has_table(inspector, "networks"):
        cols = _get_columns(inspector, "networks")
        for col in ("is_hotspot", "wifi_ssid", "interface_name", "gateway_mac", "gateway_ip"):
            if col in cols:
                op.drop_column("networks", col)
