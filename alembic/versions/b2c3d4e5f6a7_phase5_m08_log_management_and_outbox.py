"""Phase 5 Milestone 5.1: M08 Log Management, FTS5/PG-FTS search, and durable outbox

Revision ID: b2c3d4e5f6a7
Revises: a1b2c3d4e5f6
Create Date: 2026-11-29 12:21:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "b2c3d4e5f6a7"
down_revision: Union[str, Sequence[str], None] = "a1b2c3d4e5f6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name

    with op.batch_alter_table("security_events", schema=None) as batch_op:
        batch_op.add_column(sa.Column("external_event_id", sa.String(length=128), nullable=True))
        batch_op.add_column(sa.Column("source_channel", sa.String(length=128), nullable=True))
        batch_op.add_column(sa.Column("source_type", sa.String(length=64), nullable=True, server_default="endpoint_sensor"))
        batch_op.add_column(sa.Column("source_record_id", sa.String(length=128), nullable=True))
        batch_op.add_column(sa.Column("dedup_hash", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("normalized_event_type", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("event_category", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("source_hostname", sa.String(length=255), nullable=True))
        batch_op.add_column(sa.Column("metadata_json", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("processing_status", sa.String(length=32), nullable=True, server_default="ingested"))
        batch_op.add_column(sa.Column("redacted_fields_json", sa.Text(), nullable=True))
        batch_op.create_index("ix_security_events_external_event_id", ["external_event_id"], unique=False)
        batch_op.create_index("ix_security_events_source_channel", ["source_channel"], unique=False)
        batch_op.create_index("ix_security_events_source_type", ["source_type"], unique=False)
        batch_op.create_index("ix_security_events_dedup_hash", ["dedup_hash"], unique=False)
        batch_op.create_index("ix_security_events_normalized_event_type", ["normalized_event_type"], unique=False)
        batch_op.create_index("ix_security_events_event_category", ["event_category"], unique=False)
        batch_op.create_index("ix_security_events_processing_status", ["processing_status"], unique=False)
        batch_op.create_index("idx_events_org_demo_dedup", ["organization_id", "is_demo", "dedup_hash"], unique=False)
        batch_op.create_index("idx_events_org_demo_cat_time", ["organization_id", "is_demo", "event_category", "timestamp"], unique=False)

    op.create_table(
        "outbox_jobs",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("job_type", sa.String(length=64), nullable=False),
        sa.Column("dedup_key", sa.String(length=128), nullable=True),
        sa.Column("payload_json", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="PENDING"),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("max_attempts", sa.Integer(), nullable=False, server_default="5"),
        sa.Column("next_retry_at", sa.DateTime(), nullable=False),
        sa.Column("claimed_by", sa.String(length=128), nullable=True),
        sa.Column("claimed_at", sa.DateTime(), nullable=True),
        sa.Column("completed_at", sa.DateTime(), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_outbox_jobs_organization_id", "outbox_jobs", ["organization_id"], unique=False)
    op.create_index("ix_outbox_jobs_is_demo", "outbox_jobs", ["is_demo"], unique=False)
    op.create_index("ix_outbox_jobs_job_type", "outbox_jobs", ["job_type"], unique=False)
    op.create_index("ix_outbox_jobs_dedup_key", "outbox_jobs", ["dedup_key"], unique=False)
    op.create_index("ix_outbox_jobs_status", "outbox_jobs", ["status"], unique=False)
    op.create_index("ix_outbox_jobs_next_retry_at", "outbox_jobs", ["next_retry_at"], unique=False)
    op.create_index("ix_outbox_jobs_created_at", "outbox_jobs", ["created_at"], unique=False)
    op.create_index("idx_outbox_status_retry", "outbox_jobs", ["status", "next_retry_at"], unique=False)
    op.create_index("idx_outbox_org_dedup", "outbox_jobs", ["organization_id", "is_demo", "dedup_key"], unique=False)

    if dialect == "sqlite":
        op.execute(sa.text("""
            CREATE VIRTUAL TABLE IF NOT EXISTS security_events_fts USING fts5(
                event_id UNINDEXED,
                title,
                description,
                event_type,
                normalized_event_type,
                source_channel,
                source_ip,
                destination_ip,
                content='security_events',
                content_rowid='rowid'
            )
        """))
        op.execute(sa.text("""
            CREATE TRIGGER IF NOT EXISTS security_events_ai AFTER INSERT ON security_events BEGIN
                INSERT INTO security_events_fts(rowid, event_id, title, description, event_type, normalized_event_type, source_channel, source_ip, destination_ip)
                VALUES (new.rowid, new.id, new.title, new.description, new.event_type, coalesce(new.normalized_event_type, ''), coalesce(new.source_channel, ''), coalesce(new.source_ip, ''), coalesce(new.destination_ip, ''));
            END;
        """))
        op.execute(sa.text("""
            CREATE TRIGGER IF NOT EXISTS security_events_ad AFTER DELETE ON security_events BEGIN
                INSERT INTO security_events_fts(security_events_fts, rowid, event_id, title, description, event_type, normalized_event_type, source_channel, source_ip, destination_ip)
                VALUES ('delete', old.rowid, old.id, old.title, old.description, old.event_type, coalesce(old.normalized_event_type, ''), coalesce(old.source_channel, ''), coalesce(old.source_ip, ''), coalesce(old.destination_ip, ''));
            END;
        """))
        op.execute(sa.text("""
            CREATE TRIGGER IF NOT EXISTS security_events_au AFTER UPDATE ON security_events BEGIN
                INSERT INTO security_events_fts(security_events_fts, rowid, event_id, title, description, event_type, normalized_event_type, source_channel, source_ip, destination_ip)
                VALUES ('delete', old.rowid, old.id, old.title, old.description, old.event_type, coalesce(old.normalized_event_type, ''), coalesce(old.source_channel, ''), coalesce(old.source_ip, ''), coalesce(old.destination_ip, ''));
                INSERT INTO security_events_fts(rowid, event_id, title, description, event_type, normalized_event_type, source_channel, source_ip, destination_ip)
                VALUES (new.rowid, new.id, new.title, new.description, new.event_type, coalesce(new.normalized_event_type, ''), coalesce(new.source_channel, ''), coalesce(new.source_ip, ''), coalesce(new.destination_ip, ''));
            END;
        """))
        op.execute(sa.text("""
            INSERT INTO security_events_fts(rowid, event_id, title, description, event_type, normalized_event_type, source_channel, source_ip, destination_ip)
            SELECT rowid, id, title, description, event_type, coalesce(normalized_event_type, ''), coalesce(source_channel, ''), coalesce(source_ip, ''), coalesce(destination_ip, '')
            FROM security_events;
        """))
    elif dialect == "postgresql":
        op.execute(sa.text("""
            CREATE INDEX IF NOT EXISTS idx_security_events_pg_fts ON security_events
            USING GIN (to_tsvector('english',
                coalesce(title, '') || ' ' ||
                coalesce(description, '') || ' ' ||
                coalesce(event_type, '') || ' ' ||
                coalesce(normalized_event_type, '') || ' ' ||
                coalesce(source_channel, '')
            ));
        """))


def downgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name

    if dialect == "sqlite":
        op.execute(sa.text("DROP TRIGGER IF EXISTS security_events_au"))
        op.execute(sa.text("DROP TRIGGER IF EXISTS security_events_ad"))
        op.execute(sa.text("DROP TRIGGER IF EXISTS security_events_ai"))
        op.execute(sa.text("DROP TABLE IF EXISTS security_events_fts"))
    elif dialect == "postgresql":
        op.execute(sa.text("DROP INDEX IF EXISTS idx_security_events_pg_fts"))

    op.drop_table("outbox_jobs")

    with op.batch_alter_table("security_events", schema=None) as batch_op:
        batch_op.drop_index("idx_events_org_demo_cat_time")
        batch_op.drop_index("idx_events_org_demo_dedup")
        batch_op.drop_index("ix_security_events_processing_status")
        batch_op.drop_index("ix_security_events_event_category")
        batch_op.drop_index("ix_security_events_normalized_event_type")
        batch_op.drop_index("ix_security_events_dedup_hash")
        batch_op.drop_index("ix_security_events_source_type")
        batch_op.drop_index("ix_security_events_source_channel")
        batch_op.drop_index("ix_security_events_external_event_id")
        batch_op.drop_column("redacted_fields_json")
        batch_op.drop_column("processing_status")
        batch_op.drop_column("metadata_json")
        batch_op.drop_column("source_hostname")
        batch_op.drop_column("event_category")
        batch_op.drop_column("normalized_event_type")
        batch_op.drop_column("dedup_hash")
        batch_op.drop_column("source_record_id")
        batch_op.drop_column("source_type")
        batch_op.drop_column("source_channel")
        batch_op.drop_column("external_event_id")
