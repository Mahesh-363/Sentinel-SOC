import uuid
from datetime import datetime
from sqlalchemy import Column, String, Boolean, DateTime, ForeignKey, Text, Integer, Index
from backend.app.database import Base


def generate_uuid():
    return str(uuid.uuid4())


class OutboxJob(Base):
    """
    Transactional outbox record ensuring durable handoff between database commits
    and the lightweight Redis-backed background worker.
    """
    __tablename__ = "outbox_jobs"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    is_demo = Column(Boolean, default=False, nullable=False, index=True)

    job_type = Column(String(64), nullable=False, index=True)  # process_security_event, send_notification, run_correlation
    dedup_key = Column(String(128), nullable=True, index=True)
    payload_json = Column(Text, nullable=False)

    status = Column(String(32), default="PENDING", nullable=False, index=True)  # PENDING, CLAIMED, COMPLETED, RETRY, DEAD_LETTER
    attempts = Column(Integer, default=0, nullable=False)
    max_attempts = Column(Integer, default=5, nullable=False)
    next_retry_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    claimed_by = Column(String(128), nullable=True)
    claimed_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    last_error = Column(Text, nullable=True)

    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    __table_args__ = (
        Index("idx_outbox_status_retry", "status", "next_retry_at"),
        Index("idx_outbox_org_dedup", "organization_id", "is_demo", "dedup_key"),
    )
