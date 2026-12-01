"""Automated M08 security event retention with batched deletion and evidence preservation."""
from datetime import datetime, timedelta
from typing import Any, Dict, Optional
from sqlalchemy.orm import Session

from backend.app.config import settings
from backend.app.models.auth import AuditLog
from backend.app.models.events import SecurityEvent
from backend.app.models.incidents import IncidentEvent


def run_event_retention(
    db: Session,
    *,
    organization_id: str,
    is_demo: bool,
    retention_days: Optional[int] = None,
    batch_size: int = 500,
    dry_run: bool = False,
    actor_user_id: Optional[str] = None,
    actor_email: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Prune expired SecurityEvent records in bounded batches while strictly preserving
    any event linked to an Incident via IncidentEvent.
    """
    days = max(1, retention_days if retention_days is not None else settings.DEFAULT_EVENT_RETENTION_DAYS)
    cutoff = datetime.utcnow() - timedelta(days=days)
    bounded_batch = max(1, min(batch_size, 2000))

    preserved_subq = db.query(IncidentEvent.security_event_id).filter(
        IncidentEvent.security_event_id.isnot(None)
    )

    candidate_q = db.query(SecurityEvent.id).filter(
        SecurityEvent.organization_id == organization_id,
        SecurityEvent.is_demo == is_demo,
        SecurityEvent.timestamp < cutoff,
        ~SecurityEvent.id.in_(preserved_subq),
    )

    total_eligible = candidate_q.count()
    preserved_count = (
        db.query(SecurityEvent.id)
        .filter(
            SecurityEvent.organization_id == organization_id,
            SecurityEvent.is_demo == is_demo,
            SecurityEvent.timestamp < cutoff,
            SecurityEvent.id.in_(preserved_subq),
        )
        .count()
    )

    deleted_count = 0
    if not dry_run and total_eligible > 0:
        while True:
            batch_ids = [r[0] for r in candidate_q.limit(bounded_batch).all()]
            if not batch_ids:
                break
            deleted = (
                db.query(SecurityEvent)
                .filter(
                    SecurityEvent.organization_id == organization_id,
                    SecurityEvent.is_demo == is_demo,
                    SecurityEvent.id.in_(batch_ids),
                )
                .delete(synchronize_session=False)
            )
            deleted_count += deleted
            db.commit()

        db.add(
            AuditLog(
                organization_id=organization_id,
                user_id=actor_user_id,
                user_email=actor_email,
                action="EVENT_RETENTION_EXECUTED",
                target_type="SecurityEvent",
                details=f"Purged {deleted_count} security events older than {days}d (preserved {preserved_count} incident-linked events, is_demo={is_demo}).",
            )
        )
        db.commit()

    return {
        "retention_days": days,
        "cutoff_utc": cutoff.isoformat(),
        "dry_run": dry_run,
        "eligible_count": total_eligible,
        "deleted_count": deleted_count,
        "preserved_incident_events": preserved_count,
    }
