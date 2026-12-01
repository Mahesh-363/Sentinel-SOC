"""Database-independent Event Search Service using SQLite FTS5 or PostgreSQL FTS."""
import re
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional
from sqlalchemy import func, text
from sqlalchemy.orm import Session

from backend.app.models.events import SecurityEvent


def _sanitize_fts5_query(raw_query: str) -> str:
    """Convert user search string into safe FTS5 prefix/token query without syntax errors."""
    tokens = re.findall(r"[A-Za-z0-9_.:/-]+", raw_query or "")
    if not tokens:
        return ""
    return " AND ".join(f'"{tok}"*' for tok in tokens[:8])


class EventSearchService:
    """Shared search & analytics service over SecurityEvent using native DB FTS."""

    @staticmethod
    def search_events(
        db: Session,
        *,
        organization_id: str,
        is_demo: bool,
        q: Optional[str] = None,
        severity: Optional[str] = None,
        event_type: Optional[str] = None,
        event_category: Optional[str] = None,
        source_type: Optional[str] = None,
        source_channel: Optional[str] = None,
        source_ip: Optional[str] = None,
        asset_id: Optional[str] = None,
        is_simulated: Optional[bool] = None,
        hours: int = 48,
        limit: int = 50,
        offset: int = 0,
        sort_order: str = "desc",
    ) -> Dict[str, Any]:
        cutoff = datetime.utcnow() - timedelta(hours=max(1, min(hours, 24 * 365)))
        query = db.query(SecurityEvent).filter(
            SecurityEvent.organization_id == organization_id,
            SecurityEvent.is_demo == is_demo,
            SecurityEvent.timestamp >= cutoff,
        )

        if severity:
            query = query.filter(SecurityEvent.severity == severity)
        if event_type:
            query = query.filter(SecurityEvent.event_type == event_type)
        if event_category:
            query = query.filter(SecurityEvent.event_category == event_category)
        if source_type:
            query = query.filter(SecurityEvent.source_type == source_type)
        if source_channel:
            query = query.filter(SecurityEvent.source_channel == source_channel)
        if source_ip:
            query = query.filter(SecurityEvent.source_ip == source_ip)
        if asset_id:
            query = query.filter(SecurityEvent.asset_id == asset_id)
        if is_simulated is not None:
            query = query.filter(SecurityEvent.is_simulated == is_simulated)

        dialect = db.bind.dialect.name if db.bind else "sqlite"
        cleaned_q = (q or "").strip()
        if cleaned_q:
            if dialect == "sqlite":
                fts_expr = _sanitize_fts5_query(cleaned_q)
                if fts_expr:
                    try:
                        matched_ids = [
                            row[0]
                            for row in db.execute(
                                text("SELECT event_id FROM security_events_fts WHERE security_events_fts MATCH :q LIMIT 2000"),
                                {"q": fts_expr},
                            ).fetchall()
                        ]
                        query = query.filter(SecurityEvent.id.in_(matched_ids)) if matched_ids else query.filter(text("1=0"))
                    except Exception:
                        like_pat = f"%{cleaned_q}%"
                        query = query.filter(
                            (SecurityEvent.title.ilike(like_pat))
                            | (SecurityEvent.description.ilike(like_pat))
                            | (SecurityEvent.source_ip.ilike(like_pat))
                        )
            elif dialect == "postgresql":
                query = query.filter(
                    text(
                        "to_tsvector('english', coalesce(title,'') || ' ' || coalesce(description,'') || ' ' || "
                        "coalesce(event_type,'') || ' ' || coalesce(normalized_event_type,'') || ' ' || "
                        "coalesce(source_channel,'')) @@ plainto_tsquery('english', :q)"
                    ).bindparams(q=cleaned_q)
                )
            else:
                like_pat = f"%{cleaned_q}%"
                query = query.filter(
                    (SecurityEvent.title.ilike(like_pat)) | (SecurityEvent.description.ilike(like_pat))
                )

        total = query.count()
        order_col = SecurityEvent.timestamp.asc() if sort_order == "asc" else SecurityEvent.timestamp.desc()
        bounded_limit = max(1, min(limit, 200))
        bounded_offset = max(0, offset)
        items = query.order_by(order_col, SecurityEvent.id.desc()).offset(bounded_offset).limit(bounded_limit).all()

        return {
            "items": items,
            "total": total,
            "limit": bounded_limit,
            "offset": bounded_offset,
            "has_more": (bounded_offset + len(items)) < total,
        }

    @staticmethod
    def get_summary_metrics(
        db: Session,
        *,
        organization_id: str,
        is_demo: bool,
        hours: int = 48,
    ) -> Dict[str, Any]:
        cutoff = datetime.utcnow() - timedelta(hours=max(1, min(hours, 24 * 365)))
        base = db.query(SecurityEvent).filter(
            SecurityEvent.organization_id == organization_id,
            SecurityEvent.is_demo == is_demo,
            SecurityEvent.timestamp >= cutoff,
        )
        total_events = base.count()

        sev_rows = (
            db.query(SecurityEvent.severity, func.count(SecurityEvent.id))
            .filter(
                SecurityEvent.organization_id == organization_id,
                SecurityEvent.is_demo == is_demo,
                SecurityEvent.timestamp >= cutoff,
            )
            .group_by(SecurityEvent.severity)
            .all()
        )
        src_rows = (
            db.query(func.coalesce(SecurityEvent.source_type, "endpoint_sensor"), func.count(SecurityEvent.id))
            .filter(
                SecurityEvent.organization_id == organization_id,
                SecurityEvent.is_demo == is_demo,
                SecurityEvent.timestamp >= cutoff,
            )
            .group_by(func.coalesce(SecurityEvent.source_type, "endpoint_sensor"))
            .all()
        )

        # Hourly bucketed trend (bounded to DB aggregation)
        dialect = db.bind.dialect.name if db.bind else "sqlite"
        if dialect == "postgresql":
            bucket_expr = func.to_char(func.date_trunc("hour", SecurityEvent.timestamp), "YYYY-MM-DD HH24:00")
        else:
            bucket_expr = func.strftime("%Y-%m-%d %H:00", SecurityEvent.timestamp)

        trend_rows = (
            db.query(bucket_expr.label("bucket"), func.count(SecurityEvent.id))
            .filter(
                SecurityEvent.organization_id == organization_id,
                SecurityEvent.is_demo == is_demo,
                SecurityEvent.timestamp >= cutoff,
            )
            .group_by("bucket")
            .order_by("bucket")
            .limit(72)
            .all()
        )

        return {
            "total_events": total_events,
            "hours": hours,
            "severity_distribution": [{"name": s or "Unknown", "count": c} for s, c in sev_rows],
            "source_distribution": [{"name": s or "endpoint_sensor", "count": c} for s, c in src_rows],
            "volume_trend": [{"bucket": b, "count": c} for b, c in trend_rows if b],
        }
