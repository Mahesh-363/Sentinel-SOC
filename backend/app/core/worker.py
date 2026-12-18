"""Lightweight Redis-backed transactional outbox worker for Sentinel SOC."""
import json
import logging
import os
import signal
import time
from datetime import datetime, timedelta
from typing import Any, Dict, Optional

from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.config import settings
from backend.app.core.rls_context import clear_rls_context, init_app_rls_context, is_rls_enforced, set_rls_context
from backend.app.database import SessionLocal, get_worker_session_factory
from backend.app.models.events import SecurityEvent
from backend.app.models.outbox import OutboxJob

logger = logging.getLogger("sentinel.worker")

QUEUE_KEY = "sentinel:outbox:jobs"


def _get_redis_client(redis_url: Optional[str] = None):
    import redis
    url = redis_url or settings.REDIS_URL
    try:
        client = redis.Redis.from_url(url, socket_connect_timeout=1, socket_timeout=2)
        client.ping()
        return client, None
    except redis.RedisError as exc:
        err = f"{type(exc).__name__}: {exc}"
        logger.warning("Redis unavailable (%s): %s", url, err)
        return None, err
    except ValueError as exc:
        err = f"{type(exc).__name__}: {exc}"
        logger.error("Invalid REDIS_URL configuration: %s", err)
        return None, err


def enqueue_outbox_job(
    db: Session,
    *,
    organization_id: str,
    is_demo: bool,
    job_type: str,
    payload: Dict[str, Any],
    dedup_key: Optional[str] = None,
    max_attempts: int = 5,
) -> OutboxJob:
    """Persist an outbox job inside the caller's DB transaction."""
    if dedup_key:
        existing = (
            db.query(OutboxJob)
            .filter(
                OutboxJob.organization_id == organization_id,
                OutboxJob.is_demo == is_demo,
                OutboxJob.dedup_key == dedup_key,
                OutboxJob.status.in_(["PENDING", "CLAIMED", "RETRY"]),
            )
            .first()
        )
        if existing:
            return existing

    now = datetime.utcnow()
    job = OutboxJob(
        organization_id=organization_id,
        is_demo=is_demo,
        job_type=job_type,
        dedup_key=dedup_key,
        payload_json=json.dumps(payload, default=str),
        status="PENDING",
        attempts=0,
        max_attempts=max_attempts,
        next_retry_at=now,
        created_at=now,
        updated_at=now,
    )
    db.add(job)
    db.flush()
    return job


def publish_outbox_hint(job_id: str, queue_key: str = QUEUE_KEY, redis_url: Optional[str] = None) -> bool:
    """Push job ID to Redis list after DB commit; DB outbox remains authoritative."""
    client, _err = _get_redis_client(redis_url=redis_url)
    if not client:
        return False
    try:
        client.lpush(queue_key, job_id)
        return True
    except Exception as exc:
        logger.warning("Failed to LPUSH job %s to Redis queue %s: %s", job_id, queue_key, exc)
        return False


def _execute_job_payload(db: Session, job: OutboxJob) -> None:
    payload = json.loads(job.payload_json or "{}")
    if job.job_type == "process_security_event":
        event_id = payload.get("event_id")
        if not event_id:
            return
        event = (
            db.query(SecurityEvent)
            .filter(
                SecurityEvent.id == event_id,
                SecurityEvent.organization_id == job.organization_id,
                SecurityEvent.is_demo == job.is_demo,
            )
            .first()
        )
        if not event:
            return
        # Idempotency check
        if event.processing_status == "processed":
            return
        from backend.app.core.detection_engine import run_detection_pipeline_for_event
        run_detection_pipeline_for_event(db=db, event=event)
        event.processing_status = "processed"
    elif job.job_type == "send_email_notification":
        from backend.app.core.notification_service import deliver_email_outbox_job
        deliver_email_outbox_job(db=db, job=job, payload=payload)
    else:
        raise ValueError(f"Unsupported outbox job_type: {job.job_type}")


def _execute_claimed_job(db: Session, job: OutboxJob) -> str:
    job_id = job.id
    job_org_id = job.organization_id
    try:
        _execute_job_payload(db, job)
        done_at = datetime.utcnow()
        job.status = "COMPLETED"
        job.completed_at = done_at
        job.updated_at = done_at
        job.last_error = None
        db.commit()
        return "COMPLETED"
    except Exception as exc:
        bind = db.get_bind()
        if bind is not None and bind.dialect.name == "postgresql":
            db.rollback()
            set_rls_context(db, org_id=job_org_id, apply_now=True)
        err_msg = str(exc)[:1000]
        fail_at = datetime.utcnow()
        locked_job = db.query(OutboxJob).filter(OutboxJob.id == job_id).first() or job
        locked_job.last_error = err_msg
        locked_job.updated_at = fail_at
        if locked_job.attempts >= locked_job.max_attempts:
            locked_job.status = "DEAD_LETTER"
            logger.error("OutboxJob %s moved to DEAD_LETTER after %s attempts: %s", locked_job.id, locked_job.attempts, err_msg)
        else:
            backoff_seconds = min(300, 2 ** locked_job.attempts)
            locked_job.status = "RETRY"
            locked_job.next_retry_at = fail_at + timedelta(seconds=backoff_seconds)
            logger.warning("OutboxJob %s failed (attempt %s/%s), retry in %ss", locked_job.id, locked_job.attempts, locked_job.max_attempts, backoff_seconds)
        db.commit()
        return locked_job.status


def process_outbox_job(db: Session, job_id: str, worker_id: str = "inline") -> str:
    """Claim and execute a single outbox job with bounded exponential backoff & dead-lettering."""
    now = datetime.utcnow()
    job = db.query(OutboxJob).filter(OutboxJob.id == job_id).first()
    if not job:
        return "MISSING"
    if job.status == "COMPLETED":
        return "COMPLETED"
    if job.status == "DEAD_LETTER":
        return "DEAD_LETTER"

    set_rls_context(db, org_id=job.organization_id, apply_now=True)
    job.status = "CLAIMED"
    job.claimed_by = worker_id
    job.claimed_at = now
    job.attempts += 1
    job.updated_at = now
    db.commit()
    return _execute_claimed_job(db, job)


def drain_due_outbox_jobs(
    db: Session,
    *,
    limit: int = 50,
    worker_id: str = "inline",
    claim_db: Optional[Session] = None,
) -> int:
    """Process due PENDING/RETRY outbox jobs deterministically."""
    clamped_limit = max(1, min(limit, 200))
    if is_rls_enforced(db):
        claim_session = claim_db or db
        claimed_rows = claim_session.execute(
            text("SELECT id, organization_id FROM public.worker_claim_outbox_jobs(:lim, :wid)"),
            {"lim": min(clamped_limit, 100), "wid": worker_id},
        ).fetchall()
        claim_session.commit()
        processed = 0
        for jid, org_id in claimed_rows:
            set_rls_context(db, org_id=org_id, apply_now=True)
            job = db.query(OutboxJob).filter(OutboxJob.id == jid).first()
            if job:
                _execute_claimed_job(db, job)
                processed += 1
        return processed

    now = datetime.utcnow()
    due_ids = [
        row[0]
        for row in (
            db.query(OutboxJob.id)
            .filter(
                OutboxJob.status.in_(["PENDING", "RETRY"]),
                OutboxJob.next_retry_at <= now,
            )
            .order_by(OutboxJob.created_at.asc())
            .limit(clamped_limit)
            .all()
        )
    ]
    processed = 0
    for jid in due_ids:
        process_outbox_job(db, jid, worker_id=worker_id)
        processed += 1
    return processed


def get_worker_health(
    db: Session,
    organization_id: Optional[str] = None,
    is_demo: Optional[bool] = None,
    redis_url: Optional[str] = None,
) -> Dict[str, Any]:
    """Return Redis connectivity and outbox queue health counters."""
    q = db.query(OutboxJob)
    if organization_id is not None:
        q = q.filter(OutboxJob.organization_id == organization_id)
    if is_demo is not None:
        q = q.filter(OutboxJob.is_demo == is_demo)

    client, redis_err = _get_redis_client(redis_url=redis_url)
    redis_ok = client is not None
    one_hour_ago = datetime.utcnow() - timedelta(hours=1)
    return {
        "status": "healthy" if redis_ok else "degraded",
        "worker_healthy": redis_ok,
        "redis_connected": redis_ok,
        "redis_error": redis_err,
        "queue_mode": "redis+db_outbox" if redis_ok else "db_outbox_fallback",
        "pending_count": q.filter(OutboxJob.status == "PENDING").count(),
        "retry_count": q.filter(OutboxJob.status == "RETRY").count(),
        "claimed_count": q.filter(OutboxJob.status == "CLAIMED").count(),
        "dead_letter_count": q.filter(OutboxJob.status == "DEAD_LETTER").count(),
        "completed_last_hour": q.filter(OutboxJob.status == "COMPLETED", OutboxJob.completed_at >= one_hour_ago).count(),
    }


class OutboxWorker:
    """Standalone lightweight worker loop with graceful shutdown."""

    def __init__(
        self,
        worker_id: Optional[str] = None,
        poll_interval: float = 1.0,
        queue_key: str = QUEUE_KEY,
        redis_url: Optional[str] = None,
        session_factory=None,
        claim_session_factory=None,
        worker_url: Optional[str] = None,
        register_signals: bool = True,
    ):
        self.worker_id = worker_id or f"worker-{os.getpid()}"
        self.poll_interval = poll_interval
        self.queue_key = queue_key
        self.redis_url = redis_url
        self._worker_engine = None
        if session_factory is not None:
            self.session_factory = session_factory
            self.claim_session_factory = claim_session_factory or session_factory
        else:
            eng, claim_factory, exec_factory = get_worker_session_factory(worker_url=worker_url)
            self._worker_engine = eng
            self.claim_session_factory = claim_session_factory or claim_factory
            self.session_factory = exec_factory
        self.register_signals = register_signals
        self._stop = False

    def stop(self, *_args):
        self._stop = True

    def run_once(self) -> int:
        """Pop one job from Redis (if available) and drain due DB outbox jobs."""
        client, _err = _get_redis_client(redis_url=self.redis_url)
        job_id = None
        if client:
            try:
                popped = client.brpop(self.queue_key, timeout=max(1, int(self.poll_interval)))
                if popped and len(popped) == 2:
                    job_id = popped[1].decode("utf-8") if isinstance(popped[1], bytes) else str(popped[1])
            except Exception as exc:
                logger.warning("Redis BRPOP error on %s: %s", self.queue_key, exc)
                job_id = None

        processed = 0
        db = self.session_factory()
        claim_db = (
            self.claim_session_factory()
            if self.claim_session_factory is not None and self.claim_session_factory is not self.session_factory
            else None
        )
        init_app_rls_context(db)
        try:
            if job_id and not is_rls_enforced(db):
                res = process_outbox_job(db, job_id, worker_id=self.worker_id)
                if res != "MISSING":
                    processed += 1
            processed += drain_due_outbox_jobs(db, limit=25, worker_id=self.worker_id, claim_db=claim_db)
        finally:
            if claim_db is not None:
                claim_db.close()
            clear_rls_context(db)
            db.close()
        return processed

    def run_forever(self):
        if self.register_signals:
            signal.signal(signal.SIGINT, self.stop)
            signal.signal(signal.SIGTERM, self.stop)
        logger.info("Starting OutboxWorker %s", self.worker_id)
        while not self._stop:
            client, _err = _get_redis_client(redis_url=self.redis_url)
            self.run_once()
            if not client and not self._stop:
                time.sleep(self.poll_interval)
        logger.info("OutboxWorker %s stopped gracefully", self.worker_id)


if __name__ == "__main__":
    OutboxWorker().run_forever()
