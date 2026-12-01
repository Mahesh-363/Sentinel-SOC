import threading
import time
import uuid
from datetime import datetime

import redis
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.config import settings
from backend.app.core.worker import (
    OutboxWorker,
    enqueue_outbox_job,
    get_worker_health,
    process_outbox_job,
    publish_outbox_hint,
)
from backend.app.database import Base
from backend.app.models.auth import Organization
from backend.app.models.events import SecurityEvent
from backend.app.models.outbox import OutboxJob


def _isolated_session_factory():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    return sessionmaker(autocommit=False, autoflush=False, bind=engine)


def test_redis_worker_live_queue_idempotency_restart_and_health():
    r = redis.Redis.from_url(settings.REDIS_URL, socket_connect_timeout=1, socket_timeout=2)
    assert r.ping() is True

    test_queue = f"sentinel:test:outbox:{uuid.uuid4().hex[:8]}"
    SessionFactory = _isolated_session_factory()
    db = SessionFactory()
    try:
        org = Organization(name="RedisWorkerOrg", slug=f"rw-{uuid.uuid4().hex[:6]}")
        db.add(org)
        db.flush()

        ev = SecurityEvent(
            organization_id=org.id,
            event_type="auth_failure",
            severity="Medium",
            title="Redis Worker Test Event",
            description="Testing live Redis LPUSH/BRPOP",
            source_ip="198.51.100.42",
            is_demo=False,
            processing_status="queued",
            timestamp=datetime.utcnow(),
        )
        db.add(ev)
        db.flush()

        job = enqueue_outbox_job(
            db,
            organization_id=org.id,
            is_demo=False,
            job_type="process_security_event",
            payload={"event_id": ev.id},
            dedup_key=f"rw:{ev.id}",
        )
        db.commit()

        # Health must report healthy when Redis is reachable
        health_ok = get_worker_health(db, organization_id=org.id, is_demo=False)
        assert health_ok["redis_connected"] is True
        assert health_ok["worker_healthy"] is True
        assert health_ok["status"] == "healthy"
        assert health_ok["pending_count"] == 1

        # Health must report degraded / unhealthy when Redis is unreachable
        health_bad = get_worker_health(
            db,
            organization_id=org.id,
            is_demo=False,
            redis_url="redis://127.0.0.1:6399/0",
        )
        assert health_bad["redis_connected"] is False
        assert health_bad["worker_healthy"] is False
        assert health_bad["status"] == "degraded"
        assert health_bad["redis_error"] is not None

        # Push hint to Redis & simulate duplicate delivery
        assert publish_outbox_hint(job.id, queue_key=test_queue) is True
        assert publish_outbox_hint(job.id, queue_key=test_queue) is True
        assert r.llen(test_queue) == 2

        # Run worker in background thread, process queued job, then graceful shutdown
        worker = OutboxWorker(
            worker_id="redis-test-w1",
            poll_interval=1.0,
            queue_key=test_queue,
            session_factory=SessionFactory,
            register_signals=False,
        )
        t = threading.Thread(target=worker.run_forever, daemon=True)
        t.start()
        deadline = time.time() + 5.0
        while time.time() < deadline:
            db.expire_all()
            j_cur = db.query(OutboxJob).filter(OutboxJob.id == job.id).first()
            if j_cur and j_cur.status == "COMPLETED":
                break
            time.sleep(0.1)
        worker.stop()
        t.join(timeout=3.0)
        assert not t.is_alive()

        db.expire_all()
        j_done = db.query(OutboxJob).filter(OutboxJob.id == job.id).first()
        ev_done = db.query(SecurityEvent).filter(SecurityEvent.id == ev.id).first()
        assert j_done.status == "COMPLETED"
        assert ev_done.processing_status == "processed"

        # Restart recovery: enqueue another job while worker is stopped, then start worker-2
        ev2 = SecurityEvent(
            organization_id=org.id,
            event_type="auth_failure",
            severity="Medium",
            title="Queued While Stopped",
            description="Recovery after restart",
            source_ip="198.51.100.43",
            is_demo=False,
            processing_status="queued",
            timestamp=datetime.utcnow(),
        )
        db.add(ev2)
        db.flush()
        job2 = enqueue_outbox_job(
            db,
            organization_id=org.id,
            is_demo=False,
            job_type="process_security_event",
            payload={"event_id": ev2.id},
            dedup_key=f"rw:{ev2.id}",
        )
        db.commit()
        publish_outbox_hint(job2.id, queue_key=test_queue)

        worker2 = OutboxWorker(
            worker_id="redis-test-w2",
            poll_interval=1.0,
            queue_key=test_queue,
            session_factory=SessionFactory,
            register_signals=False,
        )
        assert worker2.run_once() >= 1
        db.expire_all()
        assert db.query(OutboxJob).filter(OutboxJob.id == job2.id).first().status == "COMPLETED"

        # Retry/backoff/dead-letter check
        bad = enqueue_outbox_job(
            db,
            organization_id=org.id,
            is_demo=False,
            job_type="invalid_job_type",
            payload={},
            max_attempts=2,
        )
        db.commit()
        assert process_outbox_job(db, bad.id, worker_id="redis-test-w2") == "RETRY"
        assert process_outbox_job(db, bad.id, worker_id="redis-test-w2") == "DEAD_LETTER"
    finally:
        r.delete(test_queue)
        db.close()
