"""Phase 3H (3F-SEC-04): Dedicated sentinel_worker database identity & least-privilege tests."""
import os
import shutil
import socket
import subprocess
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import sessionmaker

from backend.app.config import Settings, settings
from backend.app.core.rls_context import clear_rls_context, init_app_rls_context, set_rls_context
from backend.app.core.rls_sql import APP_HELPER_FUNCTION_NAMES, WORKER_HELPER_FUNCTION_NAMES, apply_rls_architecture
from backend.app.core.worker import OutboxWorker, enqueue_outbox_job
from backend.app.database import get_worker_claim_engine
from backend.app.models.auth import Organization
from backend.app.models.events import SecurityEvent
from backend.app.models.outbox import OutboxJob

REPO_ROOT = Path(__file__).resolve().parents[2]


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_phase3h_api_does_not_require_worker_url_and_worker_fails_closed():
    """API Settings must not require WORKER_DATABASE_URL, while OutboxWorker must fail closed when unset."""
    s = Settings(
        ENVIRONMENT="production",
        SECRET_KEY="phase3h_test_secret_key_min_32_bytes_long_123456",
        INITIAL_ADMIN_PASSWORD="Phase3H_Admin_Pw_16plus!",
        DATABASE_URL="postgresql://sentinel_runtime:pw@localhost:5432/sentinel",
    )
    assert s.WORKER_DATABASE_URL is None

    orig_env = settings.ENVIRONMENT
    orig_rls = settings.RLS_ENFORCEMENT_ENABLED
    orig_worker_url = settings.WORKER_DATABASE_URL
    orig_env_var = os.environ.pop("WORKER_DATABASE_URL", None)
    try:
        settings.ENVIRONMENT = "production"
        settings.RLS_ENFORCEMENT_ENABLED = True
        settings.WORKER_DATABASE_URL = None

        with pytest.raises(RuntimeError, match="WORKER_DATABASE_URL is not configured"):
            get_worker_claim_engine()

        with pytest.raises(RuntimeError, match="WORKER_DATABASE_URL is not configured"):
            OutboxWorker(register_signals=False)
    finally:
        settings.ENVIRONMENT = orig_env
        settings.RLS_ENFORCEMENT_ENABLED = orig_rls
        settings.WORKER_DATABASE_URL = orig_worker_url
        if orig_env_var is not None:
            os.environ["WORKER_DATABASE_URL"] = orig_env_var


@pytest.mark.skipif(not shutil.which("docker"), reason="Docker unavailable for PostgreSQL 17 worker identity suite")
def test_phase3h_pg17_sentinel_worker_identity_isolation_and_recovery():
    """Verify sentinel_worker least-privilege, exclusive claim permission, concurrency, RLS, and failure recovery."""
    port = _find_free_port()
    container_name = f"sentinel_pg17_3h_worker_{port}"
    pg_user = "postgres"
    pg_pass = "pg17_3h_admin_pw!"
    rt_pass = "pg17_3h_rt_pw!"
    mig_pass = "pg17_3h_mig_pw!"
    wrk_pass = "pg17_3h_wrk_pw!"
    pg_db = "sentinel_3h_worker"

    subprocess.run(
        [
            "docker", "run", "-d", "--rm",
            "--name", container_name,
            "-e", f"POSTGRES_USER={pg_user}",
            "-e", f"POSTGRES_PASSWORD={pg_pass}",
            "-e", f"POSTGRES_DB={pg_db}",
            "-p", f"127.0.0.1:{port}:5432",
            "postgres:17-alpine",
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    admin_engine = None
    migrator_engine = None
    runtime_engine = None
    worker_engine = None
    orig_rls_flag = settings.RLS_ENFORCEMENT_ENABLED
    orig_mig_url = settings.MIGRATION_DATABASE_URL
    try:
        admin_url = f"postgresql+psycopg2://{pg_user}:{pg_pass}@127.0.0.1:{port}/{pg_db}"
        migrator_url = f"postgresql+psycopg2://sentinel_migrator:{mig_pass}@127.0.0.1:{port}/{pg_db}"
        raw_migrator_url = f"postgresql://sentinel_migrator:{mig_pass}@127.0.0.1:{port}/{pg_db}"
        runtime_url = f"postgresql+psycopg2://sentinel_runtime:{rt_pass}@127.0.0.1:{port}/{pg_db}"
        worker_url = f"postgresql://sentinel_worker:{wrk_pass}@127.0.0.1:{port}/{pg_db}"

        admin_engine = create_engine(
            admin_url,
            pool_pre_ping=True,
            pool_size=2,
            max_overflow=0,
            connect_args={"connect_timeout": 3},
        )
        for _ in range(60):
            ready = subprocess.run(
                ["docker", "exec", container_name, "pg_isready", "-h", "127.0.0.1", "-p", "5432", "-U", pg_user, "-d", pg_db],
                capture_output=True,
                text=True,
            )
            if ready.returncode == 0:
                try:
                    with admin_engine.connect() as conn:
                        conn.exec_driver_sql("SELECT 1;")
                    break
                except Exception:
                    pass
            time.sleep(0.5)
        else:
            pytest.fail("Disposable postgres:17-alpine container did not become ready in time")

        with admin_engine.begin() as conn:
            conn.execute(text(f"""
                DO $$
                BEGIN
                  CREATE ROLE sentinel_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
                  CREATE ROLE sentinel_runtime LOGIN PASSWORD '{rt_pass}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
                  CREATE ROLE sentinel_migrator LOGIN PASSWORD '{mig_pass}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
                  CREATE ROLE sentinel_worker LOGIN PASSWORD '{wrk_pass}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
                  CREATE ROLE sentinel_backup_ro NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS;

                  REVOKE CREATE, USAGE ON SCHEMA public FROM PUBLIC;
                  GRANT USAGE ON SCHEMA public TO sentinel_runtime, sentinel_app, sentinel_worker, sentinel_backup_ro;
                  GRANT USAGE, CREATE ON SCHEMA public TO sentinel_migrator;

                  GRANT sentinel_app TO sentinel_runtime WITH INHERIT FALSE, SET TRUE;
                  GRANT sentinel_app TO sentinel_migrator WITH INHERIT FALSE, SET TRUE;
                  GRANT sentinel_app TO sentinel_worker WITH INHERIT FALSE, SET TRUE;
                END $$;
            """))

        alembic_exe = REPO_ROOT / ".venv" / "Scripts" / "alembic.exe"
        subprocess.run(
            [str(alembic_exe), "upgrade", "head"],
            cwd=str(REPO_ROOT),
            env={**os.environ, "MIGRATION_DATABASE_URL": raw_migrator_url, "DATABASE_URL": raw_migrator_url},
            check=True,
            capture_output=True,
            text=True,
        )

        migrator_engine = create_engine(migrator_url, pool_pre_ping=True, pool_size=2, max_overflow=0)
        apply_rls_architecture(migrator_engine)

        # 1. Verify exclusive function privilege boundaries
        with migrator_engine.connect() as mconn:
            for sig in WORKER_HELPER_FUNCTION_NAMES:
                assert not mconn.execute(text("SELECT has_function_privilege('public', :s, 'EXECUTE')"), {"s": sig}).scalar_one()
                assert not mconn.execute(text("SELECT has_function_privilege('sentinel_app', :s, 'EXECUTE')"), {"s": sig}).scalar_one()
                assert not mconn.execute(text("SELECT has_function_privilege('sentinel_runtime', :s, 'EXECUTE')"), {"s": sig}).scalar_one()
                assert not mconn.execute(text("SELECT has_function_privilege('sentinel_backup_ro', :s, 'EXECUTE')"), {"s": sig}).scalar_one()
                assert mconn.execute(text("SELECT has_function_privilege('sentinel_worker', :s, 'EXECUTE')"), {"s": sig}).scalar_one()

            for sig in APP_HELPER_FUNCTION_NAMES:
                assert not mconn.execute(text("SELECT has_function_privilege('sentinel_worker', :s, 'EXECUTE')"), {"s": sig}).scalar_one()

            direct_grants = mconn.execute(
                text("SELECT count(*) FROM information_schema.role_table_grants WHERE grantee = 'sentinel_worker' AND table_schema = 'public'")
            ).scalar_one()
            assert direct_grants == 0

        # 2. Verify sentinel_runtime & sentinel_app are denied worker_claim_outbox_jobs
        runtime_engine = create_engine(runtime_url, pool_pre_ping=True, pool_size=2, max_overflow=0)
        with runtime_engine.connect() as rconn:
            with pytest.raises(ProgrammingError):
                rconn.execute(text("SELECT * FROM public.worker_claim_outbox_jobs(1, 'evil-rt')"))
            rconn.rollback()

            t = rconn.begin()
            rconn.execute(text("SET LOCAL ROLE sentinel_app"))
            with pytest.raises(ProgrammingError):
                rconn.execute(text("SELECT * FROM public.worker_claim_outbox_jobs(1, 'evil-app')"))
            t.rollback()

        # 3. Verify sentinel_worker cannot read tables directly without SET LOCAL ROLE sentinel_app
        worker_engine = create_engine(worker_url.replace("postgresql://", "postgresql+psycopg2://", 1), pool_pre_ping=True, pool_size=2, max_overflow=0)
        with worker_engine.connect() as wconn:
            with pytest.raises(ProgrammingError):
                wconn.execute(text("SELECT count(*) FROM public.outbox_jobs"))
            wconn.rollback()

        # 4. Seed two isolated orgs + 4 events/jobs + 1 failing job
        settings.RLS_ENFORCEMENT_ENABLED = True
        MigratorSession = sessionmaker(autocommit=False, autoflush=False, bind=migrator_engine)
        org_a = str(uuid.uuid4())
        org_b = str(uuid.uuid4())
        ev_ids_a = []
        ev_ids_b = []
        fail_job_id = None

        with MigratorSession() as ms:
            ms.add(Organization(id=org_a, name="Worker Org A", slug="worker-org-a", is_active=True))
            ms.add(Organization(id=org_b, name="Worker Org B", slug="worker-org-b", is_active=True))
            ms.flush()
            for idx in range(2):
                ea = SecurityEvent(organization_id=org_a, event_type="malware", severity="High", title=f"EvA-{idx}", description="A")
                eb = SecurityEvent(organization_id=org_b, event_type="malware", severity="High", title=f"EvB-{idx}", description="B")
                ms.add_all([ea, eb])
                ms.flush()
                ev_ids_a.append(ea.id)
                ev_ids_b.append(eb.id)
                enqueue_outbox_job(ms, organization_id=org_a, is_demo=False, job_type="process_security_event", payload={"event_id": ea.id})
                enqueue_outbox_job(ms, organization_id=org_b, is_demo=False, job_type="process_security_event", payload={"event_id": eb.id})

            bad_job = OutboxJob(
                organization_id=org_a,
                is_demo=False,
                job_type="unsupported_test_type",
                payload_json="{}",
                status="PENDING",
                attempts=0,
                max_attempts=2,
                next_retry_at=datetime.utcnow() - timedelta(seconds=1),
                created_at=datetime.utcnow(),
                updated_at=datetime.utcnow(),
            )
            ms.add(bad_job)
            ms.flush()
            fail_job_id = bad_job.id
            ms.commit()

        # 5. Concurrent 2-worker execution using WORKER_DATABASE_URL (isolated queue key)
        test_q = f"sentinel:3h_q_{uuid.uuid4().hex[:8]}"

        def _run_worker(wid: str) -> int:
            w = OutboxWorker(worker_id=wid, queue_key=test_q, worker_url=worker_url, register_signals=False)
            try:
                return w.run_once()
            finally:
                if w._worker_engine is not None:
                    w._worker_engine.dispose()

        with ThreadPoolExecutor(max_workers=2) as pool:
            counts = list(pool.map(_run_worker, ["w-3h-1", "w-3h-2"]))
        assert sum(counts) == 5

        # 6. Verify tenant-isolated processing and failure -> RETRY recovery
        with MigratorSession() as ms:
            for eid in ev_ids_a + ev_ids_b:
                ev = ms.query(SecurityEvent).filter(SecurityEvent.id == eid).first()
                assert ev is not None and ev.processing_status == "processed"

            fj = ms.query(OutboxJob).filter(OutboxJob.id == fail_job_id).first()
            assert fj is not None
            assert fj.status == "RETRY"
            assert fj.attempts == 1
            assert "Unsupported outbox job_type" in (fj.last_error or "")

            # Force second failure -> DEAD_LETTER
            fj.next_retry_at = datetime.utcnow() - timedelta(seconds=1)
            ms.commit()

        assert _run_worker("w-3h-retry") == 1
        with MigratorSession() as ms:
            fj = ms.query(OutboxJob).filter(OutboxJob.id == fail_job_id).first()
            assert fj is not None
            assert fj.status == "DEAD_LETTER"
            assert fj.attempts == 2

        # 7. Verify Redis BRPOP fast-path under enforced PG 17 RLS does not fail with MISSING
        with MigratorSession() as ms:
            ev_redis = SecurityEvent(
                organization_id=org_a,
                event_type="malware",
                severity="High",
                title="EvRedis-RLS",
                description="Redis hint under RLS",
            )
            ms.add(ev_redis)
            ms.flush()
            redis_job = enqueue_outbox_job(
                ms,
                organization_id=org_a,
                is_demo=False,
                job_type="process_security_event",
                payload={"event_id": ev_redis.id},
            )
            redis_ev_id = ev_redis.id
            redis_job_id = redis_job.id
            ms.commit()

        class _FakeRedis:
            def __init__(self, jid: str):
                self._jid = jid
                self._popped = False

            def brpop(self, _key, timeout=1):
                if not self._popped:
                    self._popped = True
                    return (test_q.encode("utf-8"), self._jid.encode("utf-8"))
                return None

        import backend.app.core.worker as worker_mod
        orig_get_redis = worker_mod._get_redis_client
        worker_mod._get_redis_client = lambda redis_url=None: (_FakeRedis(redis_job_id), None)
        try:
            assert _run_worker("w-3h-redis-rls") == 1
        finally:
            worker_mod._get_redis_client = orig_get_redis

        with MigratorSession() as ms:
            ev_done = ms.query(SecurityEvent).filter(SecurityEvent.id == redis_ev_id).first()
            j_done = ms.query(OutboxJob).filter(OutboxJob.id == redis_job_id).first()
            assert ev_done is not None and ev_done.processing_status == "processed"
            assert j_done is not None and j_done.status == "COMPLETED"
    finally:
        settings.RLS_ENFORCEMENT_ENABLED = orig_rls_flag
        settings.MIGRATION_DATABASE_URL = orig_mig_url
        for eng in (worker_engine, runtime_engine, migrator_engine, admin_engine):
            if eng is not None:
                eng.dispose()
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, text=True)
