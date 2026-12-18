"""Phase 3E final database architecture hardening & security boundary verification tests."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
import os
from pathlib import Path
import shutil
import socket
import subprocess
import time
import uuid

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.exc import DataError, OperationalError, ProgrammingError
from sqlalchemy.orm import sessionmaker

from backend.app.config import settings
from backend.app.core.rls_context import (
    apply_rls_on_begin,
    clear_rls_context,
    init_app_rls_context,
)
from backend.app.core.rls_sql import APP_HELPER_FUNCTION_NAMES, HELPER_FUNCTION_NAMES, WORKER_HELPER_FUNCTION_NAMES, apply_rls_architecture
from backend.app.core.worker import OutboxWorker, enqueue_outbox_job
from backend.app.database import get_migration_engine
from backend.app.db.seed import seed_database
from backend.app.models.auth import PasswordResetToken

REPO_ROOT = Path(__file__).resolve().parents[2]


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _cleanup_redis_prefix(prefix: str) -> None:
    try:
        import redis
        r = redis.Redis.from_url(settings.REDIS_URL, socket_connect_timeout=1, socket_timeout=1)
        keys = list(r.scan_iter(f"{prefix}:*"))
        if keys:
            r.delete(*keys)
    except Exception:
        pass


# =============================================================================
# 3E-01: Distributed Atomic Redis Recovery Rate Limiting & Fail-Closed Policy
# =============================================================================
def test_phase3e_distributed_recovery_rate_limiting_and_fail_closed(client: TestClient, db_session, monkeypatch):
    test_prefix = f"sentinel_3e_{uuid.uuid4().hex[:12]}"
    monkeypatch.setattr(settings, "RATE_LIMIT_KEY_PREFIX", test_prefix)
    monkeypatch.setattr(settings, "RECOVERY_RATE_LIMIT_MAX_ATTEMPTS", 3)
    monkeypatch.setattr(settings, "RECOVERY_RATE_LIMIT_IP_MAX_ATTEMPTS", 5)
    monkeypatch.setattr(settings, "RECOVERY_RATE_LIMIT_WINDOW_SECONDS", 60)
    monkeypatch.setattr(settings, "TRUSTED_PROXIES", ["testclient"])

    try:
        # 1-4: Normal, unknown, existing email, identical non-enumerating response
        reg = client.post(
            "/api/v1/auth/register",
            json={
                "email": "phase3e-target@example.com",
                "password": "StrongPassword!123",
                "full_name": "Phase 3E Target",
                "organization_name": "Phase 3E Org",
            },
        )
        assert reg.status_code == 200
        uid = reg.json()["user_id"]

        r_real = client.post(
            "/api/v1/auth/recovery/request",
            json={"email": "phase3e-target@example.com"},
            headers={"X-Forwarded-For": "198.51.100.10"},
        )
        r_unknown = client.post(
            "/api/v1/auth/recovery/request",
            json={"email": "does-not-exist-3e@example.com"},
            headers={"X-Forwarded-For": "198.51.100.11"},
        )
        assert r_real.status_code == 200 and r_unknown.status_code == 200
        assert r_real.json() == r_unknown.json()

        # 14: Raw emails absent from Redis keys
        import redis as _redis_mod
        r_conn = _redis_mod.Redis.from_url(settings.REDIS_URL, socket_connect_timeout=1, socket_timeout=1)
        keys = [k.decode("utf-8", errors="ignore") for k in r_conn.scan_iter(f"{test_prefix}:*")]
        assert len(keys) >= 2
        assert all("phase3e-target@example.com" not in k for k in keys)
        assert all("does-not-exist-3e@example.com" not in k for k in keys)

        # Capture active token
        tok = (
            db_session.query(PasswordResetToken)
            .filter(PasswordResetToken.user_id == uid, PasswordResetToken.used_at.is_(None))
            .first()
        )
        assert tok is not None

        # 6 & 13: Per-email throttling across different IPs + no token invalidation when throttled
        for idx in range(2):
            res = client.post(
                "/api/v1/auth/recovery/request",
                json={"email": "phase3e-target@example.com"},
                headers={"X-Forwarded-For": f"198.51.100.{20 + idx}"},
            )
            assert res.status_code == 200

        db_session.expire_all()
        latest_tok = (
            db_session.query(PasswordResetToken)
            .filter(PasswordResetToken.user_id == uid, PasswordResetToken.used_at.is_(None))
            .first()
        )
        assert latest_tok is not None

        r_throttled = client.post(
            "/api/v1/auth/recovery/request",
            json={"email": "phase3e-target@example.com"},
            headers={"X-Forwarded-For": "198.51.100.29"},
        )
        assert r_throttled.status_code == 429
        assert int(r_throttled.headers["Retry-After"]) >= 1

        db_session.expire_all()
        still_active = db_session.query(PasswordResetToken).filter(PasswordResetToken.id == latest_tok.id).first()
        assert still_active.used_at is None

        # 5: Per-IP throttling across distinct unknown emails
        for idx in range(5):
            assert client.post(
                "/api/v1/auth/recovery/request",
                json={"email": f"ip-probe-{idx}@example.com"},
                headers={"X-Forwarded-For": "198.51.100.88"},
            ).status_code == 200
        ip_blocked = client.post(
            "/api/v1/auth/recovery/request",
            json={"email": "ip-probe-over@example.com"},
            headers={"X-Forwarded-For": "198.51.100.88"},
        )
        assert ip_blocked.status_code == 429
        assert int(ip_blocked.headers["Retry-After"]) >= 1

        # 7: Concurrent requests across multiple simulated workers sharing Redis
        # Attack scenario: 5 workers each receiving 2 concurrent requests (10 total)
        # for the same email from distinct IPs. Shared Redis limit=3 -> strictly 3 allowed, 7 throttled.
        from backend.app.core.auth_service import enforce_recovery_rate_limit
        from backend.app.database import Base

        def _worker_call(worker_idx: int) -> int:
            w_engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
            Base.metadata.create_all(bind=w_engine)
            WSession = sessionmaker(autocommit=False, autoflush=False, bind=w_engine)
            s = WSession()
            try:
                try:
                    enforce_recovery_rate_limit(
                        s,
                        "multiworker@example.com",
                        f"203.0.113.{10 + worker_idx}",
                        key_prefix=f"{test_prefix}:mw",
                    )
                    return 200
                except Exception as exc:
                    return getattr(exc, "status_code", 500)
            finally:
                s.close()
                w_engine.dispose()

        with ThreadPoolExecutor(max_workers=5) as pool:
            mw_results = list(pool.map(_worker_call, range(10)))
        assert mw_results.count(200) == 3, f"Expected strictly 3 allowed across workers, got {mw_results}"
        assert mw_results.count(429) == 7

        # 8: Redis connection refused -> fail-closed 503, no token issued
        orig_redis_url = settings.REDIS_URL
        with monkeypatch.context() as mp:
            mp.setattr(settings, "REDIS_URL", "redis://127.0.0.1:1/0")
            r_refused = client.post(
                "/api/v1/auth/recovery/request",
                json={"email": "phase3e-target@example.com"},
                headers={"X-Forwarded-For": "198.51.100.90"},
            )
            assert r_refused.status_code == 503
            assert "Retry-After" in r_refused.headers

        # 9: Redis timeout -> fail-closed 503
        def _raise_timeout(*_args, **_kwargs):
            raise _redis_mod.exceptions.TimeoutError("Simulated Redis timeout")

        with monkeypatch.context() as mp:
            mp.setattr(_redis_mod.Redis, "from_url", staticmethod(_raise_timeout))
            r_to = client.post(
                "/api/v1/auth/recovery/request",
                json={"email": "phase3e-target@example.com"},
                headers={"X-Forwarded-For": "198.51.100.91"},
            )
            assert r_to.status_code == 503

        # 10: Redis script failure -> fail-closed 503
        class _BrokenScriptRedis:
            def register_script(self, _lua):
                def _boom(*_args, **_kwargs):
                    raise _redis_mod.exceptions.ResponseError("ERR simulated Lua failure")
                return _boom

        with monkeypatch.context() as mp:
            mp.setattr(_redis_mod.Redis, "from_url", staticmethod(lambda *_a, **_kw: _BrokenScriptRedis()))
            r_script_err = client.post(
                "/api/v1/auth/recovery/request",
                json={"email": "phase3e-target@example.com"},
                headers={"X-Forwarded-For": "198.51.100.92"},
            )
            assert r_script_err.status_code == 503

        # Active token still untouched after all Redis outages
        db_session.expire_all()
        still_active_after_outage = (
            db_session.query(PasswordResetToken).filter(PasswordResetToken.id == latest_tok.id).first()
        )
        assert still_active_after_outage.used_at is None

        # 11 & 12: Redis recovery after outage + expired rate-limit window
        monkeypatch.setattr(settings, "REDIS_URL", orig_redis_url)
        monkeypatch.setattr(settings, "RECOVERY_RATE_LIMIT_WINDOW_SECONDS", 1)
        for _ in range(3):
            assert client.post(
                "/api/v1/auth/recovery/request",
                json={"email": "recovered@example.com"},
                headers={"X-Forwarded-For": "198.51.100.95"},
            ).status_code == 200
        assert client.post(
            "/api/v1/auth/recovery/request",
            json={"email": "recovered@example.com"},
            headers={"X-Forwarded-For": "198.51.100.96"},
        ).status_code == 429
        time.sleep(1.15)
        assert client.post(
            "/api/v1/auth/recovery/request",
            json={"email": "recovered@example.com"},
            headers={"X-Forwarded-For": "198.51.100.97"},
        ).status_code == 200
    finally:
        _cleanup_redis_prefix(test_prefix)


# =============================================================================
# 3E-02 & 3E-03: Migration Identity Architecture & SECURITY DEFINER Hardening
# =============================================================================
@pytest.mark.skipif(not shutil.which("docker"), reason="Docker unavailable for PostgreSQL 17 Phase 3E verification")
def test_phase3e_pg17_migration_identity_and_security_definer_hardening(monkeypatch):
    port = _find_free_port()
    container_name = f"sentinel_pg17_phase3e_{port}"
    pg_user = "postgres"
    pg_pass = "test_pg17_3e_pw_111"
    runtime_pass = "runtime_pg17_3e_pw_222"
    migrator_pass = "migrator_pg17_3e_pw_333"
    pg_db = "sentinel_phase3e"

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
    orig_rls_flag = settings.RLS_ENFORCEMENT_ENABLED
    orig_mig_url = settings.MIGRATION_DATABASE_URL

    try:
        worker_pass = "Worker_3E_Pg17_Pw!"
        admin_url = f"postgresql+psycopg2://{pg_user}:{pg_pass}@127.0.0.1:{port}/{pg_db}"
        migrator_url = f"postgresql+psycopg2://sentinel_migrator:{migrator_pass}@127.0.0.1:{port}/{pg_db}"
        raw_migrator_url = f"postgresql://sentinel_migrator:{migrator_pass}@127.0.0.1:{port}/{pg_db}"
        runtime_url = f"postgresql+psycopg2://sentinel_runtime:{runtime_pass}@127.0.0.1:{port}/{pg_db}"
        worker_url = f"postgresql://sentinel_worker:{worker_pass}@127.0.0.1:{port}/{pg_db}"

        admin_engine = create_engine(admin_url, pool_pre_ping=True, pool_size=2, max_overflow=0)
        for _ in range(40):
            try:
                with admin_engine.connect() as conn:
                    conn.exec_driver_sql("SELECT 1;")
                break
            except Exception:
                time.sleep(0.5)
        else:
            pytest.fail("Disposable postgres:17-alpine container did not become ready in time")

        # Provision 4-role architecture (Option 2: sentinel_migrator LOGIN)
        with admin_engine.begin() as conn:
            conn.execute(text(f"""
                DO $$
                BEGIN
                  CREATE ROLE sentinel_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
                  CREATE ROLE sentinel_runtime LOGIN PASSWORD '{runtime_pass}'
                    NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
                  CREATE ROLE sentinel_worker LOGIN PASSWORD '{worker_pass}'
                    NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
                  CREATE ROLE sentinel_migrator LOGIN PASSWORD '{migrator_pass}'
                    NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
                  CREATE ROLE sentinel_backup_ro NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS;

                  REVOKE CREATE, USAGE ON SCHEMA public FROM PUBLIC;
                  GRANT USAGE ON SCHEMA public TO sentinel_runtime;
                  GRANT USAGE ON SCHEMA public TO sentinel_worker;
                  GRANT USAGE ON SCHEMA public TO sentinel_app;
                  GRANT USAGE, CREATE ON SCHEMA public TO sentinel_migrator;
                  GRANT USAGE ON SCHEMA public TO sentinel_backup_ro;

                  GRANT sentinel_app TO sentinel_runtime WITH INHERIT FALSE, SET TRUE;
                  GRANT sentinel_app TO sentinel_worker WITH INHERIT FALSE, SET TRUE;
                  GRANT sentinel_app TO sentinel_migrator WITH INHERIT FALSE, SET TRUE;
                END $$;
            """))

        # 9-10: Run Alembic migrations using MIGRATION_DATABASE_URL (sentinel_migrator, NOT postgres!)
        alembic_exe = REPO_ROOT / ".venv" / "Scripts" / "alembic.exe"
        subprocess.run(
            [str(alembic_exe), "upgrade", "head"],
            cwd=str(REPO_ROOT),
            env={
                **os.environ,
                "MIGRATION_DATABASE_URL": raw_migrator_url,
                "DATABASE_URL": runtime_url,
            },
            check=True,
            capture_output=True,
            text=True,
        )

        # Apply RLS architecture as sentinel_migrator
        migrator_engine = create_engine(migrator_url, pool_pre_ping=True, pool_size=2, max_overflow=0)
        apply_rls_architecture(migrator_engine)

        # Bootstrap seed_database() using MIGRATION_DATABASE_URL (sentinel_migrator)
        monkeypatch.setattr(settings, "MIGRATION_DATABASE_URL", raw_migrator_url)
        monkeypatch.setattr(settings, "RLS_ENFORCEMENT_ENABLED", True)
        seed_database()

        # Verify failed MIGRATION_DATABASE_URL does NOT silently fall back to postgres
        bad_mig_engine = get_migration_engine(f"postgresql://sentinel_migrator:wrong_pw@127.0.0.1:{port}/{pg_db}")
        with pytest.raises(OperationalError):
            with bad_mig_engine.connect() as c:
                c.exec_driver_sql("SELECT 1;")
        bad_mig_engine.dispose()

        # Verify seed_database() refuses to run as runtime when MIGRATION_DATABASE_URL is unset and RLS is enabled
        monkeypatch.setattr(settings, "MIGRATION_DATABASE_URL", None)
        with pytest.raises(RuntimeError, match="MIGRATION_DATABASE_URL"):
            seed_database()

        # Runtime engine (sentinel_runtime) with pooling & after_begin
        runtime_engine = create_engine(runtime_url, pool_pre_ping=True, pool_size=2, max_overflow=0)
        RuntimeSession = sessionmaker(autocommit=False, autoflush=False, bind=runtime_engine)
        event.listen(RuntimeSession, "after_begin", apply_rls_on_begin)

        # 1-8, 11: Runtime identity boundaries
        with runtime_engine.connect() as rconn:
            t = rconn.begin()
            assert rconn.execute(text("SELECT session_user, current_user")).fetchone() == (
                "sentinel_runtime",
                "sentinel_runtime",
            )
            rconn.execute(text("SET LOCAL ROLE sentinel_app"))
            assert rconn.execute(text("SELECT current_user")).scalar_one() == "sentinel_app"

            # RESET ROLE returns to sentinel_runtime, never postgres
            rconn.execute(text("RESET ROLE"))
            assert rconn.execute(text("SELECT current_user")).scalar_one() == "sentinel_runtime"

            # Cannot escalate to postgres or sentinel_migrator
            with pytest.raises(ProgrammingError):
                rconn.execute(text("SET ROLE postgres"))
            t.rollback()

            t2 = rconn.begin()
            with pytest.raises(ProgrammingError):
                rconn.execute(text("SET ROLE sentinel_migrator"))
            t2.rollback()

            # Cannot alter schema / perform DDL as sentinel_runtime or sentinel_app
            t3 = rconn.begin()
            with pytest.raises(ProgrammingError):
                rconn.execute(text("CREATE TABLE public.evil_ddl_test (id int)"))
            t3.rollback()

            # Cannot bypass RLS under sentinel_app (unauthenticated -> 0 rows)
            t4 = rconn.begin()
            rconn.execute(text("SET LOCAL ROLE sentinel_app"))
            assert rconn.execute(text("SELECT COUNT(*) FROM public.organizations")).scalar_one() == 0
            t4.rollback()

        # 12: Verify sentinel_migrator attributes
        with migrator_engine.connect() as mconn:
            attrs = mconn.execute(
                text(
                    "SELECT rolsuper, rolcanlogin, rolcreatedb, rolcreaterole, rolbypassrls "
                    "FROM pg_roles WHERE rolname = 'sentinel_migrator'"
                )
            ).fetchone()
            assert attrs == (False, True, False, False, False)

        # 3E-03: SECURITY DEFINER least-privilege & function hardening
        with migrator_engine.connect() as mconn:
            for sig in HELPER_FUNCTION_NAMES:
                # 1. Runtime (before SET LOCAL ROLE sentinel_app), PUBLIC, and backup_ro have ZERO EXECUTE
                assert not mconn.execute(
                    text("SELECT has_function_privilege('sentinel_runtime', :sig, 'EXECUTE')"),
                    {"sig": sig},
                ).scalar_one(), f"sentinel_runtime should not have EXECUTE on {sig}"
                assert not mconn.execute(
                    text("SELECT has_function_privilege('sentinel_backup_ro', :sig, 'EXECUTE')"),
                    {"sig": sig},
                ).scalar_one(), f"sentinel_backup_ro should not have EXECUTE on {sig}"
                if sig in APP_HELPER_FUNCTION_NAMES:
                    assert mconn.execute(
                        text("SELECT has_function_privilege('sentinel_app', :sig, 'EXECUTE')"),
                        {"sig": sig},
                    ).scalar_one(), f"sentinel_app missing EXECUTE on {sig}"
                elif sig in WORKER_HELPER_FUNCTION_NAMES:
                    assert not mconn.execute(
                        text("SELECT has_function_privilege('sentinel_app', :sig, 'EXECUTE')"),
                        {"sig": sig},
                    ).scalar_one(), f"sentinel_app should not have EXECUTE on {sig}"
                    assert mconn.execute(
                        text("SELECT has_function_privilege('sentinel_worker', :sig, 'EXECUTE')"),
                        {"sig": sig},
                    ).scalar_one(), f"sentinel_worker missing EXECUTE on {sig}"

                # 2. Verify prosecdef=true and fixed search_path
                fn_name = sig.split("(")[0]
                row = mconn.execute(
                    text(
                        "SELECT p.prosecdef, p.proconfig FROM pg_proc p "
                        "JOIN pg_namespace n ON n.oid = p.pronamespace "
                        "WHERE n.nspname = 'public' AND p.proname = :fn"
                    ),
                    {"fn": fn_name},
                ).fetchone()
                assert row is not None and row[0] is True
                assert any("search_path=public, pg_catalog" in c for c in (row[1] or []))

            # 3. Verify auth_lookup_user_for_login output is narrowed (no mfa_secret / backup codes)
            cols = mconn.execute(
                text(
                    "SELECT pg_get_function_result(p.oid) FROM pg_proc p "
                    "JOIN pg_namespace n ON n.oid = p.pronamespace "
                    "WHERE n.nspname = 'public' AND p.proname = 'auth_lookup_user_for_login'"
                )
            ).scalar_one()
            assert "mfa_secret" not in cols
            assert "mfa_backup_codes_hash" not in cols
            assert "mfa_pending_secret" not in cols

            # 4. Verify auth_check_user_exists does not even return hashed_password
            exists_cols = mconn.execute(
                text(
                    "SELECT pg_get_function_result(p.oid) FROM pg_proc p "
                    "JOIN pg_namespace n ON n.oid = p.pronamespace "
                    "WHERE n.nspname = 'public' AND p.proname = 'auth_check_user_exists'"
                )
            ).scalar_one()
            assert "hashed_password" not in exists_cols

        # 3E-03: Cache helper input validation under sentinel_app
        db_cache = RuntimeSession()
        init_app_rls_context(db_cache)
        try:
            # Invalid reputation rejected
            with pytest.raises(DataError):
                db_cache.execute(
                    text("SELECT public.cache_upsert_threat_intel('1.2.3.4', 'IPv4', '{}', 'HACKED', 50, timezone('utc', now()) + interval '1 hour')")
                )
            db_cache.rollback()

            # Invalid CVSS score rejected
            with pytest.raises(DataError):
                db_cache.execute(
                    text("SELECT public.vuln_upsert_record('CVE-2026-9999', 'CVE-2026-9999', 'CISA_KEV', '[]', 't', 'd', 15.0::double precision, NULL, 'High', false, NULL, NULL, NULL, '[]', '[]', '[]', NULL, NULL, NULL, timezone('utc', now()))")
                )
            db_cache.rollback()

            # Non-HTTPS source endpoint rejected
            with pytest.raises(DataError):
                db_cache.execute(
                    text("SELECT public.vuln_upsert_source_metadata('CISA_KEV', 'http://evil.local/feed', '1/min', 'ERROR', 60, 0, NULL, NULL, NULL, NULL, NULL, timezone('utc', now()))")
                )
            db_cache.rollback()

            # Valid cache ingestion works
            db_cache.execute(
                text("SELECT public.cache_upsert_threat_intel('198.51.100.77', 'IPv4', '{}', 'Suspicious', 70, timezone('utc', now()) + interval '1 hour')")
            )
            db_cache.commit()
        finally:
            clear_rls_context(db_cache)
            db_cache.close()

        # 13-14: Worker under sentinel_runtime + pooling rollback isolation
        db_w = RuntimeSession()
        init_app_rls_context(db_w, org_id=str(uuid.uuid4()))
        try:
            worker = OutboxWorker(
                worker_id="pg17-3e-worker",
                queue_key=f"sentinel:3e_q_{uuid.uuid4().hex[:8]}",
                worker_url=worker_url,
                register_signals=False,
            )
            assert worker.run_once() >= 0
            if worker._worker_engine is not None:
                worker._worker_engine.dispose()
        finally:
            clear_rls_context(db_w)
            db_w.close()
    finally:
        settings.RLS_ENFORCEMENT_ENABLED = orig_rls_flag
        settings.MIGRATION_DATABASE_URL = orig_mig_url
        if runtime_engine is not None:
            runtime_engine.dispose()
        if migrator_engine is not None:
            migrator_engine.dispose()
        if admin_engine is not None:
            admin_engine.dispose()
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, text=True)
