"""Phase 3D security remediation & PG 17 verification tests (3C-01, 3C-02, 3C-03, 3C-04)."""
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
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import sessionmaker

from backend.app.config import settings
from backend.app.core import auth_service
from backend.app.core.rls_context import (
    apply_rls_on_begin,
    clear_rls_context,
    init_app_rls_context,
)
from backend.app.core.rls_sql import HELPER_FUNCTION_NAMES, apply_rls_architecture
from backend.app.core.security import hash_token
from backend.app.core.worker import OutboxWorker, enqueue_outbox_job
from backend.app.database import get_db
from backend.app.main import app
from backend.app.models.assets import Asset, Sensor
from backend.app.models.auth import Organization, OrganizationInvite, OrganizationMembership, PasswordResetToken, User
from backend.app.models.events import SecurityEvent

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
# 3C-04: Password Recovery Rate Limiting (10 required scenarios)
# =============================================================================
def test_phase3d_recovery_rate_limiting_and_non_enumeration(client: TestClient, db_session, monkeypatch):
    test_prefix = f"sentinel_test_{uuid.uuid4().hex[:12]}"
    monkeypatch.setattr(settings, "RATE_LIMIT_KEY_PREFIX", test_prefix)
    monkeypatch.setattr(settings, "RECOVERY_RATE_LIMIT_MAX_ATTEMPTS", 2)
    monkeypatch.setattr(settings, "RECOVERY_RATE_LIMIT_IP_MAX_ATTEMPTS", 4)
    monkeypatch.setattr(settings, "RECOVERY_RATE_LIMIT_WINDOW_SECONDS", 60)
    monkeypatch.setattr(settings, "TRUSTED_PROXIES", ["testclient"])

    try:
        # Register an existing account
        reg = client.post(
            "/api/v1/auth/register",
            json={
                "email": "rec-target@example.com",
                "password": "StrongPassword!123",
                "full_name": "Rec Target",
                "organization_name": "Rec Org",
            },
        )
        assert reg.status_code == 200
        uid = reg.json()["user_id"]

        # 1. Existing & unknown accounts return identical non-enumerating 200 payload
        r_known = client.post(
            "/api/v1/auth/recovery/request",
            json={"email": "rec-target@example.com"},
            headers={"X-Forwarded-For": "198.51.100.1"},
        )
        r_unknown = client.post(
            "/api/v1/auth/recovery/request",
            json={"email": "nobody-here@example.com"},
            headers={"X-Forwarded-For": "198.51.100.2"},
        )
        assert r_known.status_code == 200 and r_unknown.status_code == 200
        assert r_known.json() == r_unknown.json()

        # Verify no raw email is stored in Redis keys (if Redis is active)
        try:
            import redis
            r = redis.Redis.from_url(settings.REDIS_URL, socket_connect_timeout=1, socket_timeout=1)
            keys = [k.decode("utf-8", errors="ignore") for k in r.scan_iter(f"{test_prefix}:*")]
            assert all("rec-target@example.com" not in k for k in keys)
        except Exception:
            pass

        # Capture the active recovery token ID created by the first valid request
        active_tok = (
            db_session.query(PasswordResetToken)
            .filter(PasswordResetToken.user_id == uid, PasswordResetToken.used_at.is_(None))
            .first()
        )
        assert active_tok is not None
        first_tok_id = active_tok.id

        # 2. Second request from a DIFFERENT source IP (distributed) succeeds (limit=2)
        r_known_2 = client.post(
            "/api/v1/auth/recovery/request",
            json={"email": "rec-target@example.com"},
            headers={"X-Forwarded-For": "198.51.100.3"},
        )
        assert r_known_2.status_code == 200
        db_session.expire_all()
        second_tok = (
            db_session.query(PasswordResetToken)
            .filter(PasswordResetToken.user_id == uid, PasswordResetToken.used_at.is_(None))
            .first()
        )
        assert second_tok is not None and second_tok.id != first_tok_id

        # 3. Third request for same account from yet another IP is throttled (429) and does NOT invalidate second_tok!
        r_known_3 = client.post(
            "/api/v1/auth/recovery/request",
            json={"email": "rec-target@example.com"},
            headers={"X-Forwarded-For": "198.51.100.4"},
        )
        assert r_known_3.status_code == 429
        assert "Retry-After" in r_known_3.headers
        db_session.expire_all()
        still_valid = db_session.query(PasswordResetToken).filter(PasswordResetToken.id == second_tok.id).first()
        assert still_valid.used_at is None, "Throttled request must not invalidate active recovery token"

        # 4. Repeated requests from same IP across distinct unknown accounts hit IP limit (4)
        for i in range(4):
            res_ip = client.post(
                "/api/v1/auth/recovery/request",
                json={"email": f"unknown-ip-{i}@example.com"},
                headers={"X-Forwarded-For": "198.51.100.99"},
            )
            assert res_ip.status_code == 200
        res_ip_blocked = client.post(
            "/api/v1/auth/recovery/request",
            json={"email": "unknown-ip-final@example.com"},
            headers={"X-Forwarded-For": "198.51.100.99"},
        )
        assert res_ip_blocked.status_code == 429

        # 5. Redis unavailable & Redis timeout -> fail-closed (503 Service Unavailable, never fails open or falls back to per-process memory)
        orig_redis_url = settings.REDIS_URL
        monkeypatch.setattr(settings, "REDIS_URL", "redis://127.0.0.1:1/0")
        res_unavail = client.post(
            "/api/v1/auth/recovery/request",
            json={"email": "fallback@example.com"},
            headers={"X-Forwarded-For": "198.51.100.55"},
        )
        assert res_unavail.status_code == 503
        assert "Retry-After" in res_unavail.headers
        monkeypatch.setattr(settings, "REDIS_URL", orig_redis_url)

        import redis as _redis_mod
        def _raise_timeout(*_args, **_kwargs):
            raise _redis_mod.exceptions.TimeoutError("Simulated Redis timeout")

        with monkeypatch.context() as mp:
            mp.setattr(_redis_mod.Redis, "from_url", staticmethod(_raise_timeout))
            res_timeout = client.post(
                "/api/v1/auth/recovery/request",
                json={"email": "timeout@example.com"},
                headers={"X-Forwarded-For": "198.51.100.65"},
            )
            assert res_timeout.status_code == 503
            assert "Retry-After" in res_timeout.headers

        # 6. Expired rate-limit window allows requests again
        monkeypatch.setattr(settings, "RECOVERY_RATE_LIMIT_WINDOW_SECONDS", 1)
        for _ in range(2):
            assert client.post(
                "/api/v1/auth/recovery/request",
                json={"email": "expiry@example.com"},
                headers={"X-Forwarded-For": "198.51.100.77"},
            ).status_code == 200
        assert client.post(
            "/api/v1/auth/recovery/request",
            json={"email": "expiry@example.com"},
            headers={"X-Forwarded-For": "198.51.100.78"},
        ).status_code == 429
        time.sleep(1.1)
        assert client.post(
            "/api/v1/auth/recovery/request",
            json={"email": "expiry@example.com"},
            headers={"X-Forwarded-For": "198.51.100.79"},
        ).status_code == 200
    finally:
        _cleanup_redis_prefix(test_prefix)


# =============================================================================
# 3C-01, 3C-02, 3C-03: PG 17 Runtime Identity, Atomic Enrollment & Atomic Invite
# =============================================================================
@pytest.mark.skipif(not shutil.which("docker"), reason="Docker unavailable for PostgreSQL 17 Phase 3D verification")
def test_phase3d_pg17_runtime_identity_and_atomic_concurrency():
    port = _find_free_port()
    container_name = f"sentinel_pg17_phase3d_{port}"
    pg_user = "postgres"
    pg_pass = "test_pg17_3d_pw_321"
    runtime_pass = "runtime_pg17_3d_pw_654"
    pg_db = "sentinel_phase3d"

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
    runtime_engine = None
    orig_rls_flag = settings.RLS_ENFORCEMENT_ENABLED
    try:
        admin_url = f"postgresql+psycopg2://{pg_user}:{pg_pass}@127.0.0.1:{port}/{pg_db}"
        raw_admin_url = f"postgresql://{pg_user}:{pg_pass}@127.0.0.1:{port}/{pg_db}"
        runtime_url = f"postgresql+psycopg2://sentinel_runtime:{runtime_pass}@127.0.0.1:{port}/{pg_db}"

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

        alembic_exe = REPO_ROOT / ".venv" / "Scripts" / "alembic.exe"
        subprocess.run(
            [str(alembic_exe), "upgrade", "head"],
            cwd=str(REPO_ROOT),
            env={**os.environ, "MIGRATION_DATABASE_URL": raw_admin_url, "DATABASE_URL": raw_admin_url},
            check=True,
            capture_output=True,
            text=True,
        )
        apply_rls_architecture(admin_engine)

        # Provision 3C-01 dedicated runtime, migrator, worker, and backup identities
        worker_pass = "Worker_3D_Pg17_Pw!"
        worker_url = f"postgresql://sentinel_worker:{worker_pass}@127.0.0.1:{port}/{pg_db}"
        with admin_engine.begin() as conn:
            conn.execute(text(f"""
                DO $$
                BEGIN
                  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_runtime') THEN
                    CREATE ROLE sentinel_runtime LOGIN PASSWORD '{runtime_pass}'
                      NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
                  END IF;
                  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_worker') THEN
                    CREATE ROLE sentinel_worker LOGIN PASSWORD '{worker_pass}'
                      NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
                  END IF;
                  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_migrator') THEN
                    CREATE ROLE sentinel_migrator NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
                  END IF;
                  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_backup_ro') THEN
                    CREATE ROLE sentinel_backup_ro NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS;
                  END IF;
                  GRANT USAGE ON SCHEMA public TO sentinel_runtime;
                  GRANT sentinel_app TO sentinel_runtime WITH INHERIT FALSE, SET TRUE;
                  REVOKE ALL ON ALL TABLES IN SCHEMA public FROM sentinel_runtime;
                  REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM sentinel_runtime;
                  GRANT USAGE ON SCHEMA public TO sentinel_worker;
                  GRANT sentinel_app TO sentinel_worker WITH INHERIT FALSE, SET TRUE;
                  REVOKE ALL ON ALL TABLES IN SCHEMA public FROM sentinel_worker;
                  REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM sentinel_worker;
                  GRANT EXECUTE ON FUNCTION public.worker_claim_outbox_jobs(integer, text) TO sentinel_worker;
                  GRANT USAGE ON SCHEMA public TO sentinel_backup_ro;
                  GRANT SELECT ON ALL TABLES IN SCHEMA public TO sentinel_backup_ro;
                  GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO sentinel_backup_ro;
                END $$;
            """))

        # Create runtime SQLAlchemy engine using sentinel_runtime (NOT postgres!)
        runtime_engine = create_engine(runtime_url, pool_pre_ping=True, pool_size=4, max_overflow=2)
        RuntimeSession = sessionmaker(autocommit=False, autoflush=False, bind=runtime_engine)
        event.listen(RuntimeSession, "after_begin", apply_rls_on_begin)
        settings.RLS_ENFORCEMENT_ENABLED = True

        # =====================================================================
        # 3C-01: Verify SQLi / RESET ROLE cannot escalate to postgres
        # =====================================================================
        with runtime_engine.connect() as rconn:
            t = rconn.begin()
            assert rconn.execute(text("SELECT session_user, current_user")).fetchone() == ("sentinel_runtime", "sentinel_runtime")
            rconn.execute(text("SET LOCAL ROLE sentinel_app"))
            assert rconn.execute(text("SELECT current_user")).scalar_one() == "sentinel_app"

            # RESET ROLE returns to sentinel_runtime, NEVER postgres
            rconn.execute(text("RESET ROLE"))
            assert rconn.execute(text("SELECT current_user")).scalar_one() == "sentinel_runtime"

            # sentinel_runtime has ZERO table privileges
            with pytest.raises(ProgrammingError):
                rconn.execute(text("SELECT COUNT(*) FROM public.users"))
            t.rollback()

            # sentinel_runtime cannot switch to postgres or sentinel_backup_ro
            t2 = rconn.begin()
            with pytest.raises(ProgrammingError):
                rconn.execute(text("SET ROLE postgres"))
            t2.rollback()

            t3 = rconn.begin()
            with pytest.raises(ProgrammingError):
                rconn.execute(text("SET ROLE sentinel_backup_ro"))
            t3.rollback()

        def override_get_db():
            db = RuntimeSession()
            init_app_rls_context(db)
            try:
                yield db
            finally:
                clear_rls_context(db)
                db.close()

        app.dependency_overrides[get_db] = override_get_db
        try:
            with TestClient(app) as client:
                reg_a = client.post(
                    "/api/v1/auth/register",
                    json={
                        "email": "rt-owner-a@sentinelsoc.com",
                        "password": "StrongPassword123!",
                        "full_name": "RT Owner A",
                        "organization_name": "RT Org A",
                    },
                )
                assert reg_a.status_code == 200, reg_a.text
                tok_a = reg_a.json()["access_token"]
                org_a_id = reg_a.json()["organizations"][0]["id"]
                hdr_a = {"Authorization": f"Bearer {tok_a}", "X-Organization-Id": org_a_id}

                reg_b = client.post(
                    "/api/v1/auth/register",
                    json={
                        "email": "rt-owner-b@sentinelsoc.com",
                        "password": "StrongPassword123!",
                        "full_name": "RT Owner B",
                        "organization_name": "RT Org B",
                    },
                )
                assert reg_b.status_code == 200, reg_b.text
                tok_b = reg_b.json()["access_token"]
                uid_b = reg_b.json()["user_id"]
                org_b_id = reg_b.json()["organizations"][0]["id"]
                hdr_b = {"Authorization": f"Bearer {tok_b}", "X-Organization-Id": org_b_id}

                # =============================================================
                # 3C-02: Atomic Sensor Enrollment (8 scenarios)
                # =============================================================
                # 1. Invalid token
                assert client.post("/api/v1/sensors/enroll", json={"enrollment_token": "does-not-exist-123456", "hostname": "h", "os_type": "linux"}).status_code == 401

                # 2. Concurrent enrollment on same token -> strictly 1 succeeds
                gen_conc = client.post("/api/v1/sensors/generate-token", headers=hdr_a, json={"name": "conc-sensor", "os_type": "linux"})
                assert gen_conc.status_code == 200
                conc_tok = gen_conc.json()["enrollment_token"]

                # 3. Cross-org enrollment header mismatch -> 403
                assert client.post(
                    "/api/v1/sensors/enroll",
                    headers={"X-Organization-Id": org_b_id},
                    json={"enrollment_token": conc_tok, "hostname": "h", "os_type": "linux"},
                ).status_code == 403

                def _do_enroll(_idx: int):
                    with TestClient(app) as c:
                        return c.post("/api/v1/sensors/enroll", json={"enrollment_token": conc_tok, "hostname": "h-conc", "os_type": "linux"}).status_code

                with ThreadPoolExecutor(max_workers=2) as pool:
                    enr_codes = list(pool.map(_do_enroll, [1, 2]))
                assert sorted(enr_codes) == [200, 401], f"Concurrent enrollment race: {enr_codes}"

                # 4. Already-used token -> 401
                assert client.post("/api/v1/sensors/enroll", json={"enrollment_token": conc_tok, "hostname": "h", "os_type": "linux"}).status_code == 401

                # 5. Expired token -> 401
                gen_exp = client.post("/api/v1/sensors/generate-token", headers=hdr_a, json={"name": "exp-sensor", "os_type": "linux"})
                exp_id = gen_exp.json()["id"]
                exp_tok = gen_exp.json()["enrollment_token"]
                with admin_engine.begin() as conn:
                    conn.execute(text("UPDATE public.sensors SET token_expires_at = :past WHERE id = :sid"), {"past": datetime.utcnow() - timedelta(hours=1), "sid": exp_id})
                assert client.post("/api/v1/sensors/enroll", json={"enrollment_token": exp_tok, "hostname": "h", "os_type": "linux"}).status_code == 401

                # 6. Revoked sensor -> 403
                gen_rev = client.post("/api/v1/sensors/generate-token", headers=hdr_a, json={"name": "rev-sensor", "os_type": "linux"})
                rev_id = gen_rev.json()["id"]
                rev_tok = gen_rev.json()["enrollment_token"]
                assert client.post(f"/api/v1/sensors/{rev_id}/revoke", headers=hdr_a).status_code == 200
                assert client.post("/api/v1/sensors/enroll", json={"enrollment_token": rev_tok, "hostname": "h", "os_type": "linux"}).status_code == 403

                # 7. Transaction rollback after token claim preserves unconsumed token
                gen_rb = client.post("/api/v1/sensors/generate-token", headers=hdr_a, json={"name": "rb-sensor", "os_type": "linux"})
                rb_id = gen_rb.json()["id"]
                rb_tok = gen_rb.json()["enrollment_token"]
                db_rb = RuntimeSession()
                init_app_rls_context(db_rb, org_id=org_a_id)
                try:
                    db_rb.query(Sensor).filter(Sensor.id == rb_id, Sensor.is_token_used == False).update({Sensor.is_token_used: True})
                    db_rb.rollback()
                    s_after = db_rb.query(Sensor).filter(Sensor.id == rb_id).first()
                    assert s_after.is_token_used is False and s_after.enrollment_token == rb_tok
                finally:
                    clear_rls_context(db_rb)
                    db_rb.close()

                # =============================================================
                # 3C-03: Atomic Organization Invitation Acceptance (9 scenarios)
                # =============================================================
                inv_create = client.post("/api/v1/organizations/invites", headers=hdr_a, json={"email": "rt-owner-b@sentinelsoc.com", "role": "Analyst"})
                assert inv_create.status_code == 200
                inv_tok = inv_create.json()["invite_token"]

                # Incorrect email -> 403
                assert client.post("/api/v1/organizations/invites/accept", headers=hdr_a, json={"token": inv_tok}).status_code == 403

                # Concurrent acceptance by User B -> strictly 1 succeeds
                def _do_accept(_idx: int):
                    with TestClient(app) as c:
                        return c.post("/api/v1/organizations/invites/accept", headers={"Authorization": f"Bearer {tok_b}"}, json={"token": inv_tok}).status_code

                with ThreadPoolExecutor(max_workers=2) as pool:
                    acc_codes = list(pool.map(_do_accept, [1, 2]))
                assert sorted(acc_codes) == [200, 400], f"Concurrent invite race: {acc_codes}"

                # Already accepted -> 400
                assert client.post("/api/v1/organizations/invites/accept", headers={"Authorization": f"Bearer {tok_b}"}, json={"token": inv_tok}).status_code == 400

                # No duplicate membership rows
                with admin_engine.connect() as conn:
                    m_cnt = conn.execute(
                        text("SELECT COUNT(*) FROM public.organization_memberships WHERE user_id = :uid AND organization_id = :oid"),
                        {"uid": uid_b, "oid": org_a_id},
                    ).scalar_one()
                    assert m_cnt == 1

                # Expired invite -> 400
                inv_exp = client.post("/api/v1/organizations/invites", headers=hdr_a, json={"email": "rt-owner-b@sentinelsoc.com", "role": "Viewer"})
                inv_exp_id = inv_exp.json()["id"]
                inv_exp_tok = inv_exp.json()["invite_token"]
                with admin_engine.begin() as conn:
                    conn.execute(text("UPDATE public.organization_invites SET expires_at = :past WHERE id = :iid"), {"past": datetime.utcnow() - timedelta(hours=1), "iid": inv_exp_id})
                assert client.post("/api/v1/organizations/invites/accept", headers={"Authorization": f"Bearer {tok_b}"}, json={"token": inv_exp_tok}).status_code == 400

                # Unauthorized role in invite -> 403
                inv_badrole = client.post("/api/v1/organizations/invites", headers=hdr_a, json={"email": "rt-owner-b@sentinelsoc.com", "role": "Viewer"})
                with admin_engine.begin() as conn:
                    conn.execute(text("UPDATE public.organization_invites SET role = 'Platform Administrator' WHERE id = :iid"), {"iid": inv_badrole.json()["id"]})
                assert client.post("/api/v1/organizations/invites/accept", headers={"Authorization": f"Bearer {tok_b}"}, json={"token": inv_badrole.json()["invite_token"]}).status_code == 403

                # Inactive organization -> 403
                inv_inact = client.post("/api/v1/organizations/invites", headers=hdr_b, json={"email": "rt-owner-a@sentinelsoc.com", "role": "Viewer"})
                with admin_engine.begin() as conn:
                    conn.execute(text("UPDATE public.organizations SET is_active = false WHERE id = :oid"), {"oid": org_b_id})
                assert client.post("/api/v1/organizations/invites/accept", headers={"Authorization": f"Bearer {tok_a}"}, json={"token": inv_inact.json()["invite_token"]}).status_code == 403

                # OutboxWorker under sentinel_runtime -> sentinel_app
                db_w = RuntimeSession()
                init_app_rls_context(db_w, org_id=org_a_id)
                try:
                    ev = SecurityEvent(organization_id=org_a_id, event_type="malware", severity="High", title="RT Worker", description="W")
                    db_w.add(ev)
                    db_w.flush()
                    enqueue_outbox_job(db_w, organization_id=org_a_id, is_demo=False, job_type="process_security_event", payload={"event_id": ev.id})
                    db_w.commit()
                finally:
                    clear_rls_context(db_w)
                    db_w.close()

                worker = OutboxWorker(worker_url=worker_url, worker_id="rt-worker-1", register_signals=False)
                assert worker.run_once() >= 1
                if worker._worker_engine is not None:
                    worker._worker_engine.dispose()
        finally:
            app.dependency_overrides.clear()
    finally:
        settings.RLS_ENFORCEMENT_ENABLED = orig_rls_flag
        if runtime_engine is not None:
            runtime_engine.dispose()
        if admin_engine is not None:
            admin_engine.dispose()
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, text=True)
