"""Phase 3 PostgreSQL 17 integration tests for sentinel_app RLS, after_begin, workers, sensors, and shared intelligence."""
from datetime import datetime, timedelta
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import time
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.exc import DataError, ProgrammingError, SQLAlchemyError
from sqlalchemy.orm import sessionmaker

from backend.app.config import settings
from backend.app.core import rls_context
from backend.app.core.rls_context import (
    apply_rls_on_begin,
    clear_rls_context,
    init_app_rls_context,
    set_rls_context,
)
from backend.app.core.rls_sql import apply_rls_architecture
from backend.app.core.worker import OutboxWorker, enqueue_outbox_job
from backend.app.database import get_db
from backend.app.main import app
from backend.app.models.ai import HelpdeskConversation, HelpdeskFeedback, HelpdeskMessage
from backend.app.models.assets import Asset, Sensor
from backend.app.models.auth import Organization, OrganizationMembership, User
from backend.app.models.detections import DetectionRule
from backend.app.models.events import SecurityEvent
from backend.app.models.incidents import Incident, IncidentComment

REPO_ROOT = Path(__file__).resolve().parents[2]


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.mark.skipif(not shutil.which("docker"), reason="Docker unavailable for PostgreSQL 17 RLS integration suite")
def test_phase3_pg17_complete_rls_and_security_architecture():
    port = _find_free_port()
    container_name = f"sentinel_pg17_rls_suite_{port}"
    pg_user = "postgres"
    pg_pass = "test_pg17_rls_pw_987"
    pg_db = "sentinel_rls_test"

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

    pg_engine = None
    orig_rls_flag = settings.RLS_ENFORCEMENT_ENABLED
    try:
        pg_url = f"postgresql+psycopg2://{pg_user}:{pg_pass}@127.0.0.1:{port}/{pg_db}"
        raw_pg_url = f"postgresql://{pg_user}:{pg_pass}@127.0.0.1:{port}/{pg_db}"
        pg_engine = create_engine(
            pg_url,
            pool_pre_ping=True,
            pool_size=5,
            max_overflow=5,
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
                    with pg_engine.connect() as conn:
                        conn.exec_driver_sql("SELECT 1;")
                    break
                except Exception:
                    pass
            time.sleep(0.5)
        else:
            pytest.fail("Disposable postgres:17-alpine container did not become ready in time")

        # 1. Run full Alembic migrations to head
        alembic_exe = REPO_ROOT / ".venv" / "Scripts" / "alembic.exe"
        mig_env = {**os.environ, "MIGRATION_DATABASE_URL": raw_pg_url, "DATABASE_URL": raw_pg_url}
        subprocess.run(
            [str(alembic_exe), "upgrade", "head"],
            cwd=str(REPO_ROOT),
            env=mig_env,
            check=True,
            capture_output=True,
            text=True,
        )

        # 2. Apply Phase 2/3 RLS role, privilege remediation, 16 helpers, and 63-table policies
        worker_pass = "Worker_3_Pg17_Pw!"
        worker_url = f"postgresql://sentinel_worker:{worker_pass}@127.0.0.1:{port}/{pg_db}"
        with pg_engine.begin() as conn:
            conn.execute(text(f"""
                DO $$
                BEGIN
                  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_worker') THEN
                    CREATE ROLE sentinel_worker LOGIN PASSWORD '{worker_pass}'
                      NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
                  END IF;
                END $$;
            """))
        apply_rls_architecture(pg_engine)

        # Verify role attributes, SET membership, and 63-table RLS coverage
        with pg_engine.connect() as conn:
            role_row = conn.execute(
                text("SELECT rolsuper, rolcanlogin, rolbypassrls FROM pg_roles WHERE rolname = 'sentinel_app'")
            ).fetchone()
            assert role_row == (False, False, False)

            mem_row = conn.execute(
                text(
                    "SELECT m.set_option, m.inherit_option FROM pg_auth_members m "
                    "JOIN pg_roles r ON r.oid = m.roleid JOIN pg_roles u ON u.oid = m.member "
                    "WHERE r.rolname = 'sentinel_app' AND u.rolname = 'postgres'"
                )
            ).fetchone()
            assert mem_row == (True, False)

            missing_rls = conn.execute(
                text(
                    "SELECT c.relname FROM pg_class c "
                    "JOIN pg_namespace n ON n.oid = c.relnamespace "
                    "LEFT JOIN pg_policies p ON p.schemaname = n.nspname AND p.tablename = c.relname "
                    "WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relname <> 'alembic_version' "
                    "GROUP BY c.relname, c.relrowsecurity "
                    "HAVING NOT c.relrowsecurity OR COUNT(p.policyname) = 0"
                )
            ).fetchall()
            assert missing_rls == [], f"Tables missing RLS/policies: {missing_rls}"

            pub_grants = conn.execute(
                text(
                    "SELECT table_name, privilege_type FROM information_schema.role_table_grants "
                    "WHERE table_schema = 'public' AND grantee = 'PUBLIC'"
                )
            ).fetchall()
            assert pub_grants == [], f"Unexpected PUBLIC table grants: {pub_grants}"

        PgSession = sessionmaker(autocommit=False, autoflush=False, bind=pg_engine)
        event.listen(PgSession, "after_begin", apply_rls_on_begin)
        settings.RLS_ENFORCEMENT_ENABLED = True

        # 3. Unauthenticated fail-closed & failed role-switch test (no fallback to postgres)
        db_unauth = PgSession()
        init_app_rls_context(db_unauth)
        try:
            assert db_unauth.execute(text("SELECT current_user")).scalar_one() == "sentinel_app"
            assert db_unauth.query(Asset).all() == []
            with pytest.raises(ProgrammingError):
                db_unauth.add(
                    Asset(
                        organization_id="00000000-0000-4000-a000-000000000001",
                        hostname="unauth-host",
                        os_family="Linux",
                    )
                )
                db_unauth.flush()
            db_unauth.rollback()
        finally:
            clear_rls_context(db_unauth)
            db_unauth.close()

        orig_role = rls_context.RLS_ROLE_NAME
        rls_context.RLS_ROLE_NAME = "nonexistent_role_fail_closed"
        db_fail = PgSession()
        init_app_rls_context(db_fail)
        try:
            with pytest.raises((DataError, ProgrammingError)):
                db_fail.execute(text("SELECT current_user"))
            db_fail.rollback()
        finally:
            rls_context.RLS_ROLE_NAME = orig_role
            clear_rls_context(db_fail)
            db_fail.close()

        # 4. FastAPI E2E under sentinel_app: register, login, recovery, invites, sensors
        def override_get_db():
            db = PgSession()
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
                        "email": "pg-owner-a@sentinelsoc.com",
                        "password": "StrongPassword123!",
                        "full_name": "PG Owner A",
                        "organization_name": "PG Org A",
                    },
                )
                assert reg_a.status_code == 200, reg_a.text
                tok_a = reg_a.json()["access_token"]
                org_a_id = reg_a.json()["organizations"][0]["id"]
                hdr_a = {"Authorization": f"Bearer {tok_a}", "X-Organization-Id": org_a_id}

                reg_b = client.post(
                    "/api/v1/auth/register",
                    json={
                        "email": "pg-owner-b@sentinelsoc.com",
                        "password": "StrongPassword123!",
                        "full_name": "PG Owner B",
                        "organization_name": "PG Org B",
                    },
                )
                assert reg_b.status_code == 200, reg_b.text
                tok_b = reg_b.json()["access_token"]
                org_b_id = reg_b.json()["organizations"][0]["id"]
                hdr_b = {"Authorization": f"Bearer {tok_b}", "X-Organization-Id": org_b_id}

                # Registration privilege-escalation & duplicate-email tests on PG 17
                esc_reg = client.post(
                    "/api/v1/auth/register",
                    json={
                        "email": "pg-nonadmin@sentinelsoc.com",
                        "password": "StrongPassword123!",
                        "full_name": "Regular User",
                        "organization_name": "Regular Org",
                        "account_type": "organization",
                        "is_platform_admin": True,
                        "role": "Platform Administrator",
                    },
                )
                assert esc_reg.status_code == 200, esc_reg.text
                assert esc_reg.json()["is_platform_admin"] is False
                assert esc_reg.json()["organizations"][0]["role"] == "Organization Owner"

                bad_acct = client.post(
                    "/api/v1/auth/register",
                    json={
                        "email": "pg-badacct@sentinelsoc.com",
                        "password": "StrongPassword123!",
                        "full_name": "Bad Acct",
                        "account_type": "superadmin",
                    },
                )
                assert bad_acct.status_code == 422

                dup_reg = client.post(
                    "/api/v1/auth/register",
                    json={
                        "email": "pg-owner-a@sentinelsoc.com",
                        "password": "StrongPassword123!",
                        "full_name": "Dup User",
                    },
                )
                assert dup_reg.status_code == 400

                # Login + rate-limit recording via SECURITY DEFINER
                login_ok = client.post(
                    "/api/v1/auth/login",
                    json={"email": "pg-owner-a@sentinelsoc.com", "password": "StrongPassword123!"},
                )
                assert login_ok.status_code == 200, login_ok.text

                # Create assets, incidents, comments, helpdesk in Org A & Org B
                a1 = client.post(
                    "/api/v1/assets",
                    headers=hdr_a,
                    json={"hostname": "pg-host-a", "os_family": "Linux", "asset_type": "Server"},
                )
                assert a1.status_code == 200, a1.text
                b1 = client.post(
                    "/api/v1/assets",
                    headers=hdr_b,
                    json={"hostname": "pg-host-b", "os_family": "Linux", "asset_type": "Server"},
                )
                assert b1.status_code == 200, b1.text
                asset_b_id = b1.json()["id"]

                # Sensor token + enroll + heartbeat + telemetry under sentinel_app
                gen = client.post(
                    "/api/v1/sensors/generate-token",
                    headers=hdr_a,
                    json={"name": "pg-sensor-a", "os_type": "linux", "asset_id": a1.json()["id"]},
                )
                assert gen.status_code == 200, gen.text
                enroll_tok = gen.json()["enrollment_token"]

                enr = client.post(
                    "/api/v1/sensors/enroll",
                    json={"enrollment_token": enroll_tok, "hostname": "pg-host-a", "os_type": "linux"},
                )
                assert enr.status_code == 200, enr.text
                sensor_key = enr.json()["api_key"]

                hb = client.post(
                    "/api/v1/sensors/heartbeat",
                    headers={"X-Sensor-Key": sensor_key, "X-Organization-Id": org_a_id},
                    json={"sensor_version": "1.2.0", "os_version": "Ubuntu 24.04"},
                )
                assert hb.status_code == 200, hb.text

                tel = client.post(
                    "/api/v1/sensors/telemetry",
                    headers={"X-Sensor-Key": sensor_key, "X-Organization-Id": org_a_id},
                    json={
                        "events": [
                            {
                                "event_type": "auth_failure",
                                "severity": "High",
                                "title": "SSH Brute Force",
                                "description": "Multiple failed SSH logins",
                                "source_ip": "203.0.113.10",
                            }
                        ]
                    },
                )
                assert tel.status_code == 200, tel.text

                # 5. Cross-tenant RLS denial (direct, nullable, indirect-FK) & connection-pool reset
                with pg_engine.connect() as pooled_conn:
                    trans_a = pooled_conn.begin()
                    pooled_conn.execute(text("SET LOCAL ROLE sentinel_app"))
                    pooled_conn.execute(
                        text("SELECT set_config('app.current_org_id', :oid, true), set_config('app.current_user_id', '', true)"),
                        {"oid": org_a_id},
                    )
                    assert pooled_conn.execute(text("SELECT current_user")).scalar_one() == "sentinel_app"
                    assert pooled_conn.execute(text("SELECT COUNT(*) FROM public.assets WHERE id = :bid"), {"bid": asset_b_id}).scalar_one() == 0
                    with pytest.raises(ProgrammingError):
                        pooled_conn.execute(
                            text("INSERT INTO public.assets (id, organization_id, hostname, os_family, asset_type, health_status, risk_level, risk_score, is_demo, last_seen, created_at, updated_at) VALUES ('aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa', :bid, 'evil', 'Linux', 'Server', 'unknown', 'Low', 0, false, now(), now(), now())"),
                            {"bid": org_b_id},
                        )
                    trans_a.rollback()

                    # Same physical connection reused for Org B then unauthenticated
                    trans_b = pooled_conn.begin()
                    pooled_conn.execute(text("SET LOCAL ROLE sentinel_app"))
                    pooled_conn.execute(
                        text("SELECT set_config('app.current_org_id', :oid, true), set_config('app.current_user_id', '', true)"),
                        {"oid": org_b_id},
                    )
                    assert pooled_conn.execute(text("SELECT COUNT(*) FROM public.assets WHERE id = :bid"), {"bid": asset_b_id}).scalar_one() == 1
                    trans_b.commit()

                    trans_unauth = pooled_conn.begin()
                    assert pooled_conn.execute(text("SELECT current_user")).scalar_one() == "postgres"
                    assert pooled_conn.execute(text("SELECT current_setting('app.current_org_id', true)")).scalar_one() in (None, "")
                    pooled_conn.execute(text("SET LOCAL ROLE sentinel_app"))
                    assert pooled_conn.execute(text("SELECT COUNT(*) FROM public.assets")).scalar_one() == 0
                    trans_unauth.rollback()

                # 6. Post-commit db.refresh() and SAVEPOINT lifecycle under after_begin
                db_life = PgSession()
                init_app_rls_context(db_life, org_id=org_a_id)
                try:
                    new_inc = Incident(
                        organization_id=org_a_id,
                        title="PG17 Lifecycle Incident",
                        description="Test",
                        severity="Medium",
                        status="Open",
                    )
                    db_life.add(new_inc)
                    db_life.commit()
                    # Post-commit refresh starts a new transaction -> after_begin must re-apply sentinel_app + org_a_id
                    db_life.refresh(new_inc)
                    assert db_life.execute(text("SELECT current_user")).scalar_one() == "sentinel_app"
                    assert db_life.execute(text("SELECT current_setting('app.current_org_id', true)")).scalar_one() == org_a_id

                    sp = db_life.begin_nested()
                    db_life.add(IncidentComment(incident_id=new_inc.id, comment="temp nested comment"))
                    sp.rollback()
                    assert db_life.execute(text("SELECT current_user")).scalar_one() == "sentinel_app"
                    db_life.commit()
                finally:
                    clear_rls_context(db_life)
                    db_life.close()

                # 7. Multi-org OutboxWorker drain under sentinel_app
                db_w = PgSession()
                init_app_rls_context(db_w, org_id=org_a_id)
                try:
                    ev_a = SecurityEvent(
                        organization_id=org_a_id,
                        event_type="malware",
                        severity="High",
                        title="Org A Event",
                        description="A",
                    )
                    db_w.add(ev_a)
                    db_w.flush()
                    enqueue_outbox_job(db_w, organization_id=org_a_id, is_demo=False, job_type="process_security_event", payload={"security_event_id": ev_a.id})
                    db_w.commit()

                    set_rls_context(db_w, org_id=org_b_id, apply_now=True)
                    ev_b = SecurityEvent(
                        organization_id=org_b_id,
                        event_type="malware",
                        severity="High",
                        title="Org B Event",
                        description="B",
                    )
                    db_w.add(ev_b)
                    db_w.flush()
                    enqueue_outbox_job(db_w, organization_id=org_b_id, is_demo=False, job_type="process_security_event", payload={"security_event_id": ev_b.id})
                    db_w.commit()
                finally:
                    clear_rls_context(db_w)
                    db_w.close()

                worker = OutboxWorker(worker_url=worker_url, worker_id="pg17-worker-1", register_signals=False)
                processed = worker.run_once()
                assert processed >= 2
                if worker._worker_engine is not None:
                    worker._worker_engine.dispose()

                # 8. Shared intelligence poisoning protection
                db_p = PgSession()
                init_app_rls_context(db_p, org_id=org_a_id)
                try:
                    with pytest.raises(ProgrammingError):
                        db_p.execute(
                            text("INSERT INTO public.vulnerability_records (id, vuln_id, source_primary, sources_json, title, description, severity, is_kev, affected_ranges_json, fixed_versions_json, advisory_urls_json, fetched_at) VALUES ('v1', 'CVE-2099-0001', 'NVD', '[]', 'poison', 'poison', 'Critical', true, '[]', '[]', '[]', now())")
                        )
                    db_p.rollback()

                    with pytest.raises(ProgrammingError):
                        db_p.execute(
                            text("INSERT INTO public.threat_intel_cache (id, indicator_value, indicator_type, normalized_json, reputation, confidence, expires_at, created_at) VALUES ('t1', '1.2.3.4', 'IPv4', '{}', 'Benign', 100, now(), now())")
                        )
                    db_p.rollback()

                    with pytest.raises(ProgrammingError):
                        db_p.execute(
                            text("INSERT INTO public.login_attempts (id, email, succeeded, created_at) VALUES ('l1', 'a@b.com', false, now())")
                        )
                    db_p.rollback()

                    # Validated helper rejects invalid source_primary enum
                    with pytest.raises(ProgrammingError):
                        db_p.execute(
                            text("SELECT public.vuln_upsert_record('CVE-2099-0001', 'CVE-2099-0001', 'EVIL_TENANT', '[]', 't', 'd', NULL, NULL, 'High', false, NULL, NULL, NULL, '[]', '[]', '[]', NULL, NULL, NULL, now())")
                        )
                    db_p.rollback()

                    # Validated helper accepts legitimate CISA_KEV record
                    db_p.execute(
                        text("SELECT public.vuln_upsert_record('CVE-2026-0001', 'CVE-2026-0001', 'CISA_KEV', '[]', 'Valid KEV', 'Valid desc', 9.8::double precision, NULL, 'Critical', true, NULL, NULL, NULL, '[]', '[]', '[]', NULL, NULL, NULL, timezone('utc', now()))")
                    )
                    # Direct auth_register_user rejects invalid account_type
                    with pytest.raises(DataError):
                        db_p.execute(
                            text("SELECT public.auth_register_user('bad@sentinelsoc.com', '$2b$12$abcdefghijklmnopqrstuv', 'Bad', 'superadmin', false)")
                        )
                    db_p.rollback()
                finally:
                    clear_rls_context(db_p)
                    db_p.close()
        finally:
            app.dependency_overrides.clear()
    finally:
        settings.RLS_ENFORCEMENT_ENABLED = orig_rls_flag
        if pg_engine is not None:
            pg_engine.dispose()
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, text=True)
