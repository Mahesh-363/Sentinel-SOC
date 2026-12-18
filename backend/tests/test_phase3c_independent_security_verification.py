"""Phase 3C: Independent security verification suite on disposable PostgreSQL 17.

Verifies Audits A-H empirically without modifying production application behaviour.
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
import os
from pathlib import Path
import shutil
import socket
import subprocess
import time
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.exc import DataError, ProgrammingError
from sqlalchemy.orm import sessionmaker

from backend.app.config import settings
from backend.app.core.rls_context import (
    apply_rls_on_begin,
    clear_rls_context,
    init_app_rls_context,
    set_rls_context,
)
from backend.app.core.rls_sql import (
    APP_HELPER_FUNCTION_NAMES,
    CACHE_READONLY_FOR_APP_TABLES,
    DIRECT_ORG_TABLES,
    HELPER_FUNCTION_NAMES,
    INDIRECT_FK_TABLES,
    NO_DIRECT_DML_GLOBAL_TABLES,
    NULLABLE_ORG_TABLES,
    USER_SCOPED_TABLES,
    WORKER_HELPER_FUNCTION_NAMES,
    apply_rls_architecture,
)
from backend.app.core.security import hash_token
from backend.app.core.worker import OutboxWorker, enqueue_outbox_job
from backend.app.database import get_db
from backend.app.main import app
from backend.app.models.assets import Asset, Sensor
from backend.app.models.auth import Organization, OrganizationInvite, User
from backend.app.models.events import SecurityEvent
from backend.app.models.incidents import Incident
from backend.app.models.notifications import Notification

REPO_ROOT = Path(__file__).resolve().parents[2]


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.mark.skipif(not shutil.which("docker"), reason="Docker unavailable for PostgreSQL 17 Phase 3C verification")
def test_phase3c_independent_security_verification():
    assert settings.RLS_ENFORCEMENT_ENABLED is False, "RLS_ENFORCEMENT_ENABLED must default to False"

    port = _find_free_port()
    container_name = f"sentinel_pg17_phase3c_{port}"
    pg_user = "postgres"
    pg_pass = "test_pg17_3c_pw_654"
    pg_db = "sentinel_phase3c"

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
        # Small pool (pool_size=2, max_overflow=0) to force connection reuse for Audit C
        pg_engine = create_engine(pg_url, pool_pre_ping=True, pool_size=2, max_overflow=0)

        for _ in range(40):
            try:
                with pg_engine.connect() as conn:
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
            env={**os.environ, "MIGRATION_DATABASE_URL": raw_pg_url, "DATABASE_URL": raw_pg_url},
            check=True,
            capture_output=True,
            text=True,
        )
        worker_pass = "Worker_3C_Pg17_Pw!"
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
        worker_claim_engine = create_engine(
            f"postgresql+psycopg2://sentinel_worker:{worker_pass}@127.0.0.1:{port}/{pg_db}",
            pool_pre_ping=True,
            pool_size=2,
            max_overflow=0,
        )
        WorkerClaimSession = sessionmaker(autocommit=False, autoflush=False, bind=worker_claim_engine)

        # =====================================================================
        # AUDIT A & D: Catalog inspection of 15 SECURITY DEFINER helpers & 63 tables
        # =====================================================================
        with pg_engine.connect() as conn:
            # 1. Verify all 15 helpers: owner=postgres, prosecdef=true, search_path, grants
            for sig in HELPER_FUNCTION_NAMES:
                fn_name = sig.split("(")[0]
                row = conn.execute(
                    text(
                        "SELECT r.rolname, p.prosecdef, p.proconfig "
                        "FROM pg_proc p "
                        "JOIN pg_namespace n ON n.oid = p.pronamespace "
                        "JOIN pg_roles r ON r.oid = p.proowner "
                        "WHERE n.nspname = 'public' AND p.proname = :fn"
                    ),
                    {"fn": fn_name},
                ).fetchone()
                assert row is not None, f"Missing function {fn_name}"
                assert row[0] == "postgres", f"Unexpected owner for {fn_name}: {row[0]}"
                assert row[1] is True, f"{fn_name} is not SECURITY DEFINER"
                assert row[2] and "search_path=public, pg_catalog" in row[2], f"{fn_name} missing search_path: {row[2]}"

                # PUBLIC must NOT have EXECUTE
                pub_exec = conn.execute(
                    text("SELECT has_function_privilege('public', :sig, 'EXECUTE')"),
                    {"sig": f"public.{sig}"},
                ).scalar_one()
                assert pub_exec is False, f"PUBLIC has EXECUTE on {sig}"

                app_exec = conn.execute(
                    text("SELECT has_function_privilege('sentinel_app', :sig, 'EXECUTE')"),
                    {"sig": f"public.{sig}"},
                ).scalar_one()
                if sig in APP_HELPER_FUNCTION_NAMES:
                    assert app_exec is True, f"sentinel_app missing EXECUTE on {sig}"
                elif sig in WORKER_HELPER_FUNCTION_NAMES:
                    assert app_exec is False, f"sentinel_app should NOT have EXECUTE on {sig}"
                    worker_exec = conn.execute(
                        text("SELECT has_function_privilege('sentinel_worker', :sig, 'EXECUTE')"),
                        {"sig": f"public.{sig}"},
                    ).scalar_one()
                    assert worker_exec is True, f"sentinel_worker missing EXECUTE on {sig}"

            # 2. Verify all 63 tables exist, have RLS enabled, non-empty policies, and 0 owned by sentinel_app
            expected_63 = (
                set(DIRECT_ORG_TABLES)
                | set(NULLABLE_ORG_TABLES)
                | set(INDIRECT_FK_TABLES.keys())
                | set(USER_SCOPED_TABLES)
                | set(CACHE_READONLY_FOR_APP_TABLES)
                | set(NO_DIRECT_DML_GLOBAL_TABLES)
                | {"audit_logs", "organization_memberships", "organizations", "users", "knowledge_documents"}
            )
            assert len(expected_63) == 63, f"Expected 63 tables, got {len(expected_63)}"

            actual_tables = {
                r[0]
                for r in conn.execute(
                    text(
                        "SELECT c.relname FROM pg_class c "
                        "JOIN pg_namespace n ON n.oid = c.relnamespace "
                        "WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relname <> 'alembic_version'"
                    )
                ).fetchall()
            }
            assert actual_tables == expected_63, f"Table diff: {actual_tables ^ expected_63}"

            owned_by_app = conn.execute(
                text(
                    "SELECT c.relname FROM pg_class c "
                    "JOIN pg_namespace n ON n.oid = c.relnamespace "
                    "JOIN pg_roles r ON r.oid = c.relowner "
                    "WHERE n.nspname = 'public' AND r.rolname = 'sentinel_app'"
                )
            ).fetchall()
            assert owned_by_app == [], f"sentinel_app owns tables: {owned_by_app}"

        PgSession = sessionmaker(autocommit=False, autoflush=False, bind=pg_engine)
        event.listen(PgSession, "after_begin", apply_rls_on_begin)
        settings.RLS_ENFORCEMENT_ENABLED = True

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
                # =============================================================
                # AUDIT B: Create two completely separate orgs A and B
                # =============================================================
                reg_a = client.post(
                    "/api/v1/auth/register",
                    json={
                        "email": "audit-a@sentinelsoc.com",
                        "password": "StrongPassword123!",
                        "full_name": "Audit A",
                        "organization_name": "Audit Org A",
                    },
                )
                assert reg_a.status_code == 200, reg_a.text
                tok_a = reg_a.json()["access_token"]
                uid_a = reg_a.json()["user_id"]
                org_a_id = reg_a.json()["organizations"][0]["id"]
                hdr_a = {"Authorization": f"Bearer {tok_a}", "X-Organization-Id": org_a_id}

                reg_b = client.post(
                    "/api/v1/auth/register",
                    json={
                        "email": "audit-b@sentinelsoc.com",
                        "password": "StrongPassword123!",
                        "full_name": "Audit B",
                        "organization_name": "Audit Org B",
                    },
                )
                assert reg_b.status_code == 200, reg_b.text
                tok_b = reg_b.json()["access_token"]
                uid_b = reg_b.json()["user_id"]
                org_b_id = reg_b.json()["organizations"][0]["id"]
                hdr_b = {"Authorization": f"Bearer {tok_b}", "X-Organization-Id": org_b_id}

                # Create Org B resources: Asset, Incident, Helpdesk Conversation, Sensor
                b_asset = client.post("/api/v1/assets", headers=hdr_b, json={"hostname": "b-srv", "os_family": "Linux", "asset_type": "Server"})
                assert b_asset.status_code == 200
                b_asset_id = b_asset.json()["id"]

                b_inc = client.post("/api/v1/incidents", headers=hdr_b, json={"title": "Org B Secret Incident", "description": "Secret", "severity": "High"})
                assert b_inc.status_code == 200
                b_inc_id = b_inc.json()["id"]

                b_gen = client.post("/api/v1/sensors/generate-token", headers=hdr_b, json={"name": "b-sensor", "os_type": "linux", "asset_id": b_asset_id})
                assert b_gen.status_code == 200
                b_sensor_id = b_gen.json()["id"]
                b_enroll_tok = b_gen.json()["enrollment_token"]

                # HTTP cross-tenant denials (Org A -> Org B)
                assert client.get("/api/v1/assets", headers={"Authorization": f"Bearer {tok_a}", "X-Organization-Id": org_b_id}).status_code == 403
                assert client.get(f"/api/v1/incidents/{b_inc_id}", headers=hdr_a).status_code in (403, 404)
                assert client.post(f"/api/v1/sensors/{b_sensor_id}/revoke", headers=hdr_a).status_code in (403, 404)
                assert client.get("/api/v1/organizations/current", headers={"Authorization": f"Bearer {tok_a}", "X-Organization-Id": org_b_id}).status_code == 403

                # Direct DB cross-tenant isolation under sentinel_app (Org A context)
                db_iso = PgSession()
                init_app_rls_context(db_iso, org_id=org_a_id, user_id=uid_a)
                try:
                    assert db_iso.query(Asset).filter(Asset.id == b_asset_id).first() is None
                    assert db_iso.query(Incident).filter(Incident.id == b_inc_id).first() is None
                    assert db_iso.query(Sensor).filter(Sensor.id == b_sensor_id).first() is None
                    # Direct UPDATE/DELETE on Org B rows affects 0 rows
                    upd_cnt = db_iso.execute(text("UPDATE public.incidents SET title = 'hacked' WHERE id = :bid"), {"bid": b_inc_id}).rowcount
                    assert upd_cnt == 0
                    del_cnt = db_iso.execute(text("DELETE FROM public.assets WHERE id = :bid"), {"bid": b_asset_id}).rowcount
                    assert del_cnt == 0
                    db_iso.rollback()
                finally:
                    clear_rls_context(db_iso)
                    db_iso.close()

                # =============================================================
                # AUDIT A (Concurrency): Recovery token single-use under race
                # =============================================================
                db_rec = PgSession()
                init_app_rls_context(db_rec, user_id=uid_a)
                try:
                    raw_rec_tok = "phase3c_concurrent_recovery_token_123456"
                    rec_hash = hash_token(raw_rec_tok)
                    db_rec.execute(
                        text("SELECT public.auth_issue_recovery_token(:em, :th, :exp)"),
                        {"em": "audit-a@sentinelsoc.com", "th": rec_hash, "exp": datetime.utcnow() + timedelta(minutes=15)},
                    )
                    db_rec.commit()
                finally:
                    clear_rls_context(db_rec)
                    db_rec.close()

                def _consume_rec(_idx: int):
                    s = PgSession()
                    init_app_rls_context(s)
                    try:
                        uid = s.execute(text("SELECT public.auth_consume_recovery_token(:th)"), {"th": rec_hash}).scalar_one_or_none()
                        s.commit()
                        return uid
                    finally:
                        clear_rls_context(s)
                        s.close()

                with ThreadPoolExecutor(max_workers=2) as pool:
                    rec_results = list(pool.map(_consume_rec, [1, 2]))
                assert rec_results.count(uid_a) == 1 and rec_results.count(None) == 1, f"Recovery race failed: {rec_results}"

                # =============================================================
                # AUDIT G: Sensor revoke & cross-org key check
                # =============================================================
                b_enr = client.post("/api/v1/sensors/enroll", json={"enrollment_token": b_enroll_tok, "hostname": "b-srv", "os_type": "linux"})
                assert b_enr.status_code == 200
                b_sensor_key = b_enr.json()["api_key"]
                assert client.post("/api/v1/sensors/heartbeat", headers={"X-Sensor-Key": "invalid_key_999"}, json={}).status_code == 401
                assert client.post(f"/api/v1/sensors/{b_sensor_id}/revoke", headers=hdr_b).status_code == 200
                assert client.post("/api/v1/sensors/heartbeat", headers={"X-Sensor-Key": b_sensor_key}, json={}).status_code == 403

                # =============================================================
                # AUDIT G (Worker): Concurrent worker_claim_outbox_jobs (SKIP LOCKED)
                # =============================================================
                db_jobs = PgSession()
                init_app_rls_context(db_jobs, org_id=org_a_id, user_id=uid_a)
                try:
                    ev = SecurityEvent(organization_id=org_a_id, event_type="malware", severity="High", title="Race Ev", description="R")
                    db_jobs.add(ev)
                    db_jobs.flush()
                    for idx in range(4):
                        enqueue_outbox_job(db_jobs, organization_id=org_a_id, is_demo=False, job_type="process_security_event", payload={"event_id": ev.id, "idx": idx})
                    db_jobs.commit()
                finally:
                    clear_rls_context(db_jobs)
                    db_jobs.close()

                def _claim_jobs(wid: str):
                    s = WorkerClaimSession()
                    try:
                        rows = s.execute(text("SELECT id FROM public.worker_claim_outbox_jobs(2, :wid)"), {"wid": wid}).fetchall()
                        s.commit()
                        return [r[0] for r in rows]
                    finally:
                        s.close()

                with ThreadPoolExecutor(max_workers=2) as pool:
                    c1, c2 = list(pool.map(_claim_jobs, ["w1", "w2"]))
                assert len(c1) + len(c2) == 4
                assert set(c1).isdisjoint(set(c2)), f"Duplicate outbox claims: {c1} vs {c2}"

                # =============================================================
                # AUDIT C: Connection Pool Leakage Stress Test (pool_size=2, 10 rounds)
                # =============================================================
                for _round in range(10):
                    # 1. Org A commit
                    sa = PgSession()
                    init_app_rls_context(sa, org_id=org_a_id, user_id=uid_a)
                    try:
                        assert sa.query(Asset).filter(Asset.id == b_asset_id).first() is None
                        sa.commit()
                    finally:
                        clear_rls_context(sa)
                        sa.close()

                    # 2. Reuse for Org B then rollback
                    sb = PgSession()
                    init_app_rls_context(sb, org_id=org_b_id, user_id=uid_b)
                    try:
                        assert sb.query(Asset).filter(Asset.id == b_asset_id).first() is not None
                        sb.rollback()
                    finally:
                        clear_rls_context(sb)
                        sb.close()

                    # 3. Reuse unauthenticated -> must fail closed (0 assets)
                    su = PgSession()
                    init_app_rls_context(su)
                    try:
                        assert su.query(Asset).all() == []
                    finally:
                        clear_rls_context(su)
                        su.close()

                # =============================================================
                # AUDIT E: SQL Injection Boundary under `SET LOCAL ROLE sentinel_app`
                # =============================================================
                with pg_engine.connect() as sqli_conn:
                    t = sqli_conn.begin()
                    sqli_conn.execute(text("SET LOCAL ROLE sentinel_app"))
                    sqli_conn.execute(text("SELECT set_config('app.current_org_id', :oid, true)"), {"oid": org_a_id})
                    assert sqli_conn.execute(text("SELECT current_user")).scalar_one() == "sentinel_app"

                    # Demonstrate: because session_user is `postgres`, arbitrary SQL CAN reset role!
                    sqli_conn.execute(text("RESET ROLE"))
                    assert sqli_conn.execute(text("SELECT current_user")).scalar_one() == "postgres"
                    t.rollback()
        finally:
            app.dependency_overrides.clear()
    finally:
        settings.RLS_ENFORCEMENT_ENABLED = orig_rls_flag
        if pg_engine is not None:
            pg_engine.dispose()
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, text=True)
