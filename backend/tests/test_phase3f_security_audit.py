"""Phase 3F independent PostgreSQL security, role-boundary, and SECURITY DEFINER audit tests."""
from __future__ import annotations

import os
import subprocess
import uuid
import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import sessionmaker

from backend.app.config import settings
from backend.app.core.rls_context import apply_rls_on_begin, clear_rls_context, init_app_rls_context
from backend.app.core.rls_sql import APP_HELPER_FUNCTION_NAMES, HELPER_FUNCTION_NAMES, WORKER_HELPER_FUNCTION_NAMES, apply_rls_architecture


def _local_pg_available() -> bool:
    try:
        res = subprocess.run(
            ["psql", "-U", "postgres", "-h", "127.0.0.1", "-Atc", "SELECT 1;"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return res.returncode == 0 and res.stdout.strip() == "1"
    except Exception:
        return False


@pytest.mark.skipif(not _local_pg_available(), reason="Local PostgreSQL instance on 127.0.0.1:5432 unavailable")
def test_phase3f_security_definer_and_role_boundaries(monkeypatch):
    suffix = uuid.uuid4().hex[:8]
    db_name = f"sentinel_p3f_audit_{suffix}"
    r_app = f"p3f_app_{suffix}"
    r_runtime = f"p3f_runtime_{suffix}"
    r_migrator = f"p3f_migrator_{suffix}"
    r_backup = f"p3f_backup_{suffix}"

    # Use standard Sentinel role names only if they don't already exist on the local cluster
    # so we never interfere with any existing local setup.
    admin_root_url = "postgresql+psycopg2://postgres@127.0.0.1:5432/postgres"
    root_engine = create_engine(admin_root_url, isolation_level="AUTOCOMMIT")

    with root_engine.connect() as conn:
        existing_roles = {
            row[0]
            for row in conn.execute(
                text(
                    "SELECT rolname FROM pg_roles WHERE rolname IN "
                    "('sentinel_app', 'sentinel_runtime', 'sentinel_migrator', 'sentinel_backup_ro')"
                )
            ).fetchall()
        }
    use_canonical_roles = len(existing_roles) == 0
    if not use_canonical_roles:
        pytest.skip("Canonical sentinel_* roles already exist on local PostgreSQL cluster; skipping cluster-global role test.")

    runtime_pw = f"rt_{uuid.uuid4().hex}"
    migrator_pw = f"mg_{uuid.uuid4().hex}"

    admin_db_engine = None
    migrator_engine = None
    runtime_engine = None
    backup_engine = None
    orig_rls_flag = settings.RLS_ENFORCEMENT_ENABLED

    try:
        with root_engine.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{db_name}"'))

        admin_db_url = f"postgresql+psycopg2://postgres@127.0.0.1:5432/{db_name}"
        migrator_url = f"postgresql+psycopg2://sentinel_migrator:{migrator_pw}@127.0.0.1:5432/{db_name}"
        runtime_url = f"postgresql+psycopg2://sentinel_runtime:{runtime_pw}@127.0.0.1:5432/{db_name}"

        admin_db_engine = create_engine(admin_db_url, pool_size=2, max_overflow=0)
        with admin_db_engine.begin() as conn:
            conn.execute(
                text(
                    f"""
                    CREATE ROLE sentinel_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
                    CREATE ROLE sentinel_runtime LOGIN PASSWORD '{runtime_pw}'
                      NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
                    CREATE ROLE sentinel_migrator LOGIN PASSWORD '{migrator_pw}'
                      NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
                    CREATE ROLE sentinel_backup_ro NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS;

                    REVOKE CREATE, USAGE ON SCHEMA public FROM PUBLIC;
                    GRANT USAGE ON SCHEMA public TO sentinel_runtime;
                    GRANT USAGE ON SCHEMA public TO sentinel_app;
                    GRANT USAGE, CREATE ON SCHEMA public TO sentinel_migrator;
                    GRANT USAGE ON SCHEMA public TO sentinel_backup_ro;

                    GRANT sentinel_app TO sentinel_runtime WITH INHERIT FALSE, SET TRUE;
                    GRANT sentinel_app TO sentinel_migrator WITH INHERIT FALSE, SET TRUE;
                    """
                )
            )

        # Run Alembic upgrade head as sentinel_migrator (Option 2)
        repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        alembic_exe = os.path.join(repo_root, ".venv", "Scripts", "alembic.exe")
        subprocess.run(
            [alembic_exe, "upgrade", "head"],
            cwd=repo_root,
            env={
                **os.environ,
                "MIGRATION_DATABASE_URL": f"postgresql://sentinel_migrator:{migrator_pw}@127.0.0.1:5432/{db_name}",
                "DATABASE_URL": f"postgresql://sentinel_runtime:{runtime_pw}@127.0.0.1:5432/{db_name}",
            },
            check=True,
            capture_output=True,
            text=True,
        )

        migrator_engine = create_engine(migrator_url, pool_size=2, max_overflow=0)
        apply_rls_architecture(migrator_engine)

        # Grant backup_ro read-only access just as provision_pg17_roles.sql does post-migration
        with admin_db_engine.begin() as conn:
            conn.execute(
                text(
                    """
                    GRANT SELECT ON ALL TABLES IN SCHEMA public TO sentinel_backup_ro;
                    GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO sentinel_backup_ro;
                    """
                )
            )

        # 1. Verify all 16 SECURITY DEFINER functions & privilege boundaries
        with migrator_engine.connect() as mconn:
            for sig in HELPER_FUNCTION_NAMES:
                fn_name = sig.split("(")[0]
                row = mconn.execute(
                    text(
                        "SELECT p.prosecdef, p.proconfig, pg_get_userbyid(p.proowner) "
                        "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
                        "WHERE n.nspname = 'public' AND p.proname = :fn"
                    ),
                    {"fn": fn_name},
                ).fetchone()
                assert row is not None, f"Missing function {fn_name}"
                assert row[0] is True, f"{fn_name} is not SECURITY DEFINER"
                assert any("search_path=public, pg_catalog" in c for c in (row[1] or [])), (
                    f"{fn_name} missing fixed search_path: {row[1]}"
                )
                assert row[2] == "sentinel_migrator", f"{fn_name} unexpected owner: {row[2]}"

                assert not mconn.execute(
                    text("SELECT has_function_privilege('public', :sig, 'EXECUTE')"),
                    {"sig": sig},
                ).scalar_one()
                assert not mconn.execute(
                    text("SELECT has_function_privilege('sentinel_runtime', :sig, 'EXECUTE')"),
                    {"sig": sig},
                ).scalar_one()
                assert not mconn.execute(
                    text("SELECT has_function_privilege('sentinel_backup_ro', :sig, 'EXECUTE')"),
                    {"sig": sig},
                ).scalar_one()
                if sig in APP_HELPER_FUNCTION_NAMES:
                    assert mconn.execute(
                        text("SELECT has_function_privilege('sentinel_app', :sig, 'EXECUTE')"),
                        {"sig": sig},
                    ).scalar_one()
                elif sig in WORKER_HELPER_FUNCTION_NAMES:
                    assert not mconn.execute(
                        text("SELECT has_function_privilege('sentinel_app', :sig, 'EXECUTE')"),
                        {"sig": sig},
                    ).scalar_one()

        # 2. Verify runtime role isolation & anti-escalation
        runtime_engine = create_engine(runtime_url, pool_size=2, max_overflow=0)
        with runtime_engine.connect() as rconn:
            for forbidden_role in ("postgres", "sentinel_migrator", "sentinel_backup_ro"):
                t = rconn.begin()
                with pytest.raises(ProgrammingError):
                    rconn.execute(text(f"SET ROLE {forbidden_role}"))
                t.rollback()

            # Verify sentinel_app cannot create objects in public (no search_path shadowing)
            t = rconn.begin()
            rconn.execute(text("SET LOCAL ROLE sentinel_app"))
            with pytest.raises(ProgrammingError):
                rconn.execute(text("CREATE FUNCTION public.lower(text) RETURNS text AS $$ SELECT 'pwned' $$ LANGUAGE sql"))
            t.rollback()

        # 3. Verify sentinel_backup_ro has SELECT + BYPASSRLS and ZERO write/DDL/EXECUTE
        with admin_db_engine.connect() as aconn:
            for stmt in (
                "DELETE FROM public.organizations",
                "CREATE TABLE public.backup_evil (id int)",
                "SELECT public.auth_lookup_user_for_login('a@b.com')",
            ):
                t = aconn.begin()
                aconn.execute(text("SET LOCAL ROLE sentinel_backup_ro"))
                with pytest.raises(ProgrammingError):
                    aconn.execute(text(stmt))
                t.rollback()

        # 4. Verify cross-tenant RLS isolation under sentinel_app
        org_a = str(uuid.uuid4())
        org_b = str(uuid.uuid4())
        with migrator_engine.begin() as mconn:
            mconn.execute(
                text(
                    "INSERT INTO public.organizations (id, name, slug, account_type, is_active, created_at, updated_at) "
                    "VALUES (:id, :name, :slug, 'organization', true, timezone('utc', now()), timezone('utc', now()))"
                ),
                [
                    {"id": org_a, "name": "Org A", "slug": f"org-a-{suffix}"},
                    {"id": org_b, "name": "Org B", "slug": f"org-b-{suffix}"},
                ],
            )
            mconn.execute(
                text(
                    "INSERT INTO public.assets (id, organization_id, hostname, os_family, asset_type, health_status, risk_level, risk_score, is_demo, last_seen, created_at, updated_at) "
                    "VALUES (:id, :org_id, :host, 'Linux', 'Server', 'online', 'Low', 10, false, timezone('utc', now()), timezone('utc', now()), timezone('utc', now()))"
                ),
                [
                    {"id": str(uuid.uuid4()), "org_id": org_a, "host": "host-a"},
                    {"id": str(uuid.uuid4()), "org_id": org_b, "host": "host-b"},
                ],
            )

        monkeypatch.setattr(settings, "RLS_ENFORCEMENT_ENABLED", True)
        RuntimeSession = sessionmaker(autocommit=False, autoflush=False, bind=runtime_engine)
        event.listen(RuntimeSession, "after_begin", apply_rls_on_begin)

        # Unscoped session -> 0 assets
        s_none = RuntimeSession()
        init_app_rls_context(s_none)
        try:
            assert s_none.execute(text("SELECT COUNT(*) FROM public.assets")).scalar_one() == 0
        finally:
            clear_rls_context(s_none)
            s_none.close()

        # Org A scoped session -> only host-a
        s_a = RuntimeSession()
        init_app_rls_context(s_a, org_id=org_a)
        try:
            rows = s_a.execute(text("SELECT hostname FROM public.assets")).fetchall()
            assert [r[0] for r in rows] == ["host-a"]
            # Cannot update Org B's asset
            res = s_a.execute(text("UPDATE public.assets SET hostname = 'pwned' WHERE organization_id = :b"), {"b": org_b})
            assert res.rowcount == 0
            s_a.commit()
        finally:
            clear_rls_context(s_a)
            s_a.close()

    finally:
        settings.RLS_ENFORCEMENT_ENABLED = orig_rls_flag
        for eng in (backup_engine, runtime_engine, migrator_engine, admin_db_engine):
            if eng is not None:
                eng.dispose()
        with root_engine.connect() as conn:
            conn.execute(
                text(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = :db AND pid <> pg_backend_pid()"
                ),
                {"db": db_name},
            )
            conn.execute(text(f'DROP DATABASE IF EXISTS "{db_name}"'))
            if use_canonical_roles:
                for role in ("sentinel_runtime", "sentinel_migrator", "sentinel_backup_ro", "sentinel_app"):
                    conn.execute(text(f'DROP ROLE IF EXISTS "{role}"'))
        root_engine.dispose()


@pytest.mark.skipif(not _local_pg_available(), reason="Local PostgreSQL instance on 127.0.0.1:5432 unavailable")
def test_phase3f_backup_and_restore_readiness(tmp_path):
    """Verify Fernet-encrypted pg_dump (including sentinel_backup_ro BYPASSRLS) and transactional pg_restore."""
    import glob
    from cryptography.fernet import Fernet

    suffix = uuid.uuid4().hex[:8]
    src_db = f"sentinel_p3f_bak_src_{suffix}"
    dst_db = f"sentinel_p3f_bak_dst_{suffix}"
    root_engine = create_engine("postgresql+psycopg2://postgres@127.0.0.1:5432/postgres", isolation_level="AUTOCOMMIT")
    repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    backup_ps1 = os.path.join(repo_root, "scripts", "staging_db_backup.ps1")
    restore_ps1 = os.path.join(repo_root, "scripts", "staging_db_restore.ps1")
    alembic_exe = os.path.join(repo_root, ".venv", "Scripts", "alembic.exe")

    with root_engine.connect() as conn:
        existing_roles = {
            row[0]
            for row in conn.execute(
                text("SELECT rolname FROM pg_roles WHERE rolname IN ('sentinel_app', 'sentinel_backup_ro')")
            ).fetchall()
        }
    if existing_roles:
        pytest.skip("Canonical sentinel roles already exist on local PostgreSQL cluster.")

    src_engine = None
    dst_engine = None
    try:
        with root_engine.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{src_db}"'))
            conn.execute(text(f'CREATE DATABASE "{dst_db}"'))

        src_url = f"postgresql://postgres@127.0.0.1:5432/{src_db}"
        dst_url = f"postgresql://postgres@127.0.0.1:5432/{dst_db}"

        subprocess.run(
            [alembic_exe, "upgrade", "head"],
            cwd=repo_root,
            env={**os.environ, "MIGRATION_DATABASE_URL": src_url, "DATABASE_URL": src_url},
            check=True,
            capture_output=True,
            text=True,
        )

        src_engine = create_engine(f"postgresql+psycopg2://postgres@127.0.0.1:5432/{src_db}")
        apply_rls_architecture(src_engine)
        org_id = str(uuid.uuid4())
        with src_engine.begin() as conn:
            conn.execute(
                text(
                    "CREATE ROLE sentinel_backup_ro NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS; "
                    "GRANT USAGE ON SCHEMA public TO sentinel_backup_ro; "
                    "GRANT SELECT ON ALL TABLES IN SCHEMA public TO sentinel_backup_ro; "
                    "GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO sentinel_backup_ro;"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO public.organizations (id, name, slug, account_type, is_active, created_at, updated_at) "
                    "VALUES (:id, 'Backup Org', :slug, 'organization', true, timezone('utc', now()), timezone('utc', now()))"
                ),
                {"id": org_id, "slug": f"bak-org-{suffix}"},
            )

        # 1. Verify pg_dump --role=sentinel_backup_ro succeeds with RLS enabled on all tables
        ro_dump = tmp_path / "ro_check.dump"
        ro_res = subprocess.run(
            ["pg_dump", src_url, "--role=sentinel_backup_ro", "-Fc", "--schema=public", "--no-owner", "--no-acl", "-f", str(ro_dump)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert ro_res.returncode == 0, f"pg_dump --role=sentinel_backup_ro failed: {ro_res.stderr}"
        assert ro_dump.stat().st_size > 0
        ro_dump.unlink()

        # 2. Run staging_db_backup.ps1 (encrypted + SHA-256 + pg_restore --list)
        key = Fernet.generate_key().decode("utf-8")
        bak_env = {**os.environ, "STAGING_DATABASE_URL": src_url, "BACKUP_FERNET_KEY": key}
        r_bak = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", backup_ps1, "-OutDir", str(tmp_path), "-AllowInsecureLocalTest"],
            env=bak_env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert r_bak.returncode == 0, f"staging_db_backup.ps1 failed: {r_bak.stdout}\n{r_bak.stderr}"
        enc_files = glob.glob(str(tmp_path / "*.dump.enc"))
        assert len(enc_files) == 1

        # 3. Run staging_db_restore.ps1 into dst_db
        res_env = {**os.environ, "STAGING_DATABASE_URL": dst_url, "BACKUP_FERNET_KEY": key}
        r_res = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", restore_ps1, "-EncryptedDumpPath", enc_files[0], "-ConfirmDestructiveRestore", "-AllowInsecureLocalTest"],
            env=res_env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert r_res.returncode == 0, f"staging_db_restore.ps1 failed: {r_res.stdout}\n{r_res.stderr}"

        # 4. Verify restored schema (64 tables) & data integrity
        dst_engine = create_engine(f"postgresql+psycopg2://postgres@127.0.0.1:5432/{dst_db}")
        with dst_engine.connect() as conn:
            tbl_count = conn.execute(
                text("SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE'")
            ).scalar_one()
            assert tbl_count == 64, f"Expected 64 restored tables, got {tbl_count}"
            restored_org = conn.execute(
                text("SELECT name FROM public.organizations WHERE id = :id"),
                {"id": org_id},
            ).scalar_one()
            assert restored_org == "Backup Org"
    finally:
        for eng in (src_engine, dst_engine):
            if eng is not None:
                eng.dispose()
        with root_engine.connect() as conn:
            for db in (src_db, dst_db):
                conn.execute(
                    text("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = :db AND pid <> pg_backend_pid()"),
                    {"db": db},
                )
                conn.execute(text(f'DROP DATABASE IF EXISTS "{db}"'))
            for role in ("sentinel_backup_ro", "sentinel_app"):
                conn.execute(text(f'DROP ROLE IF EXISTS "{role}"'))
        root_engine.dispose()


def test_phase3f_r2_alembic_refuses_runtime_fallback_and_render_isolation():
    """R2: Alembic must fail closed without MIGRATION_DATABASE_URL in non-dev/RLS modes, and render.yaml must not run preDeploy migrations."""
    repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    alembic_exe = os.path.join(repo_root, ".venv", "Scripts", "alembic.exe")

    # 1. Alembic refuses to fall back to DATABASE_URL when RLS_ENFORCEMENT_ENABLED=true and MIGRATION_DATABASE_URL is unset
    env_rls = {
        k: v for k, v in os.environ.items() if k != "MIGRATION_DATABASE_URL"
    }
    env_rls["RLS_ENFORCEMENT_ENABLED"] = "true"
    env_rls["DATABASE_URL"] = "postgresql://sentinel_runtime:irrelevant@127.0.0.1:5432/nonexistent"
    res_rls = subprocess.run(
        [alembic_exe, "current"],
        cwd=repo_root,
        env=env_rls,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res_rls.returncode != 0
    assert "MIGRATION_DATABASE_URL" in (res_rls.stdout + res_rls.stderr)

    # 2. Alembic refuses to fall back to DATABASE_URL when ENVIRONMENT=production and MIGRATION_DATABASE_URL is unset
    env_prod = {
        k: v for k, v in os.environ.items() if k != "MIGRATION_DATABASE_URL"
    }
    env_prod["ENVIRONMENT"] = "production"
    env_prod["SECRET_KEY"] = "a" * 64
    env_prod["INITIAL_ADMIN_PASSWORD"] = "StrongTestAdminPassword!1234"
    env_prod["BACKEND_CORS_ORIGINS"] = "https://app.example.com"
    env_prod["DATABASE_URL"] = "postgresql://sentinel_runtime:irrelevant@127.0.0.1:5432/nonexistent"
    res_prod = subprocess.run(
        [alembic_exe, "current"],
        cwd=repo_root,
        env=env_prod,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res_prod.returncode != 0
    assert "MIGRATION_DATABASE_URL" in (res_prod.stdout + res_prod.stderr)

    # 3. render.yaml must not define preDeployCommand or expose MIGRATION_DATABASE_URL to web runtime
    with open(os.path.join(repo_root, "render.yaml"), "r", encoding="utf-8") as f:
        active_lines = "\n".join(
            line for line in f.read().splitlines() if not line.lstrip().startswith("#")
        )
    assert "preDeployCommand" not in active_lines
    assert "MIGRATION_DATABASE_URL" not in active_lines


def test_phase3f_r4_restore_rejects_tampered_checksum_and_wrong_key(tmp_path):
    """R4: staging_db_restore.ps1 must fail closed on SHA-256 mismatch or wrong Fernet key before touching DB."""
    from cryptography.fernet import Fernet

    repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    restore_ps1 = os.path.join(repo_root, "scripts", "staging_db_restore.ps1")

    key1 = Fernet.generate_key().decode("utf-8")
    key2 = Fernet.generate_key().decode("utf-8")
    enc_file = tmp_path / "tampered.dump.enc"
    enc_file.write_bytes(Fernet(key1.encode("utf-8")).encrypt(b"dummy-payload"))
    sha_file = tmp_path / "tampered.dump.enc.sha256"
    sha_file.write_text("0" * 64 + "  tampered.dump.enc\n", encoding="utf-8")

    env_bad_sha = {
        **os.environ,
        "STAGING_DATABASE_URL": "postgresql://postgres@127.0.0.1:5432/custom_nonexistent_db",
        "BACKUP_FERNET_KEY": key1,
    }
    r1 = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", restore_ps1, "-EncryptedDumpPath", str(enc_file), "-ConfirmDestructiveRestore", "-AllowInsecureLocalTest"],
        env=env_bad_sha,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r1.returncode != 0
    assert "CHECKSUM MISMATCH" in (r1.stdout + r1.stderr)

    # Fix SHA-256, test wrong key
    import hashlib
    sha_file.write_text(f"{hashlib.sha256(enc_file.read_bytes()).hexdigest()}  tampered.dump.enc\n", encoding="utf-8")
    env_bad_key = {**env_bad_sha, "BACKUP_FERNET_KEY": key2}
    r2 = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", restore_ps1, "-EncryptedDumpPath", str(enc_file), "-ConfirmDestructiveRestore", "-AllowInsecureLocalTest"],
        env=env_bad_key,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r2.returncode != 0
    assert "DECRYPTION FAILED" in (r2.stdout + r2.stderr)



