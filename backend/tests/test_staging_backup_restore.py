"""Automated unit and disposable PostgreSQL 16 integration tests for staging backup/restore scripts."""
from __future__ import annotations

import glob
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKUP_SCRIPT = REPO_ROOT / "scripts" / "staging_db_backup.ps1"
RESTORE_SCRIPT = REPO_ROOT / "scripts" / "staging_db_restore.ps1"


def _run_ps(script: Path, args: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    cmd = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script), *args]
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=120)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _docker_and_pg_tools_available() -> bool:
    if not all(shutil.which(x) for x in ("powershell", "docker", "pg_dump", "pg_restore", "psql")):
        return False
    res = subprocess.run(["docker", "info"], capture_output=True, text=True, timeout=15)
    return res.returncode == 0


def test_backup_and_restore_reject_invalid_targets(tmp_path: Path):
    if not shutil.which("powershell"):
        pytest.skip("PowerShell not available")

    key = Fernet.generate_key().decode("utf-8")
    dummy_enc = tmp_path / "dummy.dump.enc"
    dummy_enc.write_bytes(b"encrypted-placeholder")
    (tmp_path / "dummy.dump.enc.sha256").write_text("0" * 64 + "  dummy.dump.enc\n", encoding="utf-8")

    base_env = os.environ.copy()
    base_env["BACKUP_FERNET_KEY"] = key

    # 1. SQLite target rejected by backup and restore
    env_sqlite = {**base_env, "STAGING_DATABASE_URL": "sqlite:///./sentinel.db"}
    r_bak = _run_ps(BACKUP_SCRIPT, ["-OutDir", str(tmp_path)], env_sqlite)
    assert r_bak.returncode != 0
    assert "SQLite" in (r_bak.stdout + r_bak.stderr)

    r_res = _run_ps(RESTORE_SCRIPT, ["-EncryptedDumpPath", str(dummy_enc), "-ConfirmDestructiveRestore"], env_sqlite)
    assert r_res.returncode != 0
    assert "SQLite" in (r_res.stdout + r_res.stderr)

    # 2. Protected database names rejected by restore
    for protected_db in ("postgres", "sentinel_dev", "sentinel_test_pg", "development", "dev"):
        env_prot = {
            **base_env,
            "STAGING_DATABASE_URL": f"postgresql://user:pass@remote.example.com:5432/{protected_db}?sslmode=require",
        }
        r_prot = _run_ps(RESTORE_SCRIPT, ["-EncryptedDumpPath", str(dummy_enc), "-ConfirmDestructiveRestore"], env_prot)
        assert r_prot.returncode != 0
        assert "protected" in (r_prot.stdout + r_prot.stderr).lower()

    # 3. Remote target without sslmode=require rejected
    env_no_ssl = {**base_env, "STAGING_DATABASE_URL": "postgresql://user:pass@remote.example.com:5432/neondb"}
    r_ssl = _run_ps(RESTORE_SCRIPT, ["-EncryptedDumpPath", str(dummy_enc), "-ConfirmDestructiveRestore"], env_no_ssl)
    assert r_ssl.returncode != 0
    assert "sslmode=require" in (r_ssl.stdout + r_ssl.stderr)

    # 4. Localhost without -AllowInsecureLocalTest rejected
    env_local = {**base_env, "STAGING_DATABASE_URL": "postgresql://user:pass@127.0.0.1:5432/customdb"}
    r_loc = _run_ps(RESTORE_SCRIPT, ["-EncryptedDumpPath", str(dummy_enc), "-ConfirmDestructiveRestore"], env_local)
    assert r_loc.returncode != 0
    assert "AllowInsecureLocalTest" in (r_loc.stdout + r_loc.stderr)


@pytest.mark.skipif(not _docker_and_pg_tools_available(), reason="Docker or PostgreSQL CLI tools unavailable")
def test_disposable_postgres16_backup_verify_and_transactional_restore(tmp_path: Path):
    port = _find_free_port()
    container_name = f"sentinel_pg16_bak_test_{port}"
    pg_user = "sentinel_test"
    pg_pass = "test_only_pw_123"
    src_db = "src_staging_test"
    dst_db = "dst_staging_test"

    subprocess.run(
        [
            "docker", "run", "-d", "--rm",
            "--name", container_name,
            "-e", f"POSTGRES_USER={pg_user}",
            "-e", f"POSTGRES_PASSWORD={pg_pass}",
            "-e", f"POSTGRES_DB={src_db}",
            "-p", f"127.0.0.1:{port}:5432",
            "postgres:16-alpine",
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    try:
        src_url = f"postgresql://{pg_user}:{pg_pass}@127.0.0.1:{port}/{src_db}"
        dst_url = f"postgresql://{pg_user}:{pg_pass}@127.0.0.1:{port}/{dst_db}"

        # Wait for PostgreSQL 16 TCP readiness on host port
        for _ in range(40):
            ready = subprocess.run(
                ["psql", src_url, "-Atc", "SELECT 1;"],
                capture_output=True,
                text=True,
            )
            if ready.returncode == 0:
                break
            time.sleep(0.5)
        else:
            pytest.fail("Disposable postgres:16-alpine container did not become ready in time")

        # Create second disposable target database
        subprocess.run(
            ["psql", src_url, "-v", "ON_ERROR_STOP=1", "-c", f"CREATE DATABASE {dst_db};"],
            check=True,
            capture_output=True,
            text=True,
        )

        # Run full Alembic schema migrations to head on src_db and insert representative synthetic rows
        alembic_exe = REPO_ROOT / ".venv" / "Scripts" / "alembic.exe"
        env_src_mig = {**os.environ, "MIGRATION_DATABASE_URL": src_url, "DATABASE_URL": src_url}
        subprocess.run([str(alembic_exe), "upgrade", "head"], cwd=str(REPO_ROOT), env=env_src_mig, check=True, capture_output=True, text=True)

        subprocess.run(
            [
                "psql", src_url, "-v", "ON_ERROR_STOP=1",
                "-c",
                "INSERT INTO organizations (id, name, slug, is_active, account_type, demo_mode_enabled, retention_days_events, retention_days_audit, retention_days_notifications, created_at, updated_at) "
                "VALUES ('11111111-1111-1111-1111-111111111111', 'Backup Test Org', 'backup-test-org', true, 'organization', false, 90, 365, 90, NOW(), NOW()); "
                "INSERT INTO users (id, email, hashed_password, full_name, is_active, is_platform_admin, must_change_password, account_type, mfa_enabled, created_at, updated_at) "
                "VALUES ('22222222-2222-2222-2222-222222222222', 'fk-test@example.com', 'not-a-real-hash', 'FK Test User', true, false, false, 'organization', false, NOW(), NOW()); "
                "INSERT INTO organization_memberships (id, user_id, organization_id, role, created_at) "
                "VALUES ('33333333-3333-3333-3333-333333333333', '22222222-2222-2222-2222-222222222222', '11111111-1111-1111-1111-111111111111', 'Owner', NOW());",
            ],
            check=True,
            capture_output=True,
            text=True,
        )

        # 1. Generate verified encrypted backup
        fernet_key = Fernet.generate_key().decode("utf-8")
        out_dir = tmp_path / "backups"
        env_bak = {**os.environ, "STAGING_DATABASE_URL": src_url, "BACKUP_FERNET_KEY": fernet_key}
        r_bak = _run_ps(BACKUP_SCRIPT, ["-OutDir", str(out_dir), "-AllowInsecureLocalTest"], env_bak)
        assert r_bak.returncode == 0, f"Backup failed: {r_bak.stdout}\n{r_bak.stderr}"
        assert pg_pass not in (r_bak.stdout + r_bak.stderr)
        assert fernet_key not in (r_bak.stdout + r_bak.stderr)

        enc_files = list(out_dir.glob("*.dump.enc"))
        sha_files = list(out_dir.glob("*.dump.enc.sha256"))
        assert len(enc_files) == 1 and len(sha_files) == 1
        enc_path = enc_files[0]
        sha_path = sha_files[0]

        # Confirm zero leftover plaintext temp directories
        assert not glob.glob(os.path.join(os.environ.get("TEMP", ""), "sentinel_backup_*"))

        # 2. Negative check: wrong Fernet key
        wrong_key = Fernet.generate_key().decode("utf-8")
        env_wrong_key = {**os.environ, "STAGING_DATABASE_URL": dst_url, "BACKUP_FERNET_KEY": wrong_key}
        r_wk = _run_ps(RESTORE_SCRIPT, ["-EncryptedDumpPath", str(enc_path), "-ConfirmDestructiveRestore", "-AllowInsecureLocalTest"], env_wrong_key)
        assert r_wk.returncode != 0
        assert "DECRYPTION FAILED" in (r_wk.stdout + r_wk.stderr)
        assert wrong_key not in (r_wk.stdout + r_wk.stderr)

        # 3. Negative check: checksum mismatch
        bad_sha = tmp_path / "bad.sha256"
        bad_sha.write_text("a" * 64 + f"  {enc_path.name}\n", encoding="utf-8")
        env_dst = {**os.environ, "STAGING_DATABASE_URL": dst_url, "BACKUP_FERNET_KEY": fernet_key}
        r_cs = _run_ps(RESTORE_SCRIPT, ["-EncryptedDumpPath", str(enc_path), "-ChecksumPath", str(bad_sha), "-ConfirmDestructiveRestore", "-AllowInsecureLocalTest"], env_dst)
        assert r_cs.returncode != 0
        assert "CHECKSUM MISMATCH" in (r_cs.stdout + r_cs.stderr)

        # 4. Negative check: corrupted encrypted archive (with matching checksum for the corrupted bytes)
        corrupt_enc = tmp_path / "corrupt.dump.enc"
        corrupt_bytes = enc_path.read_bytes()[:-16] + b"\x00" * 16
        corrupt_enc.write_bytes(corrupt_bytes)
        import hashlib
        corrupt_sha = tmp_path / "corrupt.dump.enc.sha256"
        corrupt_sha.write_text(f"{hashlib.sha256(corrupt_bytes).hexdigest()}  {corrupt_enc.name}\n", encoding="utf-8")
        r_cor = _run_ps(RESTORE_SCRIPT, ["-EncryptedDumpPath", str(corrupt_enc), "-ConfirmDestructiveRestore", "-AllowInsecureLocalTest"], env_dst)
        assert r_cor.returncode != 0
        assert "DECRYPTION FAILED" in (r_cor.stdout + r_cor.stderr)

        # 5. Negative check: aborted confirmation leaves dst_db untouched
        subprocess.run(["psql", dst_url, "-v", "ON_ERROR_STOP=1", "-c", "CREATE TABLE sentinel_marker (id INT PRIMARY KEY);"], check=True, capture_output=True)
        r_abort = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(RESTORE_SCRIPT), "-EncryptedDumpPath", str(enc_path), "-AllowInsecureLocalTest"],
            input="NO\n",
            env=env_dst,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert r_abort.returncode != 0
        marker_exists = subprocess.run(["psql", dst_url, "-Atc", "SELECT to_regclass('public.sentinel_marker') IS NOT NULL;"], capture_output=True, text=True, check=True).stdout.strip()
        assert marker_exists == "t"

        # 6. Negative check: mid-restore SQL failure rolls back transactionally without partial state
        subprocess.run(
            [
                "psql", dst_url, "-v", "ON_ERROR_STOP=1",
                "-c",
                "CREATE TABLE ai_usage_records (id VARCHAR(36) PRIMARY KEY); "
                "CREATE TABLE organizations (id VARCHAR(36) PRIMARY KEY, slug VARCHAR(100) NOT NULL); "
                "INSERT INTO organizations (id, slug) VALUES ('99999999-9999-9999-9999-999999999999', 'keep-me'); "
                "CREATE TABLE existing_guard (id INT PRIMARY KEY, org_id VARCHAR(36) REFERENCES organizations(id) ON DELETE RESTRICT); "
                "INSERT INTO existing_guard (id, org_id) VALUES (1, '99999999-9999-9999-9999-999999999999');",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        r_mid_fail = _run_ps(RESTORE_SCRIPT, ["-EncryptedDumpPath", str(enc_path), "-ConfirmDestructiveRestore", "-AllowInsecureLocalTest"], env_dst)
        assert r_mid_fail.returncode != 0
        assert not glob.glob(os.path.join(os.environ.get("TEMP", ""), "sentinel_restore_*"))
        # Earlier DROP TABLE ai_usage_records must have rolled back and existing org row must be intact
        ai_usage_exists = subprocess.run(["psql", dst_url, "-Atc", "SELECT to_regclass('public.ai_usage_records') IS NOT NULL;"], capture_output=True, text=True, check=True).stdout.strip()
        assert ai_usage_exists == "t"
        kept_slug = subprocess.run(["psql", dst_url, "-Atc", "SELECT slug FROM organizations WHERE id='99999999-9999-9999-9999-999999999999';"], capture_output=True, text=True, check=True).stdout.strip()
        assert kept_slug == "keep-me"
        subprocess.run(["psql", dst_url, "-v", "ON_ERROR_STOP=1", "-c", "DROP TABLE existing_guard;"], check=True, capture_output=True, text=True)

        # 7. Successful transactional restore into dst_db
        r_ok = _run_ps(RESTORE_SCRIPT, ["-EncryptedDumpPath", str(enc_path), "-ConfirmDestructiveRestore", "-AllowInsecureLocalTest"], env_dst)
        assert r_ok.returncode == 0, f"Restore failed: {r_ok.stdout}\n{r_ok.stderr}"
        assert pg_pass not in (r_ok.stdout + r_ok.stderr)
        assert fernet_key not in (r_ok.stdout + r_ok.stderr)

        # Verify zero leftover plaintext restore temp directories
        assert not glob.glob(os.path.join(os.environ.get("TEMP", ""), "sentinel_restore_*"))

        # Verify restored Alembic revision, parent/child rows, FKs, indexes, and constraints
        restored_rev = subprocess.run(["psql", dst_url, "-Atc", "SELECT version_num FROM alembic_version;"], capture_output=True, text=True, check=True).stdout.strip()
        assert restored_rev == "a2b3c4d5e6f8"

        org_slug = subprocess.run(["psql", dst_url, "-Atc", "SELECT slug FROM organizations WHERE id='11111111-1111-1111-1111-111111111111';"], capture_output=True, text=True, check=True).stdout.strip()
        assert org_slug == "backup-test-org"

        child_role = subprocess.run(
            ["psql", dst_url, "-Atc", "SELECT m.role FROM organization_memberships m JOIN users u ON u.id = m.user_id JOIN organizations o ON o.id = m.organization_id WHERE o.id='11111111-1111-1111-1111-111111111111';"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        assert child_role == "Owner"

        # Verify FK constraint is enforced on restored DB (orphan membership must fail)
        fk_fail = subprocess.run(
            ["psql", dst_url, "-v", "ON_ERROR_STOP=1", "-c", "INSERT INTO organization_memberships (id, user_id, organization_id, role, created_at) VALUES ('44444444-4444-4444-4444-444444444444', '22222222-2222-2222-2222-222222222222', '00000000-0000-0000-0000-000000000000', 'Viewer', NOW());"],
            capture_output=True, text=True,
        )
        assert fk_fail.returncode != 0

        idx_count = int(subprocess.run(["psql", dst_url, "-Atc", "SELECT count(*) FROM pg_indexes WHERE schemaname='public';"], capture_output=True, text=True, check=True).stdout.strip())
        assert idx_count > 10

        uq_idx_exists = subprocess.run(["psql", dst_url, "-Atc", "SELECT count(*) FROM pg_indexes WHERE schemaname='public' AND indexname='uq_detection_rule_org_code';"], capture_output=True, text=True, check=True).stdout.strip()
        assert int(uq_idx_exists) == 1

        fk_count = int(subprocess.run(["psql", dst_url, "-Atc", "SELECT count(*) FROM pg_constraint WHERE contype='f';"], capture_output=True, text=True, check=True).stdout.strip())
        assert fk_count > 10
    finally:
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, text=True)


def test_verify_pg17_roles_sql_casts_and_uri_username():
    """Ensure verify_pg17_roles.ps1 casts pg_default_acl.defaclobjtype to text and preserves staging username."""
    verifier = REPO_ROOT / "scripts" / "verify_pg17_roles.ps1"
    text = verifier.read_text(encoding="utf-8")
    assert "da.defaclobjtype::text || ':'" in text
    assert "acl.privilege_type::text AS grant_info" in text
    assert "da.defaclobjtype || ':'" not in text

    if shutil.which("powershell"):
        ps_check = (
            f"$t=$null;$e=$null;[System.Management.Automation.Language.Parser]::ParseFile('{verifier}',[ref]$t,[ref]$e)|Out-Null;"
            "if($e.Count -gt 0){exit 1};"
            "$ub=[System.UriBuilder]'postgresql://postgres.ribcfxlaeddfkvghsbpy@aws-1-ap-south-1.pooler.supabase.com:5432/postgres?sslmode=require';"
            "if($ub.UserName -cne 'postgres.ribcfxlaeddfkvghsbpy'){exit 2};"
            "if($ub.Uri.AbsoluteUri -notmatch '^postgresql://postgres\\.ribcfxlaeddfkvghsbpy@'){exit 3}"
        )
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_check],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 0, proc.stderr


def test_provision_pg17_roles_sql_valid_pg_has_role_and_transaction():
    """Ensure provision_pg17_roles.sql uses valid pg_has_role() privileges, pg_auth_members.admin_option, and atomic tx."""
    import re

    sql_path = REPO_ROOT / "scripts" / "provision_pg17_roles.sql"
    sql = sql_path.read_text(encoding="utf-8")

    assert "\\set ON_ERROR_STOP on" in sql
    assert re.search(r"(?m)^\s*BEGIN;", sql)
    assert re.search(r"(?m)^\s*COMMIT;", sql)

    # pg_has_role() only accepts MEMBER, USAGE, SET (never ADMIN)
    priv_matches = re.findall(r"pg_has_role\([^;]+?,\s*'([^']+)'\s*\)", sql)
    assert len(priv_matches) >= 4
    for priv in priv_matches:
        tokens = {p.strip().upper() for p in priv.split(",")}
        assert tokens <= {"MEMBER", "USAGE", "SET"}, f"Invalid pg_has_role privilege: {priv}"

    assert "pg_auth_members" in sql
    assert "am.admin_option = true" in sql
    assert "ALTER DEFAULT PRIVILEGES FOR ROLE sentinel_migrator" not in sql
    assert "GRANT sentinel_migrator TO" not in sql

    # NOSUPERUSER must remain in all 5 CREATE ROLE statements, but never in ALTER ROLE
    create_nosuper = re.findall(r"CREATE ROLE\s+sentinel_\w+[^;]*?NOSUPERUSER", sql, flags=re.DOTALL)
    assert len(create_nosuper) == 5
    alter_nosuper = re.findall(r"ALTER ROLE\s+sentinel_\w+[^;]*?NOSUPERUSER", sql, flags=re.DOTALL)
    assert alter_nosuper == []
    assert "IF v_rolsuper THEN" in sql
    assert "OR r.rolsuper       <> ea.exp_super" in sql


def test_run_provision_pg17_roles_two_stage_and_cleanup():
    """Ensure run_provision_pg17_roles.ps1 runs Stage 2 as sentinel_migrator, fails clearly, and cleans credentials."""
    runner = REPO_ROOT / "scripts" / "run_provision_pg17_roles.ps1"
    text = runner.read_text(encoding="utf-8")

    assert "Get-MigratorStagingUri" in text
    assert "[switch]$Stage2Only" in text
    assert "ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;" in text
    assert "ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON FUNCTIONS FROM PUBLIC;" in text
    assert "ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM PUBLIC;" in text
    assert "ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM PUBLIC;" in text
    assert "ALTER DEFAULT PRIVILEGES REVOKE ALL ON TABLES FROM PUBLIC;" in text
    assert "ALTER DEFAULT PRIVILEGES REVOKE ALL ON SEQUENCES FROM PUBLIC;" in text
    assert "STAGE 2 FAILED" in text
    assert "STAGE 2 INCOMPLETE" in text
    assert "Remove-Item Env:PGPASSWORD" in text
    assert "$s.Dispose()" in text

    # Stage 2 post-condition ordering and fail-closed checks
    idx_on_err = text.index("'\\set ON_ERROR_STOP on'")
    idx_g_fn   = text.index("ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;")
    idx_p_fn   = text.index("ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON FUNCTIONS FROM PUBLIC;")
    idx_tables = text.index("ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM PUBLIC;")
    idx_seqs   = text.index("ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM PUBLIC;")
    idx_g_tbl  = text.index("ALTER DEFAULT PRIVILEGES REVOKE ALL ON TABLES FROM PUBLIC;")
    idx_g_seq  = text.index("ALTER DEFAULT PRIVILEGES REVOKE ALL ON SEQUENCES FROM PUBLIC;")
    idx_post   = text.index("FROM pg_default_acl d")
    idx_commit = text.index("'COMMIT;'")
    assert idx_on_err < idx_g_fn < idx_p_fn < idx_tables < idx_seqs < idx_g_tbl < idx_g_seq < idx_post < idx_commit

    assert "WHERE r.rolname = 'sentinel_migrator'" in text
    assert "AND d.defaclnamespace = 0" in text
    assert "AND d.defaclobjtype = 'f'" in text
    assert "CROSS JOIN LATERAL aclexplode(d.defaclacl) AS acl" in text
    assert "AND (acl.grantee = 0 OR acl.grantee <> d.defaclrole);" in text
    assert "RAISE EXCEPTION" in text
    assert "current_user" in text
    assert "v_diag" in text
    assert "Invoke-PsqlStdin" in text
    assert "$global:LASTEXITCODE = 0" in text
    assert "-v ON_ERROR_STOP=1" in text
    assert "throw \"STAGE 2 FAILED" in text
    assert text.index("Invoke-PsqlStdin -ConnectionUri $migratorUri") < text.index("Write-Host '[PASS] Stage 1")

    if shutil.which("powershell"):
        ps_check = (
            f"$t=$null;$e=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile('{runner}',[ref]$t,[ref]$e);"
            "if($e.Count -gt 0){exit 1};"
            "$expectedProjectRef='ribcfxlaeddfkvghsbpy';"
            "foreach($name in @('Get-MigratorStagingUri','Invoke-PsqlStdin')){"
            "  $fn=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$false);"
            "  Invoke-Expression $fn.Extent.Text"
            "};"
            "$m=Get-MigratorStagingUri -ValidatedAdminUri 'postgresql://postgres.ribcfxlaeddfkvghsbpy@aws-1-ap-south-1.pooler.supabase.com:5432/postgres?sslmode=require';"
            "if($m -cne 'postgresql://sentinel_migrator.ribcfxlaeddfkvghsbpy@aws-1-ap-south-1.pooler.supabase.com:5432/postgres?sslmode=require'){exit 2};"
            # Mock psql: verify Stage 1 failure stops before Stage 2, and stale LASTEXITCODE is reset
            "$script:calls = @();"
            "function psql { $script:calls += ($args -join ' '); if ($args -contains 'postgresql://postgres.ribcfxlaeddfkvghsbpy@x:5432/postgres?sslmode=require') { cmd /c 'exit 3' } else { cmd /c 'exit 0' } };"
            "$global:LASTEXITCODE = 99;"
            "$stage2Ran = $false;"
            "try { Invoke-PsqlStdin -ConnectionUri 'postgresql://postgres.ribcfxlaeddfkvghsbpy@x:5432/postgres?sslmode=require' -Payload 'x' -StageLabel 'Stage 1'; exit 3 } catch { };"
            "if ($script:calls.Count -ne 1 -or $script:calls[0] -notmatch '-v ON_ERROR_STOP=1') { exit 4 };"
            # Stale LASTEXITCODE=99 must not fail when psql exits 0
            "$global:LASTEXITCODE = 99;"
            "Invoke-PsqlStdin -ConnectionUri $m -Payload 'x' -StageLabel 'Stage 2';"
            # Stage 2 non-zero exit must throw
            "function psql { cmd /c 'exit 3' };"
            "$s2Threw = $false;"
            "try { Invoke-PsqlStdin -ConnectionUri $m -Payload 'x' -StageLabel 'Stage 2' } catch { $s2Threw = $true };"
            "if (-not $s2Threw) { exit 5 }"
        )
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_check],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 0, proc.stderr


def test_verify_pg17_roles_pg17_membership_and_default_acl_rules():
    """Verify PG 17 creator membership, backup SET-without-INHERIT, and function default ACL rules."""
    import sqlite3

    verifier = REPO_ROOT / "scripts" / "verify_pg17_roles.ps1"
    text = verifier.read_text(encoding="utf-8")

    # 1. Exact SQL predicates present in verify_pg17_roles.ps1
    assert "r_m.rolname = 'postgres'" in text
    assert "am.admin_option = true" in text
    assert "am.inherit_option = false" in text
    assert "am.set_option = false" in text
    assert "AND am.inherit_option = true" in text
    assert "EXISTS (SELECT 1 FROM migrator_default_acl WHERE defaclnamespace = 0 AND defaclobjtype = 'f')" in text
    assert "AND (d.defaclnamespace = 0 OR n.nspname = 'public')" in text
    assert "WHERE acl.grantee = 0" in text
    assert "defaclobjtype IN ('r', 'S', 'f')) = 3" not in text

    # 2. Behavioral matrix for all 6 scenarios against the exact predicate logic
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE auth_members (group_name TEXT, member_name TEXT, admin_option INT, inherit_option INT, set_option INT)"
    )
    conn.execute("CREATE TABLE default_acl (role_name TEXT, objtype TEXT, grantee TEXT)")

    def _unexpected_app_members():
        return conn.execute(
            """
            SELECT member_name FROM auth_members
            WHERE group_name = 'sentinel_app'
              AND member_name NOT IN ('sentinel_runtime', 'sentinel_worker', 'sentinel_migrator')
              AND NOT (
                member_name = 'postgres'
                AND admin_option = 1
                AND inherit_option = 0
                AND set_option = 0
              )
            """
        ).fetchall()

    def _backup_admin_ok(has_set: bool):
        if not has_set:
            return False
        bad_inherit = conn.execute(
            """
            SELECT 1 FROM auth_members
            WHERE group_name = 'sentinel_backup_ro'
              AND member_name = 'postgres'
              AND inherit_option = 1
            """
        ).fetchone()
        return bad_inherit is None

    def _default_acl_ok():
        has_fn = conn.execute(
            "SELECT 1 FROM default_acl WHERE role_name = 'sentinel_migrator' AND objtype = 'f'"
        ).fetchone()
        bad_type = conn.execute(
            "SELECT 1 FROM default_acl WHERE role_name = 'sentinel_migrator' AND objtype NOT IN ('r', 'S', 'f')"
        ).fetchone()
        bad_grant = conn.execute(
            "SELECT 1 FROM default_acl WHERE role_name = 'sentinel_migrator' AND grantee <> 'sentinel_migrator'"
        ).fetchone()
        return (has_fn is not None) and (bad_type is None) and (bad_grant is None)

    # Scenario A: Expected PG 17 postgres creator membership in sentinel_app
    conn.execute("INSERT INTO auth_members VALUES ('sentinel_app', 'postgres', 1, 0, 0)")
    assert _unexpected_app_members() == []

    # Scenario B: Unexpected postgres membership privileges (inherit or set)
    conn.execute("INSERT INTO auth_members VALUES ('sentinel_app', 'postgres', 0, 0, 1)")
    assert _unexpected_app_members() == [("postgres",)]

    # Scenario C: Backup role SET access without INHERIT (creator row + grant row)
    conn.execute("INSERT INTO auth_members VALUES ('sentinel_backup_ro', 'postgres', 1, 0, 0)")
    conn.execute("INSERT INTO auth_members VALUES ('sentinel_backup_ro', 'postgres', 0, 0, 1)")
    assert _backup_admin_ok(has_set=True) is True
    conn.execute("INSERT INTO auth_members VALUES ('sentinel_backup_ro', 'postgres', 0, 1, 1)")
    assert _backup_admin_ok(has_set=True) is False

    # Scenario D: Missing function default ACL
    assert _default_acl_ok() is False

    # Scenario E: Valid function ACL with no unnecessary table/sequence ACL rows
    conn.execute("INSERT INTO default_acl VALUES ('sentinel_migrator', 'f', 'sentinel_migrator')")
    assert _default_acl_ok() is True

    # Scenario F: Unexpected default ACL grants (e.g. PUBLIC)
    conn.execute("INSERT INTO default_acl VALUES ('sentinel_migrator', 'r', 'PUBLIC')")
    assert _default_acl_ok() is False
    conn.close()


def test_pg17_global_function_default_privileges_semantics():
    """Verify PG 17 global (ns=0) function default ACL semantics vs public-schema-only defaults."""
    import sqlite3

    conn = sqlite3.connect(":memory:")
    # ns_oid: 0 = global, 2200 = public
    conn.execute("CREATE TABLE default_acl (role_name TEXT, ns_oid INT, objtype TEXT, grantee TEXT)")

    def _stage2_policy_ok():
        # Must have global (ns_oid=0) function ('f') default ACL overriding built-in PUBLIC EXECUTE
        has_global_fn = conn.execute(
            "SELECT 1 FROM default_acl WHERE role_name = 'sentinel_migrator' AND ns_oid = 0 AND objtype = 'f'"
        ).fetchone()
        # Must have zero PUBLIC or non-owner grants in either global (0) or public (2200)
        bad_grants = conn.execute(
            """
            SELECT 1 FROM default_acl
            WHERE role_name = 'sentinel_migrator'
              AND ns_oid IN (0, 2200)
              AND (grantee = 'PUBLIC' OR grantee <> role_name)
            """
        ).fetchone()
        return (has_global_fn is not None) and (bad_grants is None)

    # 1. Empty pg_default_acl (e.g. schema-only REVOKE left 0 rows) -> FAIL
    assert _stage2_policy_ok() is False

    # 2. Schema-only (ns_oid=2200) 'f' row without global (ns_oid=0) 'f' row -> FAIL (built-in global PUBLIC EXECUTE remains)
    conn.execute("INSERT INTO default_acl VALUES ('sentinel_migrator', 2200, 'f', 'sentinel_migrator')")
    assert _stage2_policy_ok() is False

    # 3. Global (ns_oid=0) 'f' row with owner-only grant (after global REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC) -> PASS
    conn.execute("DELETE FROM default_acl")
    conn.execute("INSERT INTO default_acl VALUES ('sentinel_migrator', 0, 'f', 'sentinel_migrator')")
    assert _stage2_policy_ok() is True

    # 4. Any PUBLIC grant in public or global -> FAIL
    conn.execute("INSERT INTO default_acl VALUES ('sentinel_migrator', 2200, 'r', 'PUBLIC')")
    assert _stage2_policy_ok() is False

    # 5. Any unexpected non-owner grant (e.g. anon or sentinel_runtime) -> FAIL
    conn.execute("DELETE FROM default_acl WHERE grantee = 'PUBLIC'")
    conn.execute("INSERT INTO default_acl VALUES ('sentinel_migrator', 0, 'f', 'anon')")
    assert _stage2_policy_ok() is False
    conn.close()


def test_local_postgres_stage2_default_privileges_and_rollback(tmp_path: Path):
    """Execute Stage 2 default-privilege SQL against an isolated local Postgres instance and verify rollback."""
    initdb_bin = shutil.which("initdb")
    pg_ctl_bin = shutil.which("pg_ctl")
    psql_bin = shutil.which("psql")
    if not (initdb_bin and pg_ctl_bin and psql_bin):
        pytest.skip("Local PostgreSQL initdb/pg_ctl/psql binaries not available")

    pgdata = tmp_path / "pgdata"
    logfile = tmp_path / "pg.log"
    port = _find_free_port()

    subprocess.run(
        [initdb_bin, "-D", str(pgdata), "-U", "pgadmin", "-A", "trust", "--encoding=UTF8"],
        check=True, capture_output=True, text=True, timeout=60,
    )

    try:
        subprocess.run(
            [pg_ctl_bin, "-D", str(pgdata), "-l", str(logfile), "-w", "-t", "20", "-o", f"-h 127.0.0.1 -p {port}", "start"],
            check=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=30,
        )

        admin_uri = f"postgresql://pgadmin@127.0.0.1:{port}/postgres"
        migrator_uri = f"postgresql://sentinel_migrator@127.0.0.1:{port}/postgres"

        # Bounded readiness poll
        ready = False
        deadline = time.time() + 20.0
        while time.time() < deadline:
            probe = subprocess.run(
                [psql_bin, "-X", "-At", "-d", admin_uri, "-c", "SELECT 1"],
                capture_output=True, text=True, timeout=5,
            )
            if probe.returncode == 0 and probe.stdout.strip() == "1":
                ready = True
                break
            time.sleep(0.25)
        assert ready, f"Temporary PostgreSQL on port {port} did not become ready within 20s"

        # Create minimal roles matching staging separation
        setup_sql = """
        \\set ON_ERROR_STOP on
        CREATE ROLE sentinel_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
        CREATE ROLE sentinel_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
        REVOKE CREATE, USAGE ON SCHEMA public FROM PUBLIC;
        GRANT USAGE, CREATE ON SCHEMA public TO sentinel_migrator;
        GRANT USAGE ON SCHEMA public TO sentinel_runtime;
        """
        subprocess.run([psql_bin, "-X", "-v", "ON_ERROR_STOP=1", "-d", admin_uri], input=setup_sql, check=True, capture_output=True, text=True, timeout=30)

        # Extract exact Stage 2 SQL lines from run_provision_pg17_roles.ps1
        runner_text = (REPO_ROOT / "scripts" / "run_provision_pg17_roles.ps1").read_text(encoding="utf-8")
        start_marker = "$stage2Payload = @("
        end_marker = ') -join "`n"'
        s_idx = runner_text.index(start_marker) + len(start_marker)
        e_idx = runner_text.index(end_marker, s_idx)
        raw_lines = [ln.strip() for ln in runner_text[s_idx:e_idx].strip().splitlines() if ln.strip()]
        stage2_sql = "\n".join(
            (ln[1:-1].replace("''", "'") if (ln.startswith("'") and ln.endswith("'")) else (ln[1:-1] if ln.startswith('"') and ln.endswith('"') else ln))
            for ln in raw_lines
        )

        # 1. Execute Stage 2 SQL as sentinel_migrator -> must succeed
        res_ok = subprocess.run([psql_bin, "-X", "-d", migrator_uri], input=stage2_sql, capture_output=True, text=True, timeout=30)
        assert res_ok.returncode == 0, res_ok.stderr

        # 2. Create a new function as sentinel_migrator and verify PUBLIC does NOT have EXECUTE
        fn_check_sql = """
        \\set ON_ERROR_STOP on
        CREATE FUNCTION public.sentinel_test_fn() RETURNS integer LANGUAGE sql AS $$ SELECT 1 $$;
        SELECT EXISTS (
                 SELECT 1
                 FROM pg_proc p
                 JOIN pg_namespace n ON n.oid = p.pronamespace
                 CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a
                 WHERE n.nspname = 'public' AND p.proname = 'sentinel_test_fn' AND a.grantee = 0
               ),
               has_function_privilege('sentinel_runtime', 'public.sentinel_test_fn()', 'EXECUTE');
        """
        fn_res = subprocess.run([psql_bin, "-X", "-At", "-d", migrator_uri], input=fn_check_sql, capture_output=True, text=True, timeout=30)
        assert fn_res.returncode == 0, fn_res.stderr
        assert fn_res.stdout.strip().endswith("f|f"), fn_res.stdout

        # 3. Verify unexpected non-owner default grant causes Stage 2 post-condition to FAIL and roll back
        bad_grant_sql = (
            "\\set ON_ERROR_STOP on\n"
            "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO sentinel_runtime;\n"
            + stage2_sql
        )
        res_bad = subprocess.run([psql_bin, "-X", "-d", migrator_uri], input=bad_grant_sql, capture_output=True, text=True, timeout=30)
        assert res_bad.returncode != 0
        assert "Unexpected default ACL grants for sentinel_migrator" in res_bad.stderr
    finally:
        stop_proc = subprocess.run(
            [pg_ctl_bin, "-D", str(pgdata), "-m", "immediate", "-t", "15", "stop"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=20,
        )
        pid_file = pgdata / "postmaster.pid"
        if stop_proc.returncode != 0 and pid_file.exists():
            try:
                pid_val = int(pid_file.read_text(encoding="utf-8").splitlines()[0].strip())
                subprocess.run(["taskkill", "/PID", str(pid_val), "/T", "/F"], capture_output=True, text=True, timeout=10)
            except Exception:
                pass


def test_verify_pg17_roles_postmigration_xml_and_zero_sequences(tmp_path: Path):
    """Verify PostMigration query_to_xml(tableforest=false) and zero-sequence backup_security behavior."""
    verifier = REPO_ROOT / "scripts" / "verify_pg17_roles.ps1"
    text = verifier.read_text(encoding="utf-8")

    assert "query_to_xml('SELECT version_num FROM public.alembic_version', false, false, '')" in text
    assert "OR (SELECT count(*) FROM app_sequences) = 0" not in text
    assert "has_table_privilege('sentinel_backup_ro', oid, 'SELECT')" in text
    assert "has_sequence_privilege('sentinel_backup_ro', oid, 'SELECT')" in text

    initdb_bin = shutil.which("initdb")
    pg_ctl_bin = shutil.which("pg_ctl")
    psql_bin = shutil.which("psql")
    if not (initdb_bin and pg_ctl_bin and psql_bin):
        pytest.skip("Local PostgreSQL initdb/pg_ctl/psql binaries not available")

    pgdata = tmp_path / "pgdata"
    logfile = tmp_path / "pg.log"
    port = _find_free_port()

    subprocess.run(
        [initdb_bin, "-D", str(pgdata), "-U", "pgadmin", "-A", "trust", "--encoding=UTF8"],
        check=True, capture_output=True, text=True, timeout=60,
    )

    try:
        subprocess.run(
            [pg_ctl_bin, "-D", str(pgdata), "-l", str(logfile), "-w", "-t", "20", "-o", f"-h 127.0.0.1 -p {port}", "start"],
            check=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=30,
        )

        admin_uri = f"postgresql://pgadmin@127.0.0.1:{port}/postgres"
        ready = False
        deadline = time.time() + 20.0
        while time.time() < deadline:
            probe = subprocess.run(
                [psql_bin, "-X", "-At", "-d", admin_uri, "-c", "SELECT 1"],
                capture_output=True, text=True, timeout=5,
            )
            if probe.returncode == 0 and probe.stdout.strip() == "1":
                ready = True
                break
            time.sleep(0.25)
        assert ready

        # Seed 64 UUID-PK tables (0 sequences) + alembic_version='a2b3c4d5e6f8' + sentinel_backup_ro
        seed_sql = """
        \\set ON_ERROR_STOP on
        CREATE ROLE sentinel_backup_ro NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS;
        CREATE TABLE public.alembic_version (version_num varchar(32) NOT NULL);
        INSERT INTO public.alembic_version (version_num) VALUES ('a2b3c4d5e6f8');
        DO $$
        BEGIN
          FOR i IN 1..63 LOOP
            EXECUTE format('CREATE TABLE public.t_%s (id varchar(36) PRIMARY KEY)', i);
          END LOOP;
        END $$;
        """
        subprocess.run([psql_bin, "-X", "-v", "ON_ERROR_STOP=1", "-d", admin_uri], input=seed_sql, check=True, capture_output=True, text=True, timeout=30)

        # 1. Verify exact query_to_xml(tableforest=false) + xpath extracts a2b3c4d5e6f8
        xml_sql = """
        SELECT (xpath('/table/row/version_num/text()', query_to_xml('SELECT version_num FROM public.alembic_version', false, false, '')))::text[];
        """
        xml_res = subprocess.run([psql_bin, "-X", "-At", "-d", admin_uri], input=xml_sql, check=True, capture_output=True, text=True, timeout=30)
        assert xml_res.stdout.strip() == "{a2b3c4d5e6f8}", xml_res.stdout

        # 2. Verify missing SELECT grants on 64 tables are detected (64 missing, 0 sequences)
        chk_missing_sql = """
        SELECT count(*) FILTER (WHERE NOT has_table_privilege('sentinel_backup_ro', c.oid, 'SELECT')) AS missing_tbl,
               (SELECT count(*) FROM pg_class s JOIN pg_namespace sn ON sn.oid=s.relnamespace WHERE sn.nspname='public' AND s.relkind='S') AS seqs
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p');
        """
        miss_res = subprocess.run([psql_bin, "-X", "-At", "-d", admin_uri], input=chk_missing_sql, check=True, capture_output=True, text=True, timeout=30)
        assert miss_res.stdout.strip() == "64|0", miss_res.stdout

        # 3. Grant SELECT on all 64 tables and verify 0 missing SELECT grants even with 0 sequences
        grant_sql = "GRANT USAGE ON SCHEMA public TO sentinel_backup_ro; GRANT SELECT ON ALL TABLES IN SCHEMA public TO sentinel_backup_ro;"
        subprocess.run([psql_bin, "-X", "-v", "ON_ERROR_STOP=1", "-d", admin_uri], input=grant_sql, check=True, capture_output=True, text=True, timeout=30)
        pass_res = subprocess.run([psql_bin, "-X", "-At", "-d", admin_uri], input=chk_missing_sql, check=True, capture_output=True, text=True, timeout=30)
        assert pass_res.stdout.strip() == "0|0", pass_res.stdout
    finally:
        stop_proc = subprocess.run(
            [pg_ctl_bin, "-D", str(pgdata), "-m", "immediate", "-t", "15", "stop"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=20,
        )
        pid_file = pgdata / "postmaster.pid"
        if stop_proc.returncode != 0 and pid_file.exists():
            try:
                pid_val = int(pid_file.read_text(encoding="utf-8").splitlines()[0].strip())
                subprocess.run(["taskkill", "/PID", str(pid_val), "/T", "/F"], capture_output=True, text=True, timeout=10)
            except Exception:
                pass


def test_verify_pg17_roles_named_worker_function_signature(tmp_path: Path):
    """Verify worker_claim_outbox_jobs(p_limit integer, p_worker_id text) is matched by oidvectortypes(p.proargtypes)."""
    verifier = REPO_ROOT / "scripts" / "verify_pg17_roles.ps1"
    text = verifier.read_text(encoding="utf-8")

    assert "oidvectortypes(p.proargtypes) = 'integer, text'" in text
    assert "pg_get_function_identity_arguments(p.oid) = 'integer, text'" not in text

    initdb_bin = shutil.which("initdb")
    pg_ctl_bin = shutil.which("pg_ctl")
    psql_bin = shutil.which("psql")
    if not (initdb_bin and pg_ctl_bin and psql_bin):
        pytest.skip("Local PostgreSQL initdb/pg_ctl/psql binaries not available")

    pgdata = tmp_path / "pgdata"
    logfile = tmp_path / "pg.log"
    port = _find_free_port()

    subprocess.run(
        [initdb_bin, "-D", str(pgdata), "-U", "pgadmin", "-A", "trust", "--encoding=UTF8"],
        check=True, capture_output=True, text=True, timeout=60,
    )

    try:
        subprocess.run(
            [pg_ctl_bin, "-D", str(pgdata), "-l", str(logfile), "-w", "-t", "20", "-o", f"-h 127.0.0.1 -p {port}", "start"],
            check=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=30,
        )

        admin_uri = f"postgresql://pgadmin@127.0.0.1:{port}/postgres"
        ready = False
        deadline = time.time() + 20.0
        while time.time() < deadline:
            probe = subprocess.run(
                [psql_bin, "-X", "-At", "-d", admin_uri, "-c", "SELECT 1"],
                capture_output=True, text=True, timeout=5,
            )
            if probe.returncode == 0 and probe.stdout.strip() == "1":
                ready = True
                break
            time.sleep(0.25)
        assert ready

        setup_sql = """
        \\set ON_ERROR_STOP on
        CREATE ROLE sentinel_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
        CREATE ROLE sentinel_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
        CREATE ROLE sentinel_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
        CREATE ROLE sentinel_worker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
        CREATE ROLE sentinel_backup_ro NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS;
        GRANT USAGE, CREATE ON SCHEMA public TO sentinel_migrator;
        SET ROLE sentinel_migrator;
        CREATE FUNCTION public.worker_claim_outbox_jobs(p_limit integer, p_worker_id text)
        RETURNS integer LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_catalog AS $$ SELECT 1 $$;
        REVOKE ALL ON FUNCTION public.worker_claim_outbox_jobs(integer, text) FROM PUBLIC;
        REVOKE ALL ON FUNCTION public.worker_claim_outbox_jobs(integer, text) FROM sentinel_app;
        REVOKE ALL ON FUNCTION public.worker_claim_outbox_jobs(integer, text) FROM sentinel_runtime;
        REVOKE ALL ON FUNCTION public.worker_claim_outbox_jobs(integer, text) FROM sentinel_backup_ro;
        GRANT EXECUTE ON FUNCTION public.worker_claim_outbox_jobs(integer, text) TO sentinel_worker;
        RESET ROLE;
        """
        subprocess.run([psql_bin, "-X", "-v", "ON_ERROR_STOP=1", "-d", admin_uri], input=setup_sql, check=True, capture_output=True, text=True, timeout=30)

        chk_sql = """
        SELECT
          pg_get_function_identity_arguments(p.oid),
          oidvectortypes(p.proargtypes),
          pg_get_userbyid(p.proowner),
          p.prosecdef,
          array_to_string(p.proconfig, ';'),
          has_function_privilege('sentinel_worker', p.oid, 'EXECUTE'),
          has_function_privilege('sentinel_app', p.oid, 'EXECUTE'),
          has_function_privilege('sentinel_runtime', p.oid, 'EXECUTE'),
          has_function_privilege('sentinel_backup_ro', p.oid, 'EXECUTE')
        FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'public'
          AND p.proname = 'worker_claim_outbox_jobs'
          AND oidvectortypes(p.proargtypes) = 'integer, text';
        """
        res = subprocess.run([psql_bin, "-X", "-At", "-d", admin_uri], input=chk_sql, check=True, capture_output=True, text=True, timeout=30)
        assert res.stdout.strip() == "p_limit integer, p_worker_id text|integer, text|sentinel_migrator|t|search_path=public, pg_catalog|t|f|f|f", res.stdout
    finally:
        stop_proc = subprocess.run(
            [pg_ctl_bin, "-D", str(pgdata), "-m", "immediate", "-t", "15", "stop"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=20,
        )
        pid_file = pgdata / "postmaster.pid"
        if stop_proc.returncode != 0 and pid_file.exists():
            try:
                pid_val = int(pid_file.read_text(encoding="utf-8").splitlines()[0].strip())
                subprocess.run(["taskkill", "/PID", str(pid_val), "/T", "/F"], capture_output=True, text=True, timeout=10)
            except Exception:
                pass


def _extract_g6_finally_body() -> str:
    """Extract the finally block body from rehearse_supabase_g6_backup_restore.ps1 via PowerShell AST."""
    wrapper = REPO_ROOT / "scripts" / "rehearse_supabase_g6_backup_restore.ps1"
    ps_cmd = (
        f"$tokens = $null; $errors = $null; "
        f"$ast = [System.Management.Automation.Language.Parser]::ParseFile('{wrapper}', [ref]$tokens, [ref]$errors); "
        f"if ($errors.Count -ne 0) {{ throw 'AST parse failed' }}; "
        f"$tryAst = $ast.Find({{ param($n) $n -is [System.Management.Automation.Language.TryStatementAst] -and $null -ne $n.Finally }}, $true); "
        f"$tryAst.Finally.Extent.Text"
    )
    res = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", ps_cmd],
        capture_output=True, text=True, check=True, timeout=15,
    )
    text = res.stdout.strip()
    assert text.startswith("{") and text.endswith("}"), text[:80]
    return text[1:-1]


def test_g6_wrapper_and_restore_helper_ast_and_key_hygiene():
    """Verify PowerShell 5.1 AST validity and that G6 retention never logs secrets or retains plaintext dumps."""
    for rel in ("scripts/rehearse_supabase_g6_backup_restore.ps1", "scripts/staging_db_restore.ps1"):
        script_path = REPO_ROOT / rel
        res = subprocess.run(
            [
                "powershell.exe", "-NoProfile", "-Command",
                f"$t=$null;$e=$null;$null=[System.Management.Automation.Language.Parser]::ParseFile('{script_path}',[ref]$t,[ref]$e);if($e.Count -ne 0){{exit 1}}",
            ],
            capture_output=True, text=True, timeout=15,
        )
        assert res.returncode == 0, f"AST parse failed for {rel}: {res.stderr}"

    wrapper_text = (REPO_ROOT / "scripts" / "rehearse_supabase_g6_backup_restore.ps1").read_text(encoding="utf-8")
    assert "$archiveIntegrityVerified = $true" in wrapper_text
    assert "$g6Succeeded = $true" in wrapper_text
    assert "foreach ($plaintextDump in @($rawDump, $verifyDump))" in wrapper_text
    assert "Write-Host \"[ARTIFACT] Retained encrypted G6 archive: $encDump\"" in wrapper_text
    assert "Write-Host $fernetKey" not in wrapper_text
    assert "Write-Output $fernetKey" not in wrapper_text
    assert "Start-Process" not in wrapper_text
    assert "-RedirectStandardOutput" not in wrapper_text
    assert "-RedirectStandardError" not in wrapper_text
    assert "& $pgCtlExe -D $pgData -l $pgLog -o $pgOpts -w -t 20 start" in wrapper_text
    assert "& $pgCtlExe -D $pgData -m immediate -t 15 stop" in wrapper_text


@pytest.mark.parametrize(
    "archive_verified,g6_succeeded,has_pgdata,expect_enc_retained,expect_temp_retained",
    [
        (True, True, False, True, False),
        (True, False, False, True, False),
        (False, False, True, False, True),
    ],
)
def test_g6_finally_retention_and_cleanup_paths(
    tmp_path: Path,
    archive_verified: bool,
    g6_succeeded: bool,
    has_pgdata: bool,
    expect_enc_retained: bool,
    expect_temp_retained: bool,
):
    """Exercise the exact G6 finally block locally across success, post-verification failure, and pre-verification failure."""
    finally_body = _extract_g6_finally_body()
    temp_dir = tmp_path / "sentinel_g6_temp"
    temp_dir.mkdir()
    raw_dump = temp_dir / "staging_g6.dump"
    verify_dump = temp_dir / "staging_g6_verify.dump"
    raw_dump.write_bytes(b"plaintext-raw")
    verify_dump.write_bytes(b"plaintext-verify")

    out_dir = tmp_path / "var_backups"
    out_dir.mkdir()
    enc_dump = out_dir / "staging_g6_test.dump.enc"
    sha_file = out_dir / "staging_g6_test.dump.enc.sha256"
    enc_dump.write_bytes(b"fernet-ciphertext")
    sha_file.write_text("deadbeef  staging_g6_test.dump.enc\n", encoding="utf-8")

    pg_data = temp_dir / "pgdata"
    if has_pgdata:
        pg_data.mkdir()

    driver = tmp_path / "run_finally.ps1"
    driver.write_text(
        f"""
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$WarningPreference = 'Continue'
$pgBin = '{REPO_ROOT}'
$pgCtlExe = 'nonexistent_pg_ctl.exe'
$tempDir = '{temp_dir}'
$pgData = '{pg_data if has_pgdata else ""}'
$rawDump = '{raw_dump}'
$verifyDump = '{verify_dump}'
$encDump = '{enc_dump}'
$shaFile = '{sha_file}'
$archiveIntegrityVerified = {'$true' if archive_verified else '$false'}
$g6Succeeded = {'$true' if g6_succeeded else '$false'}
$fernetKey = 'ephemeral-secret-key-never-logged'
$plainPw = 'ephemeral-password-never-logged'
$bstr = [IntPtr]::Zero
$secPw = $null
$hadRepoRoot = $false; $origRepoRoot = $null
$hadExpectedHead = $false; $origExpectedHead = $null
$hadPgPassword = $false; $origPgPassword = $null
$hadPgSslMode = $false; $origPgSslMode = $null
$hadStagingUrl = $false; $origStagingUrl = $null
$hadFernetKey = $false; $origFernetKey = $null
$env:BACKUP_FERNET_KEY = 'ephemeral-secret-key-never-logged'
$mainError = {'$null' if g6_succeeded else "'simulated main failure'"}
$cleanupErrors = [System.Collections.Generic.List[string]]::new()
try {{
  if (-not {'$true' if g6_succeeded else '$false'}) {{ throw 'simulated main failure' }}
}}
catch {{
  $mainError = $_
}}
{finally_body}
Write-Output ("FERNET_KEY_IS_NULL=" + ($null -eq $fernetKey))
Write-Output ("ENV_FERNET_EXISTS=" + (Test-Path Env:BACKUP_FERNET_KEY))
""",
        encoding="utf-8",
    )

    res = subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(driver)],
        capture_output=True, text=True, timeout=20,
    )
    combined = res.stdout + "\n" + res.stderr
    assert "ephemeral-secret-key-never-logged" not in combined
    assert "ephemeral-password-never-logged" not in combined
    assert "FERNET_KEY_IS_NULL=True" in res.stdout
    assert "ENV_FERNET_EXISTS=False" in res.stdout
    assert not raw_dump.exists(), "Plaintext raw dump must never be retained"
    assert not verify_dump.exists(), "Plaintext verify dump must never be retained"
    assert enc_dump.exists() is expect_enc_retained
    assert sha_file.exists() is expect_enc_retained
    assert temp_dir.exists() is expect_temp_retained
    if expect_enc_retained and g6_succeeded:
        assert "[ARTIFACT] Retained encrypted G6 archive:" in combined
        assert "[ARTIFACT] Retained SHA-256 checksum:" in combined
    elif expect_enc_retained and not g6_succeeded:
        assert "Preserved verified encrypted G6 artifacts after failure for audit:" in combined
    if expect_temp_retained:
        assert "Preserved temporary directory" in combined


def test_g6_pg_ctl_startup_and_shutdown_do_not_hang_on_inherited_handles(tmp_path: Path):
    """Prove G6 pg_ctl start and finally stop return immediately even when a child process holds inherited handles."""
    import sys

    finally_body = _extract_g6_finally_body()
    temp_dir = tmp_path / "sentinel_g6_handle_test"
    temp_dir.mkdir()
    pg_data = temp_dir / "pgdata"
    pg_data.mkdir()
    pg_log = temp_dir / "pg.log"
    raw_dump = temp_dir / "staging_g6.dump"
    verify_dump = temp_dir / "staging_g6_verify.dump"
    out_dir = tmp_path / "var_backups"
    out_dir.mkdir()
    enc_dump = out_dir / "staging_g6_test.dump.enc"
    sha_file = out_dir / "staging_g6_test.dump.enc.sha256"
    enc_dump.write_bytes(b"fernet-ciphertext")
    sha_file.write_text("deadbeef  staging_g6_test.dump.enc\n", encoding="utf-8")

    shim_py = tmp_path / "pg_ctl_shim.py"
    shim_py.write_text(
        """import os, signal, subprocess, sys, time
from pathlib import Path

args = sys.argv[1:]
action = args[-1]
pgdata = Path(args[args.index("-D") + 1])
pid_file = pgdata / "postmaster.pid"

if action == "start":
    log_path = Path(args[args.index("-l") + 1])
    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        close_fds=False,
    )
    pid_file.write_text(f"{proc.pid}\\n", encoding="utf-8")
    log_path.write_text("database system is ready to accept connections\\n", encoding="utf-8")
    sys.exit(0)
elif action == "stop":
    if pid_file.exists():
        pid = int(pid_file.read_text(encoding="utf-8").splitlines()[0].strip())
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
        pid_file.unlink(missing_ok=True)
    sys.exit(0)
elif action == "status":
    sys.exit(0 if pid_file.exists() else 3)
sys.exit(1)
""",
        encoding="utf-8",
    )

    shim_cmd = tmp_path / "pg_ctl_shim.cmd"
    shim_cmd.write_text(f'@echo off\r\n"{sys.executable}" "{shim_py}" %*\r\n', encoding="utf-8")

    driver = tmp_path / "run_g6_handle_test.ps1"
    driver.write_text(
        f"""
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$WarningPreference = 'Continue'
function Get-CimInstance {{ param($ClassName, $Filter, $ErrorAction) return @() }}
$pgBin = '{tmp_path}'
$pgCtlExe = '{shim_cmd}'
$tempDir = '{temp_dir}'
$pgData = '{pg_data}'
$pgLog = '{pg_log}'
$pgOpts = '-p 55499 -h 127.0.0.1'
$rawDump = '{raw_dump}'
$verifyDump = '{verify_dump}'
$encDump = '{enc_dump}'
$shaFile = '{sha_file}'
$archiveIntegrityVerified = $true
$g6Succeeded = $true
$fernetKey = 'ephemeral-secret-key-never-logged'
$plainPw = 'ephemeral-password-never-logged'
$bstr = [IntPtr]::Zero
$secPw = $null
$hadRepoRoot = $false; $origRepoRoot = $null
$hadExpectedHead = $false; $origExpectedHead = $null
$hadPgPassword = $false; $origPgPassword = $null
$hadPgSslMode = $false; $origPgSslMode = $null
$hadStagingUrl = $false; $origStagingUrl = $null
$hadFernetKey = $false; $origFernetKey = $null
$mainError = $null
$cleanupErrors = [System.Collections.Generic.List[string]]::new()
try {{
  $global:LASTEXITCODE = 0
  & $pgCtlExe -D $pgData -l $pgLog -o $pgOpts -w -t 20 start
  $pgStartExit = $LASTEXITCODE
  if ($pgStartExit -ne 0) {{
    throw "pg_ctl start failed with exit code $pgStartExit (see '$pgLog')."
  }}
  Write-Output ("PG_START_EXIT=" + $pgStartExit)
  Write-Output ("PG_LOG_EXISTS=" + (Test-Path $pgLog))
}}
catch {{
  $mainError = $_
}}
{finally_body}
Write-Output ("TEMP_DIR_EXISTS=" + (Test-Path $tempDir))
""",
        encoding="utf-8",
    )

    try:
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(driver)],
            capture_output=True, text=True, timeout=15,
        )
        assert res.returncode == 0, f"stdout={res.stdout}\nstderr={res.stderr}"
        assert "PG_START_EXIT=0" in res.stdout
        assert "PG_LOG_EXISTS=True" in res.stdout
        assert "TEMP_DIR_EXISTS=False" in res.stdout
        assert not (pg_data / "postmaster.pid").exists()
    finally:
        pid_file = pg_data / "postmaster.pid"
        if pid_file.exists():
            try:
                pid_val = int(pid_file.read_text(encoding="utf-8").splitlines()[0].strip())
                subprocess.run(["taskkill", "/PID", str(pid_val), "/T", "/F"], capture_output=True, text=True, timeout=10)
            except Exception:
                pass


@pytest.mark.parametrize(
    "scenario,expect_cleanup_ok",
    [
        ("unrelated_inaccessible", True),
        ("matching_g6_cmdline", False),
        ("recorded_g6_pid_inaccessible", False),
        ("recorded_g6_worker_inaccessible", False),
        ("same_exe_missing_cmdline", False),
    ],
)
def test_g6_cleanup_verifier_unrelated_inaccessible_vs_matching_process(
    tmp_path: Path,
    scenario: str,
    expect_cleanup_ok: bool,
):
    """Verify G6 cleanup ignores unrelated inaccessible service postgres.exe but fails closed on any G6 match."""
    import sys

    finally_body = _extract_g6_finally_body()
    temp_dir = tmp_path / "sentinel_g6_verifier_test"
    temp_dir.mkdir()
    pg_data = temp_dir / "pgdata"
    pg_data.mkdir()
    pg_log = temp_dir / "pg.log"
    raw_dump = temp_dir / "staging_g6.dump"
    verify_dump = temp_dir / "staging_g6_verify.dump"
    out_dir = tmp_path / "var_backups"
    out_dir.mkdir()
    enc_dump = out_dir / "staging_g6_test.dump.enc"
    sha_file = out_dir / "staging_g6_test.dump.enc.sha256"
    enc_dump.write_bytes(b"fernet-ciphertext")
    sha_file.write_text("deadbeef  staging_g6_test.dump.enc\n", encoding="utf-8")

    shim_py = tmp_path / "pg_ctl_verifier_shim.py"
    shim_py.write_text(
        """import sys
args = sys.argv[1:]
action = args[-1]
if action == "stop":
    sys.exit(0)
if action == "status":
    sys.exit(3)
sys.exit(1)
""",
        encoding="utf-8",
    )
    shim_cmd = tmp_path / "pg_ctl_verifier_shim.cmd"
    shim_cmd.write_text(f'@echo off\r\n"{sys.executable}" "{shim_py}" %*\r\n', encoding="utf-8")

    expected_pg_exe = tmp_path / "postgres.exe"
    if scenario == "unrelated_inaccessible":
        cim_mock = "@([pscustomobject]@{ ProcessId = 5880; ParentProcessId = 500; CreationDate = $null; ExecutablePath = $null; CommandLine = $null })"
    elif scenario == "matching_g6_cmdline":
        cim_mock = f"@([pscustomobject]@{{ ProcessId = 44444; ParentProcessId = 1; CreationDate = $null; ExecutablePath = '{expected_pg_exe}'; CommandLine = '\"{expected_pg_exe}\" -D \"{pg_data}\" -p 55499' }})"
    elif scenario == "recorded_g6_pid_inaccessible":
        cim_mock = "@([pscustomobject]@{ ProcessId = 99999; ParentProcessId = 1; CreationDate = $null; ExecutablePath = $null; CommandLine = $null })"
    elif scenario == "recorded_g6_worker_inaccessible":
        cim_mock = "@([pscustomobject]@{ ProcessId = 99998; ParentProcessId = 99999; CreationDate = $null; ExecutablePath = $null; CommandLine = $null })"
    else:
        cim_mock = f"@([pscustomobject]@{{ ProcessId = 44445; ParentProcessId = 1; CreationDate = $null; ExecutablePath = '{expected_pg_exe}'; CommandLine = $null }})"

    driver = tmp_path / f"run_verifier_{scenario}.ps1"
    driver.write_text(
        f"""
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$WarningPreference = 'Continue'
function Get-CimInstance {{
  param($ClassName, $Filter, $ErrorAction)
  return {cim_mock}
}}
$pgBin = '{tmp_path}'
$pgCtlExe = '{shim_cmd}'
$tempDir = '{temp_dir}'
$pgData = '{pg_data}'
$pgLog = '{pg_log}'
$g6PgPid = 99999
$g6PgCreationDate = $null
$rawDump = '{raw_dump}'
$verifyDump = '{verify_dump}'
$encDump = '{enc_dump}'
$shaFile = '{sha_file}'
$archiveIntegrityVerified = $true
$g6Succeeded = $true
$fernetKey = 'ephemeral-secret-key-never-logged'
$plainPw = 'ephemeral-password-never-logged'
$bstr = [IntPtr]::Zero
$secPw = $null
$hadRepoRoot = $false; $origRepoRoot = $null
$hadExpectedHead = $false; $origExpectedHead = $null
$hadPgPassword = $false; $origPgPassword = $null
$hadPgSslMode = $false; $origPgSslMode = $null
$hadStagingUrl = $false; $origStagingUrl = $null
$hadFernetKey = $false; $origFernetKey = $null
$mainError = $null
$cleanupErrors = [System.Collections.Generic.List[string]]::new()
try {{ }} catch {{ $mainError = $_ }}
{finally_body}
Write-Output ("TEMP_DIR_EXISTS=" + (Test-Path $tempDir))
""",
        encoding="utf-8",
    )

    res = subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(driver)],
        capture_output=True, text=True, timeout=15,
    )
    if expect_cleanup_ok:
        assert res.returncode == 0, f"stdout={res.stdout}\nstderr={res.stderr}"
        assert "TEMP_DIR_EXISTS=False" in res.stdout
    else:
        assert res.returncode != 0, f"Expected cleanup failure for {scenario}, got stdout={res.stdout}"
        assert "G6 cleanup failed:" in (res.stdout + res.stderr)
        assert temp_dir.exists(), "Temp directory must be preserved when G6 process termination is not confirmed"


def test_g6_verify_script_imports_from_temp_dir_without_pythonpath(tmp_path: Path):
    """Prove g6_verify.py loads backend.app.models.Base (63 tables) when run from %TEMP% without PYTHONPATH."""
    import re
    import sys

    wrapper_text = (REPO_ROOT / "scripts" / "rehearse_supabase_g6_backup_restore.ps1").read_text(encoding="utf-8")
    match = re.search(r"\$pyVerify\s*=\s*@'\r?\n(.*?)\r?\n'@", wrapper_text, re.DOTALL)
    assert match is not None, "Could not locate $pyVerify block in rehearse_supabase_g6_backup_restore.ps1"
    py_verify_source = match.group(1)

    marker = 'restore_url = normalize_db_url(os.environ["STAGING_DATABASE_URL"])'
    assert marker in py_verify_source
    import_preamble = py_verify_source.split(marker, 1)[0]

    test_script = tmp_path / "g6_verify_import_test.py"
    test_script.write_text(
        import_preamble
        + '\nprint(f"IMPORT_OK tables={len(expected_rls_tables)} funcs={len(expected_funcs)}")\n',
        encoding="utf-8",
    )

    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["SENTINEL_REPO_ROOT"] = str(REPO_ROOT)
    env["SENTINEL_EXPECTED_ALEMBIC_HEAD"] = "a2b3c4d5e6f8"

    res = subprocess.run(
        [sys.executable, str(test_script)],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 0, f"stdout={res.stdout}\nstderr={res.stderr}"
    assert "IMPORT_OK tables=63 funcs=16" in res.stdout


def test_g6_verify_script_engines_use_psycopg2_without_db_connection(tmp_path: Path):
    """Prove g6_verify.py normalizes postgresql:// to postgresql+psycopg2:// for both engines."""
    import re
    import sys

    wrapper_text = (REPO_ROOT / "scripts" / "rehearse_supabase_g6_backup_restore.ps1").read_text(encoding="utf-8")
    match = re.search(r"\$pyVerify\s*=\s*@'\r?\n(.*?)\r?\n'@", wrapper_text, re.DOTALL)
    assert match is not None
    py_verify_source = match.group(1)

    stop_marker = "Base.metadata.create_all(expected_engine)"
    assert stop_marker in py_verify_source
    engine_preamble = py_verify_source.split(stop_marker, 1)[0]

    test_script = tmp_path / "g6_verify_engine_test.py"
    test_script.write_text(
        engine_preamble
        + "\nrestore_engine = create_engine(restore_url)\n"
        + 'print(f"EXPECTED_DRIVER={expected_engine.driver} RESTORE_DRIVER={restore_engine.driver}")\n',
        encoding="utf-8",
    )

    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["SENTINEL_REPO_ROOT"] = str(REPO_ROOT)
    env["SENTINEL_EXPECTED_ALEMBIC_HEAD"] = "a2b3c4d5e6f8"
    env["STAGING_DATABASE_URL"] = "postgresql://pgadmin@127.0.0.1:55499/sentinel_g6_restore"

    res = subprocess.run(
        [sys.executable, str(test_script)],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 0, f"stdout={res.stdout}\nstderr={res.stderr}"
    assert "EXPECTED_DRIVER=psycopg2 RESTORE_DRIVER=psycopg2" in res.stdout
    assert "pgadmin" not in (res.stdout + res.stderr)


def _extract_g6_verify_local_role_memberships():
    """Extract verify_local_role_memberships from rehearse_supabase_g6_backup_restore.ps1."""
    import re
    import textwrap

    wrapper_text = (REPO_ROOT / "scripts" / "rehearse_supabase_g6_backup_restore.ps1").read_text(encoding="utf-8")
    match = re.search(
        r"(    def verify_local_role_memberships\(memberships_map\):.*?        return app_memberships, admin_memberships)",
        wrapper_text,
        re.DOTALL,
    )
    assert match is not None, "Could not locate verify_local_role_memberships in rehearse_supabase_g6_backup_restore.ps1"
    ns: dict = {}
    exec(textwrap.dedent(match.group(1)), ns)
    return ns["verify_local_role_memberships"]


def test_g6_role_membership_parity_valid_and_bootstrap_cases():
    """Verify valid 4-membership policy passes with or without PostgreSQL 16+ pgadmin creator row."""
    verify = _extract_g6_verify_local_role_memberships()

    base_valid = {
        ("sentinel_app", "sentinel_runtime"):  (False, True),
        ("sentinel_app", "sentinel_migrator"): (False, True),
        ("sentinel_app", "sentinel_worker"):   (False, True),
        ("sentinel_backup_ro", "pgadmin"):     (False, True),
    }
    app_m, admin_m = verify(base_valid)
    assert len(app_m) == 3
    assert admin_m == {("sentinel_backup_ro", "pgadmin"): (False, True)}

    # PostgreSQL 17/18.7 automatically records pgadmin creator membership on sentinel_app
    with_pgadmin_creator = {
        **base_valid,
        ("sentinel_app", "pgadmin"): (False, True),
    }
    app_m2, admin_m2 = verify(with_pgadmin_creator)
    assert len(app_m2) == 3
    assert admin_m2[("sentinel_app", "pgadmin")] == (False, True)
    assert admin_m2[("sentinel_backup_ro", "pgadmin")] == (False, True)


@pytest.mark.parametrize(
    "mutated_entry,remove_key",
    [
        # Incorrect INHERIT or SET options on application roles
        ({("sentinel_app", "sentinel_runtime"): (True, True)}, None),
        ({("sentinel_app", "sentinel_worker"): (False, False)}, None),
        # Unexpected application-role membership
        ({("sentinel_runtime", "sentinel_worker"): (False, True)}, None),
        ({("sentinel_app", "unexpected_role"): (False, True)}, None),
        # Unexpected pgadmin grants (non-app/non-backup role or INHERIT=True)
        ({("sentinel_runtime", "pgadmin"): (False, True)}, None),
        ({("sentinel_migrator", "pgadmin"): (False, True)}, None),
        ({("sentinel_app", "pgadmin"): (True, True)}, None),
        # Backup-role isolation violations
        ({("sentinel_backup_ro", "sentinel_runtime"): (False, True)}, None),
        ({("sentinel_backup_ro", "pgadmin"): (True, True)}, None),
        ({}, ("sentinel_backup_ro", "pgadmin")),
    ],
)
def test_g6_role_membership_parity_rejects_violations(mutated_entry, remove_key):
    """Verify G6 membership verifier fails closed on bad options, unexpected grants, or backup isolation breaches."""
    verify = _extract_g6_verify_local_role_memberships()
    memberships = {
        ("sentinel_app", "sentinel_runtime"):  (False, True),
        ("sentinel_app", "sentinel_migrator"): (False, True),
        ("sentinel_app", "sentinel_worker"):   (False, True),
        ("sentinel_backup_ro", "pgadmin"):     (False, True),
        ("sentinel_app", "pgadmin"):           (False, True),
    }
    memberships.update(mutated_entry)
    if remove_key is not None:
        memberships.pop(remove_key, None)

    with pytest.raises(AssertionError):
        verify(memberships)


def test_staging_db_restore_local_target_enforcement(tmp_path: Path):
    """Verify staging_db_restore.ps1 -AllowInsecureLocalTest rejects remote hosts and non-g6 DBs without DB calls."""
    restore_script = REPO_ROOT / "scripts" / "staging_db_restore.ps1"
    dummy_enc = tmp_path / "dummy.dump.enc"
    dummy_sha = tmp_path / "dummy.dump.enc.sha256"
    dummy_enc.write_bytes(b"x")
    dummy_sha.write_text("00  dummy.dump.enc\n", encoding="utf-8")

    for bad_url in (
        "postgresql://pgadmin@remote.example.com:5432/sentinel_g6_restore",
        "postgresql://pgadmin@127.0.0.1:5432/other_db",
    ):
        env = os.environ.copy()
        env["STAGING_DATABASE_URL"] = bad_url
        env["BACKUP_FERNET_KEY"] = "dummy-key"
        res = subprocess.run(
            [
                "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(restore_script),
                "-EncryptedDumpPath", str(dummy_enc),
                "-ChecksumPath", str(dummy_sha),
                "-ConfirmDestructiveRestore",
                "-AllowInsecureLocalTest",
            ],
            env=env, capture_output=True, text=True, timeout=15,
        )
        assert res.returncode != 0
        assert "SAFETY BLOCK" in (res.stdout + res.stderr)


