"""Phase 3H (3F-SEC-01): Dedicated GitHub migration workflow & offline preflight tests."""
import os
import re
import subprocess
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "db-migrate.yml"
PREFLIGHT_SCRIPT = REPO_ROOT / "scripts" / "validate_phase3g_staging_preflight.ps1"
SYNTHETIC_PROD_REF = "prodref0000000000001"


def _run_migration_preflight(env_overrides: dict, *, include_forbidden_ref: bool = True) -> subprocess.CompletedProcess:
    clean_env = {
        k: v
        for k, v in os.environ.items()
        if k not in {
            "DATABASE_URL",
            "MIGRATION_DATABASE_URL",
            "STAGING_DATABASE_URL",
            "SUPABASE_POOLER_URL",
            "STAGING_SUPABASE_PROJECT_REF",
            "FORBIDDEN_PRODUCTION_PROJECT_REF",
            "BACKUP_FERNET_KEY",
            "ENVIRONMENT",
        }
    }
    if include_forbidden_ref:
        clean_env["FORBIDDEN_PRODUCTION_PROJECT_REF"] = SYNTHETIC_PROD_REF
    clean_env.update(env_overrides)
    return subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(PREFLIGHT_SCRIPT),
            "-MigrationOnly",
        ],
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_phase3h_db_migrate_workflow_static_security():
    """Validate .github/workflows/db-migrate.yml enforces manual dispatch, staging env, SHA pinning, and secret isolation."""
    assert WORKFLOW_PATH.exists(), f"Missing workflow file: {WORKFLOW_PATH}"
    raw_text = WORKFLOW_PATH.read_text(encoding="utf-8")
    data = yaml.safe_load(raw_text)
    assert isinstance(data, dict)

    # 1. Trigger must be ONLY workflow_dispatch
    triggers = data.get("on") if "on" in data else data.get(True)
    assert isinstance(triggers, dict)
    assert list(triggers.keys()) == ["workflow_dispatch"], f"Unexpected triggers: {list(triggers.keys())}"

    # 2. Least-privilege permissions & concurrency lock
    assert data.get("permissions") == {"contents": "read"}
    concurrency = data.get("concurrency")
    assert isinstance(concurrency, dict)
    assert concurrency.get("group") == "db-migrate-staging"
    assert concurrency.get("cancel-in-progress") is False

    # 3. Protected staging environment & secret isolation
    jobs = data.get("jobs", {})
    assert len(jobs) == 1
    job = next(iter(jobs.values()))
    assert job.get("environment") == "staging"

    job_env = job.get("env", {})
    assert job_env.get("ENVIRONMENT") == "production"
    assert job_env.get("MIGRATION_DATABASE_URL") == "${{ secrets.STAGING_MIGRATION_DATABASE_URL }}"
    assert "DATABASE_URL" not in job_env

    # Never reference runtime DATABASE_URL, production secrets, or hardcoded 20-char project refs
    assert "FORBIDDEN_PRODUCTION_PROJECT_REF" in raw_text
    assert "PROD_" not in raw_text
    assert re.search(r"(?m)\bDATABASE_URL\b", raw_text) is None
    preflight_raw = PREFLIGHT_SCRIPT.read_text(encoding="utf-8")
    assert "FORBIDDEN_PRODUCTION_PROJECT_REF" in preflight_raw
    assert re.search(r'ProductionProjectRef\s*=\s*"[a-z0-9]{20}"', preflight_raw) is None

    # 4. Immutable 40-char commit SHA pinning on every third-party Action
    steps = job.get("steps", [])
    uses_steps = [s["uses"] for s in steps if "uses" in s]
    assert len(uses_steps) >= 2
    sha_pattern = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")
    for action_ref in uses_steps:
        assert sha_pattern.match(action_ref), f"Action is not pinned to a 40-char commit SHA: {action_ref}"

    # 5. Preflight runs strictly before alembic upgrade head
    run_commands = [s.get("run", "") for s in steps]
    preflight_idx = next(
        (i for i, cmd in enumerate(run_commands) if "validate_phase3g_staging_preflight.ps1" in cmd and "-MigrationOnly" in cmd),
        None,
    )
    alembic_idx = next((i for i, cmd in enumerate(run_commands) if "alembic upgrade head" in cmd), None)
    assert preflight_idx is not None, "Missing offline preflight step"
    assert alembic_idx is not None, "Missing alembic upgrade head step"
    assert preflight_idx < alembic_idx, "Preflight must execute before alembic upgrade head"


@pytest.mark.parametrize(
    "case_name,env_overrides",
    [
        (
            "production_ref_rejected",
            {
                "ENVIRONMENT": "production",
                "MIGRATION_DATABASE_URL": f"postgresql://sentinel_migrator.{SYNTHETIC_PROD_REF}:SynthPw123@aws-0-ap-south-1.pooler.supabase.com:5432/postgres?sslmode=require",
            },
        ),
        (
            "staging_ref_matches_forbidden_prod_ref_rejected",
            {
                "ENVIRONMENT": "production",
                "STAGING_SUPABASE_PROJECT_REF": SYNTHETIC_PROD_REF,
                "MIGRATION_DATABASE_URL": "postgresql://sentinel_migrator.abcdefghijklmnopqrst:SynthPw123@aws-0-ap-south-1.pooler.supabase.com:5432/postgres?sslmode=require",
            },
        ),
        (
            "sqlite_rejected",
            {
                "ENVIRONMENT": "production",
                "MIGRATION_DATABASE_URL": "sqlite:///./sentinel.db",
            },
        ),
        (
            "port_6543_rejected",
            {
                "ENVIRONMENT": "production",
                "MIGRATION_DATABASE_URL": "postgresql://sentinel_migrator.abcdefghijklmnopqrst:SynthPw123@aws-0-ap-south-1.pooler.supabase.com:6543/postgres?sslmode=require",
            },
        ),
        (
            "localhost_rejected",
            {
                "ENVIRONMENT": "production",
                "MIGRATION_DATABASE_URL": "postgresql://sentinel_migrator:SynthPw123@127.0.0.1:5432/postgres?sslmode=require",
            },
        ),
        (
            "missing_credentials_rejected",
            {
                "ENVIRONMENT": "production",
                "MIGRATION_DATABASE_URL": "",
            },
        ),
        (
            "passwordless_migration_url_rejected",
            {
                "ENVIRONMENT": "production",
                "MIGRATION_DATABASE_URL": "postgresql://sentinel_migrator.abcdefghijklmnopqrst@aws-0-ap-south-1.pooler.supabase.com:5432/postgres?sslmode=require",
            },
        ),
        (
            "runtime_database_url_leaked_rejected",
            {
                "ENVIRONMENT": "production",
                "DATABASE_URL": "postgresql://sentinel_runtime.abcdefghijklmnopqrst:RuntimePw123@aws-0-ap-south-1.pooler.supabase.com:5432/postgres?sslmode=require",
                "MIGRATION_DATABASE_URL": "postgresql://sentinel_migrator.abcdefghijklmnopqrst:SynthPw123@aws-0-ap-south-1.pooler.supabase.com:5432/postgres?sslmode=require",
            },
        ),
    ],
)
def test_phase3h_migration_preflight_rejects_unsafe_inputs(case_name, env_overrides):
    """Offline migration preflight must fail closed for prod ref, SQLite, port 6543, localhost, missing creds, or DATABASE_URL."""
    res = _run_migration_preflight(env_overrides)
    assert res.returncode != 0, f"Expected preflight failure for {case_name}, got 0:\n{res.stdout}\n{res.stderr}"
    combined = res.stdout + res.stderr
    assert "SynthPw123" not in combined
    assert "RuntimePw123" not in combined
    assert SYNTHETIC_PROD_REF not in combined


def test_phase3h_migration_preflight_fails_closed_when_forbidden_prod_ref_unset():
    """Offline migration preflight must fail closed if FORBIDDEN_PRODUCTION_PROJECT_REF is unset."""
    res = _run_migration_preflight(
        {
            "ENVIRONMENT": "production",
            "MIGRATION_DATABASE_URL": "postgresql://sentinel_migrator.abcdefghijklmnopqrst:SynthMigPw987@aws-0-ap-south-1.pooler.supabase.com:5432/postgres?sslmode=require",
        },
        include_forbidden_ref=False,
    )
    assert res.returncode != 0
    combined = res.stdout + res.stderr
    assert "FORBIDDEN_PRODUCTION_PROJECT_REF" in combined
    assert "SynthMigPw987" not in combined


def test_phase3h_migration_preflight_accepts_valid_isolated_staging():
    """Offline migration preflight passes for valid isolated staging MIGRATION_DATABASE_URL without printing secret."""
    res = _run_migration_preflight(
        {
            "ENVIRONMENT": "production",
            "MIGRATION_DATABASE_URL": "postgresql://sentinel_migrator.abcdefghijklmnopqrst:SynthMigPw987@aws-0-ap-south-1.pooler.supabase.com:5432/postgres?sslmode=require",
        }
    )
    assert res.returncode == 0, f"Preflight failed unexpectedly:\n{res.stdout}\n{res.stderr}"
    combined = res.stdout + res.stderr
    assert "PREFLIGHT STATUS: READY" in combined
    assert "SynthMigPw987" not in combined
    assert SYNTHETIC_PROD_REF not in combined


def test_phase3h_alembic_current_and_upgrade_head_without_app_secrets(tmp_path):
    """Alembic upgrade head and current succeed in ENVIRONMENT=production without SECRET_KEY or INITIAL_ADMIN_PASSWORD."""
    alembic_exe = REPO_ROOT / ".venv" / "Scripts" / "alembic.exe"
    disposable_db = tmp_path / "phase3h_alembic_mig.db"
    clean_env = {
        k: v
        for k, v in os.environ.items()
        if k not in {
            "DATABASE_URL",
            "MIGRATION_DATABASE_URL",
            "SECRET_KEY",
            "INITIAL_ADMIN_PASSWORD",
            "ADMIN_PASSWORD",
            "SECRETS_ENCRYPTION_KEY",
            "ENCRYPTION_KEY",
        }
    }
    clean_env["ENVIRONMENT"] = "production"
    clean_env["MIGRATION_DATABASE_URL"] = f"sqlite:///{disposable_db.as_posix()}"

    up_res = subprocess.run(
        [str(alembic_exe), "upgrade", "head"],
        cwd=str(REPO_ROOT),
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert up_res.returncode == 0, f"alembic upgrade head failed without app secrets:\n{up_res.stdout}\n{up_res.stderr}"

    cur_res = subprocess.run(
        [str(alembic_exe), "current"],
        cwd=str(REPO_ROOT),
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert cur_res.returncode == 0, f"alembic current failed without app secrets:\n{cur_res.stdout}\n{cur_res.stderr}"
    assert "a2b3c4d5e6f8" in cur_res.stdout


@pytest.mark.parametrize("env_mode", ["development", "production"])
def test_phase3h_alembic_fails_closed_without_migration_url_and_no_database_url_fallback(tmp_path, env_mode):
    """Alembic must fail closed when MIGRATION_DATABASE_URL is unset and never fall back to DATABASE_URL."""
    alembic_exe = REPO_ROOT / ".venv" / "Scripts" / "alembic.exe"
    forbidden_runtime_db = tmp_path / f"forbidden_runtime_{env_mode}.db"
    clean_env = {
        k: v
        for k, v in os.environ.items()
        if k not in {"MIGRATION_DATABASE_URL", "SECRET_KEY", "INITIAL_ADMIN_PASSWORD", "ADMIN_PASSWORD"}
    }
    clean_env["ENVIRONMENT"] = env_mode
    clean_env["DATABASE_URL"] = f"sqlite:///{forbidden_runtime_db.as_posix()}"

    res = subprocess.run(
        [str(alembic_exe), "current"],
        cwd=str(REPO_ROOT),
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode != 0
    assert "MIGRATION_DATABASE_URL" in (res.stdout + res.stderr)
    assert not forbidden_runtime_db.exists(), "Alembic fell back to DATABASE_URL"
