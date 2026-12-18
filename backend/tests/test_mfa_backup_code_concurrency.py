"""Regression tests for single-use MFA backup-code consumption and PostgreSQL row-level locking."""
import hashlib
import json
import shutil
import socket
import subprocess
import threading
import time
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from backend.app.core.crypto import encrypt_secret, generate_backup_codes, generate_totp_secret
from backend.app.core.mfa_service import verify_user_mfa_with_status
from backend.app.core.security import hash_password
from backend.app.models.auth import User


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _seed_mfa_user(db: Session, email: str) -> tuple[User, list[str]]:
    secret = generate_totp_secret()
    plain_codes, hashed_codes = generate_backup_codes()
    user = User(
        email=email,
        hashed_password=hash_password("StrongPassword123!"),
        full_name="Backup Code User",
        is_active=True,
        mfa_enabled=True,
        mfa_secret=encrypt_secret(secret),
        mfa_backup_codes_hash=json.dumps(hashed_codes),
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user, plain_codes


def test_backup_code_valid_consumption_reuse_invalid_and_rollback(client: TestClient, db_session: Session):
    user, codes = _seed_mfa_user(db_session, "backup-unit@sentinelsoc.com")
    initial_hashes = user.mfa_backup_codes_hash

    # 1. Invalid backup code does not modify stored backup codes
    login_bad = client.post(
        "/api/v1/auth/login",
        json={"email": user.email, "password": "StrongPassword123!", "mfa_code": "ZZZZ-9999"},
    )
    assert login_bad.status_code == 401
    db_session.refresh(user)
    assert user.mfa_backup_codes_hash == initial_hashes

    # 2. Rollback after consuming a code leaves the code unconsumed
    savepoint = db_session.begin_nested()
    ok, _, _, _ = verify_user_mfa_with_status(user, codes[0], allow_backup=True, db=db_session)
    assert ok is True
    savepoint.rollback()
    db_session.refresh(user)
    assert user.mfa_backup_codes_hash == initial_hashes

    # 3. Valid backup-code consumption (case-insensitive) succeeds and removes only that code
    login_ok = client.post(
        "/api/v1/auth/login",
        json={"email": user.email, "password": "StrongPassword123!", "mfa_code": codes[0].lower()},
    )
    assert login_ok.status_code == 200
    assert login_ok.json()["access_token"]
    db_session.refresh(user)
    remaining = json.loads(user.mfa_backup_codes_hash)
    assert len(remaining) == len(codes) - 1
    assert hashlib.sha256(codes[0].upper().encode("utf-8")).hexdigest() not in remaining

    # 4. Reuse of already-consumed backup code is rejected
    login_reuse = client.post(
        "/api/v1/auth/login",
        json={"email": user.email, "password": "StrongPassword123!", "mfa_code": codes[0]},
    )
    assert login_reuse.status_code == 401

    # 5. Detached user without an active Session raises RuntimeError when allow_backup=True
    detached_user = User(
        id=user.id,
        email=user.email,
        hashed_password=user.hashed_password,
        full_name=user.full_name,
        mfa_enabled=True,
        mfa_secret=user.mfa_secret,
        mfa_backup_codes_hash=user.mfa_backup_codes_hash,
    )
    with pytest.raises(RuntimeError, match="Active SQLAlchemy Session is required"):
        verify_user_mfa_with_status(detached_user, codes[1], allow_backup=True)


@pytest.mark.skipif(not shutil.which("docker"), reason="Docker unavailable for PostgreSQL FOR UPDATE concurrency test")
def test_concurrent_backup_code_consumption_postgresql_row_lock():
    """Verify SELECT ... FOR UPDATE prevents concurrent double-consumption on PostgreSQL 17."""
    port = _find_free_port()
    container_name = f"sentinel_pg17_mfa_lock_test_{port}"
    pg_user = "sentinel_test"
    pg_pass = "test_only_pw_123"
    pg_db = "mfa_lock_test"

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
    try:
        pg_url = f"postgresql+psycopg2://{pg_user}:{pg_pass}@127.0.0.1:{port}/{pg_db}"
        pg_engine = create_engine(pg_url, pool_pre_ping=True, connect_args={"connect_timeout": 3})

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

        User.__table__.create(bind=pg_engine)
        PgSession = sessionmaker(autocommit=False, autoflush=False, bind=pg_engine)

        with PgSession() as setup_db:
            user, codes = _seed_mfa_user(setup_db, "concurrent-pg@sentinelsoc.com")
            user_id = user.id
            target_code = codes[0]

        barrier = threading.Barrier(2)
        results: list[bool] = []
        errors: list[BaseException] = []
        results_lock = threading.Lock()

        def worker():
            try:
                with PgSession() as db:
                    # Both threads load the User row before either acquires FOR UPDATE
                    u = db.query(User).filter(User.id == user_id).first()
                    assert u is not None
                    barrier.wait(timeout=10)
                    ok, _, _, _ = verify_user_mfa_with_status(u, target_code, allow_backup=True, db=db)
                    if ok:
                        db.commit()
                    else:
                        db.rollback()
                    with results_lock:
                        results.append(ok)
            except BaseException as exc:
                with results_lock:
                    errors.append(exc)

        t1 = threading.Thread(target=worker)
        t2 = threading.Thread(target=worker)
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)

        assert not t1.is_alive() and not t2.is_alive(), "Worker thread did not terminate within timeout"
        if errors:
            raise errors[0]
        assert len(results) == 2, f"Expected 2 results, got {len(results)}: {results}"
        assert results.count(True) == 1 and results.count(False) == 1, f"Expected [True, False], got {results}"

        with PgSession() as verify_db:
            final_user = verify_db.query(User).filter(User.id == user_id).first()
            remaining = json.loads(final_user.mfa_backup_codes_hash)
            assert len(remaining) == len(codes) - 1
            assert hashlib.sha256(target_code.upper().encode("utf-8")).hexdigest() not in remaining
    finally:
        if pg_engine is not None:
            pg_engine.dispose()
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, text=True)
