from typing import Optional
import os
from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool
from backend.app.config import is_development_environment, settings
from backend.app.core.rls_context import apply_rls_on_begin, clear_rls_context, init_app_rls_context
from backend.app.db.base import Base, normalize_db_url


# Runtime engine (sentinel_runtime / least-privilege)
db_url = normalize_db_url(settings.DATABASE_URL)

# Determine engine arguments based on database dialect
engine_kwargs = {
    "echo": False,
    "pool_pre_ping": settings.DB_POOL_PRE_PING
}

if db_url.startswith("sqlite"):
    engine_kwargs["connect_args"] = {"check_same_thread": False}
else:
    # Enterprise connection pooling for PostgreSQL
    engine_kwargs["pool_size"] = settings.DB_POOL_SIZE
    engine_kwargs["max_overflow"] = settings.DB_MAX_OVERFLOW
    engine_kwargs["pool_recycle"] = settings.DB_POOL_RECYCLE

engine = create_engine(db_url, **engine_kwargs)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
event.listen(SessionLocal, "after_begin", apply_rls_on_begin)


def get_migration_engine(migration_url: Optional[str] = None) -> Engine:
    """
    Create a dedicated engine for migrations and bootstrap seeding using
    MIGRATION_DATABASE_URL (sentinel_migrator). Never falls back to postgres
    or runtime DATABASE_URL if MIGRATION_DATABASE_URL is invalid.
    """
    raw_url = (migration_url if migration_url is not None else settings.MIGRATION_DATABASE_URL) or ""
    raw_url = raw_url.strip()
    if not raw_url:
        raise RuntimeError(
            "MIGRATION_DATABASE_URL is not configured. Refusing to use runtime DATABASE_URL for privileged migration/bootstrap."
        )
    norm_url = normalize_db_url(raw_url)
    kwargs = {"echo": False, "pool_pre_ping": True}
    if norm_url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
    else:
        kwargs["poolclass"] = NullPool
    return create_engine(norm_url, **kwargs)


def get_migration_session_factory(migration_url: Optional[str] = None):
    """Return (migration_engine, sessionmaker) without runtime RLS after_begin hooks."""
    mig_engine = get_migration_engine(migration_url=migration_url)
    return mig_engine, sessionmaker(autocommit=False, autoflush=False, bind=mig_engine)


def get_worker_claim_engine(worker_url: Optional[str] = None) -> Optional[Engine]:
    """
    Create a dedicated engine for OutboxWorker job claiming using
    WORKER_DATABASE_URL (sentinel_worker), without SET LOCAL ROLE sentinel_app hooks.
    Fails closed in non-development or RLS-enforced environments if unset.
    Returns None in local development/SQLite when WORKER_DATABASE_URL is unset.
    """
    raw_url = (
        worker_url
        if worker_url is not None
        else (settings.WORKER_DATABASE_URL or os.getenv("WORKER_DATABASE_URL") or "")
    ).strip()
    if not raw_url:
        if settings.RLS_ENFORCEMENT_ENABLED or not is_development_environment(settings.ENVIRONMENT):
            raise RuntimeError(
                "WORKER_DATABASE_URL is not configured. Refusing to run OutboxWorker with runtime DATABASE_URL."
            )
        return None
    norm_url = normalize_db_url(raw_url)
    kwargs = {"echo": False, "pool_pre_ping": True}
    if norm_url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
    else:
        kwargs["poolclass"] = NullPool
    return create_engine(norm_url, **kwargs)


def get_worker_session_factory(worker_url: Optional[str] = None):
    """
    Return (worker_engine, claim_sessionmaker, exec_sessionmaker).
    claim_sessionmaker executes as sentinel_worker (no SET LOCAL ROLE sentinel_app)
    so it can invoke worker_claim_outbox_jobs(). exec_sessionmaker attaches
    apply_rls_on_begin so each claimed job runs under SET LOCAL ROLE sentinel_app
    with app.current_org_id enforced.
    """
    worker_engine = get_worker_claim_engine(worker_url=worker_url)
    if worker_engine is None:
        return None, SessionLocal, SessionLocal
    claim_factory = sessionmaker(autocommit=False, autoflush=False, bind=worker_engine)
    exec_factory = sessionmaker(autocommit=False, autoflush=False, bind=worker_engine)
    event.listen(exec_factory, "after_begin", apply_rls_on_begin)
    return worker_engine, claim_factory, exec_factory


def get_db():
    db = SessionLocal()
    init_app_rls_context(db)
    try:
        yield db
    finally:
        clear_rls_context(db)
        db.close()
