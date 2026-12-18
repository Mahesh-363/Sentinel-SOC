"""Transaction-local PostgreSQL RLS role & tenant/user GUC context management."""
from __future__ import annotations

from typing import Any, Optional
from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.config import settings

RLS_ROLE_NAME = "sentinel_app"
_UNSET = object()


def is_rls_enforced(db: Session) -> bool:
    if not settings.RLS_ENFORCEMENT_ENABLED:
        return False
    bind = db.get_bind()
    return bool(bind is not None and bind.dialect.name == "postgresql")


def init_app_rls_context(
    db: Session,
    *,
    org_id: Optional[str] = None,
    user_id: Optional[str] = None,
) -> None:
    db.info["rls_ctx"] = {"mode": "app", "org_id": org_id, "user_id": user_id}


def set_bootstrap_context(db: Session) -> None:
    db.info["rls_ctx"] = {"mode": "bootstrap", "org_id": None, "user_id": None}


def clear_rls_context(db: Session) -> None:
    db.info.pop("rls_ctx", None)


def _apply_ctx_on_connection(connection: Any, ctx: dict) -> None:
    if ctx.get("mode") == "bootstrap":
        return
    org_val = ctx.get("org_id") or ""
    user_val = ctx.get("user_id") or ""
    # Execute without try/except so any role-switch failure aborts the transaction immediately.
    connection.execute(text(f"SET LOCAL ROLE {RLS_ROLE_NAME}"))
    connection.execute(
        text(
            "SELECT set_config('app.current_org_id', :org_id, true), "
            "set_config('app.current_user_id', :user_id, true)"
        ),
        {"org_id": org_val, "user_id": user_val},
    )


def set_rls_context(
    db: Session,
    *,
    org_id: Any = _UNSET,
    user_id: Any = _UNSET,
    apply_now: bool = True,
) -> None:
    ctx = dict(db.info.get("rls_ctx") or {"mode": "app", "org_id": None, "user_id": None})
    ctx["mode"] = "app"
    if org_id is not _UNSET:
        ctx["org_id"] = org_id
    if user_id is not _UNSET:
        ctx["user_id"] = user_id
    db.info["rls_ctx"] = ctx

    if apply_now and is_rls_enforced(db):
        conn = db.connection()
        _apply_ctx_on_connection(conn, ctx)


def apply_rls_on_begin(session: Session, transaction: Any, connection: Any) -> None:
    """SQLAlchemy Session `after_begin` hook: re-apply SET LOCAL ROLE & GUCs on every root txn."""
    if getattr(transaction, "nested", False):
        return
    if not settings.RLS_ENFORCEMENT_ENABLED or connection.dialect.name != "postgresql":
        return
    ctx = session.info.get("rls_ctx") or {"mode": "app", "org_id": None, "user_id": None}
    _apply_ctx_on_connection(connection, ctx)
