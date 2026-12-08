"""Dedicated migration configuration decoupled from full application runtime Settings()."""
from typing import Optional

from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from backend.app.db.base import normalize_db_url


class MigrationSettings(BaseSettings):
    """Minimal settings required for Alembic migrations without runtime secrets."""

    model_config = SettingsConfigDict(env_file=".env", case_sensitive=True, extra="ignore")

    ENVIRONMENT: str = Field(
        default="development",
        validation_alias=AliasChoices("ENVIRONMENT", "APP_ENV"),
    )
    RLS_ENFORCEMENT_ENABLED: bool = Field(default=False)
    MIGRATION_DATABASE_URL: Optional[str] = Field(default=None)

    def get_migration_database_url(self) -> str:
        """Return normalized MIGRATION_DATABASE_URL or fail closed without DATABASE_URL fallback."""
        raw = (self.MIGRATION_DATABASE_URL or "").strip()
        if not raw:
            raise RuntimeError(
                "MIGRATION_DATABASE_URL must be configured for Alembic; "
                "refusing to fall back to runtime DATABASE_URL."
            )
        return normalize_db_url(raw)
