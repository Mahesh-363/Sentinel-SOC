import ipaddress
import os
import secrets
from typing import Optional, List, Union
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field, AliasChoices, field_validator, model_validator, ValidationInfo

from backend.app.core.dev_keys import load_or_create_dev_key_bundle

_DEV_ENVIRONMENTS = {"development", "dev", "test", "testing", "local"}


_DEV_DEFAULT_CORS_ORIGINS = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://[::1]:3000",
    "http://localhost:3001",
    "http://127.0.0.1:3001",
    "http://[::1]:3001",
    "http://localhost:3100",
    "http://127.0.0.1:3100",
    "http://localhost:8000",
    "http://127.0.0.1:8000",
]
_PROD_DEFAULT_CORS_ORIGINS = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
]


def is_development_environment(env: Optional[str]) -> bool:
    return str(env or "development").strip().lower() in _DEV_ENVIRONMENTS


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", case_sensitive=True, extra="allow")

    APP_NAME: str = "Sentinel SOC"
    APP_VERSION: str = "1.0.0"
    ENVIRONMENT: str = Field(default="development", validation_alias=AliasChoices("ENVIRONMENT", "APP_ENV"))
    DEBUG: bool = True
    API_V1_STR: str = "/api/v1"
    
    # Security & Tokens
    SECRET_KEY: str = Field(default="", validate_default=True)
    ALGORITHM: str = Field(default="HS256", validation_alias=AliasChoices("ALGORITHM", "JWT_ALGORITHM"))
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24  # 24 hours
    SECRETS_ENCRYPTION_KEY: Optional[str] = Field(
        default=None,
        validation_alias=AliasChoices("SECRETS_ENCRYPTION_KEY", "ENCRYPTION_KEY"),
    )
    ENCRYPTION_KEY_ID: str = Field(
        default="v1",
        validation_alias=AliasChoices("ENCRYPTION_KEY_ID", "SECRETS_ENCRYPTION_KEY_ID"),
    )
    PREVIOUS_ENCRYPTION_KEYS: Optional[str] = Field(
        default=None,
        validation_alias=AliasChoices("PREVIOUS_ENCRYPTION_KEYS", "SECRETS_PREVIOUS_ENCRYPTION_KEYS"),
    )
    LOGIN_RATE_LIMIT_MAX_ATTEMPTS: int = Field(default=5)
    LOGIN_RATE_LIMIT_WINDOW_SECONDS: int = Field(default=300)
    REGISTRATION_RATE_LIMIT_MAX_ATTEMPTS: int = Field(default=5)
    REGISTRATION_RATE_LIMIT_WINDOW_SECONDS: int = Field(default=300)
    REGISTRATION_RATE_LIMIT_ENFORCE_LOCAL: bool = Field(default=False)
    INVITE_ONLY_REGISTRATION: bool = Field(default=False)
    MFA_PENDING_EXPIRY_MINUTES: int = Field(default=10)
    MFA_VERIFY_RATE_LIMIT_MAX_ATTEMPTS: int = Field(default=5)
    MFA_VERIFY_RATE_LIMIT_WINDOW_SECONDS: int = Field(default=300)
    ACCOUNT_RECOVERY_TOKEN_TTL_MINUTES: int = Field(default=30)
    RECOVERY_RATE_LIMIT_MAX_ATTEMPTS: int = Field(default=5)
    RECOVERY_RATE_LIMIT_IP_MAX_ATTEMPTS: int = Field(default=10)
    RECOVERY_RATE_LIMIT_WINDOW_SECONDS: int = Field(default=300)
    INVITE_TOKEN_TTL_HOURS: int = Field(default=72)
    DEFAULT_EVENT_RETENTION_DAYS: int = Field(default=90)
    DEFAULT_AUDIT_RETENTION_DAYS: int = Field(default=365)

    @field_validator("SECRET_KEY")
    @classmethod
    def validate_production_secret_key(cls, v: str, info: ValidationInfo) -> str:
        env = (info.data.get("ENVIRONMENT") if hasattr(info, "data") else None) or os.getenv("ENVIRONMENT") or os.getenv("APP_ENV") or "development"
        v_clean = (v or "").strip()
        insecure_keys = {
            "sentinel-soc-insecure-dev-key-change-in-production-1234567890",
            "sentinel_soc_super_secret_development_key_min_32_bytes_long!!",
            "sentinel_soc_super_secret_production_key_min_32_bytes_long!!",
            "change-me",
            "changeme",
            "secret",
        }
        if not is_development_environment(env):
            if not v_clean or v_clean.lower() in insecure_keys or len(v_clean) < 32:
                raise ValueError(
                    "CRITICAL PRODUCTION SECURITY ERROR: Non-development deployment cannot use an empty, default, or weak SECRET_KEY. "
                    "You must configure a private, high-entropy 32+ byte key via the SECRET_KEY environment variable."
                )
            return v_clean
        if not v_clean:
            return str(load_or_create_dev_key_bundle()["secret_key"])
        return v_clean
    
    # Initial Administrator Credentials (Bootstrap / First-Run Setup)
    INITIAL_ADMIN_EMAIL: str = Field(
        default="admin@sentinelsoc.com",
        validation_alias=AliasChoices("INITIAL_ADMIN_EMAIL", "ADMIN_EMAIL")
    )
    INITIAL_ADMIN_PASSWORD: Optional[str] = Field(
        default=None,
        validate_default=True,
        validation_alias=AliasChoices("INITIAL_ADMIN_PASSWORD", "ADMIN_PASSWORD")
    )

    @field_validator("INITIAL_ADMIN_PASSWORD")
    @classmethod
    def validate_production_admin_password(cls, v: Optional[str], info: ValidationInfo) -> Optional[str]:
        env = (info.data.get("ENVIRONMENT") if hasattr(info, "data") else None) or os.getenv("ENVIRONMENT") or os.getenv("APP_ENV") or "development"
        if not is_development_environment(env):
            insecure_passwords = [
                "sentineladmin123!",
                "admin1234567890",
                "password12345678",
                "change-me-immediately",
                "changeme12345678",
                "sentinel_admin_password",
                "sentineladmin123",
            ]
            if not v or not v.strip():
                raise ValueError(
                    "CRITICAL PRODUCTION SECURITY ERROR: INITIAL_ADMIN_PASSWORD must be explicitly provided in production. "
                    "You must configure a strong password (minimum 16 characters) via the INITIAL_ADMIN_PASSWORD or ADMIN_PASSWORD environment variable."
                )
            v_clean = v.strip()
            if len(v_clean) < 16 or v_clean.lower() in insecure_passwords:
                raise ValueError(
                    f"CRITICAL PRODUCTION SECURITY ERROR: INITIAL_ADMIN_PASSWORD is too weak (length {len(v_clean)} < 16 or matches known insecure defaults). "
                    "Production administrator passwords must be at least 16 characters long."
                )
            return v_clean
        else:
            if not v or not v.strip():
                return None
            return v.strip()

    # Database: Supports SQLite (for zero-friction local/dev fallback) and PostgreSQL
    DATABASE_URL: str = Field(
        default="sqlite:///./sentinel.db",
        description="SQLAlchemy runtime database connection string (sentinel_runtime)"
    )
    MIGRATION_DATABASE_URL: Optional[str] = Field(
        default=None,
        description="Dedicated migration/bootstrap database connection string (sentinel_migrator)"
    )
    WORKER_DATABASE_URL: Optional[str] = Field(
        default=None,
        description="Dedicated outbox worker database connection string (sentinel_worker)"
    )
    DB_POOL_SIZE: int = Field(default=10)
    DB_MAX_OVERFLOW: int = Field(default=20)
    DB_POOL_RECYCLE: int = Field(default=1800)
    DB_POOL_PRE_PING: bool = Field(default=True)
    RLS_ENFORCEMENT_ENABLED: bool = Field(default=False)
    
    # Redis & Background Tasks
    REDIS_URL: str = Field(default="redis://127.0.0.1:6379/0")
    REDIS_ENABLED: bool = Field(default=False)
    RATE_LIMIT_KEY_PREFIX: str = Field(default="sentinel")
    
    # CORS
    BACKEND_CORS_ORIGINS: Union[List[str], str, None] = Field(
        default=None,
        validate_default=True,
        validation_alias=AliasChoices("BACKEND_CORS_ORIGINS", "CORS_ORIGINS")
    )

    @field_validator("BACKEND_CORS_ORIGINS")
    @classmethod
    def parse_cors_origins(cls, v: Union[str, List[str], None], info: ValidationInfo) -> List[str]:
        env = (info.data.get("ENVIRONMENT") if hasattr(info, "data") else None) or os.getenv("ENVIRONMENT") or os.getenv("APP_ENV") or "development"
        if v is None or (isinstance(v, str) and not v.strip()):
            return list(_DEV_DEFAULT_CORS_ORIGINS if is_development_environment(env) else _PROD_DEFAULT_CORS_ORIGINS)

        if isinstance(v, str):
            raw = v.strip()
            parsed: Optional[List[str]] = None
            if raw.startswith("[") and raw.endswith("]"):
                import json
                try:
                    loaded = json.loads(raw)
                    if isinstance(loaded, list):
                        parsed = [str(item) for item in loaded]
                except Exception:
                    parsed = None
            origins = parsed if parsed is not None else [origin.strip() for origin in raw.split(",") if origin.strip()]
        else:
            origins = [str(origin).strip() for origin in v]

        normalized = [origin.rstrip("/") for origin in origins if origin and origin.strip()]
        if "*" in normalized:
            raise ValueError(
                "CRITICAL CORS SECURITY ERROR: Wildcard '*' origin is disallowed when allow_credentials=True. "
                "Specify explicit origins in CORS_ORIGINS."
            )
        return normalized
    
    # Reverse Proxy & Trusted Proxy Security
    TRUSTED_PROXIES: Union[List[str], str] = Field(
        default=["127.0.0.1", "::1"],
        validation_alias=AliasChoices("TRUSTED_PROXIES", "TRUSTED_PROXIES_CIDRS")
    )

    @field_validator("TRUSTED_PROXIES")
    @classmethod
    def parse_trusted_proxies(cls, v: Union[str, List[str]]) -> List[str]:
        proxies = [p.strip() for p in v.split(",") if p.strip()] if isinstance(v, str) else [str(p).strip() for p in v if str(p).strip()]
        if not proxies:
            raise ValueError(
                "SECURITY ERROR: TRUSTED_PROXIES cannot be empty. "
                "Specify explicit reverse proxy IPs or CIDRs (e.g., 127.0.0.1,::1)."
            )
        disallowed_wildcards = {"*", "0.0.0.0/0", "::/0"}
        validated: List[str] = []
        for entry in proxies:
            if entry == "*":
                raise ValueError(
                    "SECURITY ERROR: Wildcard '*' is disallowed in TRUSTED_PROXIES. "
                    "Specify explicit reverse proxy IPs or CIDRs."
                )
            if entry in {"0.0.0.0/0", "::/0"}:
                raise ValueError(
                    f"SECURITY ERROR: Catch-all '{entry}' is disallowed in TRUSTED_PROXIES. "
                    "Specify explicit reverse proxy IPs or CIDRs."
                )
            try:
                net = ipaddress.ip_network(entry, strict=False)
            except ValueError as exc:
                raise ValueError(
                    f"SECURITY ERROR: Invalid IP or CIDR '{entry}' in TRUSTED_PROXIES."
                ) from exc
            if net.prefixlen == 0:
                raise ValueError(
                    f"SECURITY ERROR: Catch-all prefix '{entry}' is disallowed in TRUSTED_PROXIES."
                )
            validated.append(entry)
        return validated
    
    # Logging Configuration
    LOG_LEVEL: str = Field(default="INFO", validation_alias=AliasChoices("LOG_LEVEL", "LOGGING_LEVEL"))
    LOG_FILE: Optional[str] = Field(default="logs/sentinel.log")

    # AI Provider: Free Tier & Local Only
    AI_PROVIDER: str = Field(default="none")  # "gemini", "local", "none", "fallback"
    GEMINI_API_KEY: Optional[str] = Field(default=None)
    GEMINI_MODEL: str = Field(default="gemini-1.5-flash")
    LOCAL_AI_BASE_URL: str = Field(
        default="http://localhost:11434/v1",
        validation_alias=AliasChoices("LOCAL_AI_BASE_URL", "LOCAL_AI_URL")
    )
    LOCAL_AI_MODEL: str = Field(default="llama3.2")
    AI_DAILY_QUOTA_LIMIT: int = Field(default=1000)

    @field_validator("LOCAL_AI_BASE_URL", mode="before")
    @classmethod
    def normalize_local_ai_url(cls, v: str) -> str:
        if isinstance(v, str) and v.strip():
            v = v.strip().rstrip("/")
            if not v.endswith("/v1"):
                v = f"{v}/v1"
        return v
    
    # Threat Intelligence Providers (Optional / Free-Tier)
    ABUSEIPDB_API_KEY: Optional[str] = Field(default=None)
    ALIENVAULT_OTX_KEY: Optional[str] = Field(
        default=None,
        validation_alias=AliasChoices("ALIENVAULT_OTX_KEY", "OTX_API_KEY")
    )
    GREYNOISE_API_KEY: Optional[str] = Field(default=None)
    SPAMHAUS_DQS_KEY: Optional[str] = Field(default=None)
    ABUSECH_AUTH_KEY: Optional[str] = Field(default=None)
    THREAT_INTEL_CACHE_TTL_HOURS: int = Field(default=6)
    
    # Email / Notifications (Safe Dev Fallback)
    EMAIL_ENABLED: bool = Field(default=False, validation_alias=AliasChoices("EMAIL_ENABLED", "SMTP_ENABLED"))
    SMTP_HOST: Optional[str] = Field(default=None)
    SMTP_PORT: int = Field(default=587)
    SMTP_USER: Optional[str] = Field(default=None)
    SMTP_PASSWORD: Optional[str] = Field(default=None)
    EMAILS_FROM_NAME: str = "Sentinel SOC"
    EMAILS_FROM_EMAIL: str = Field(
        default="alerts@sentinel.local",
        validation_alias=AliasChoices("EMAILS_FROM_EMAIL", "SMTP_FROM")
    )
    
    # Sensors
    SENSOR_HEARTBEAT_TIMEOUT_SECONDS: int = 120
    SENSOR_OFFLINE_AFTER_SECONDS: int = 300
    SENSOR_TOKEN_EXPIRY_HOURS: int = 48
    SENSOR_LATEST_VERSION: str = "3.0.0"
    SENSOR_CONTROLLER_PORT: int = 7432
    
    # AWS Integration (Disabled by default, optional)
    AWS_ENABLED: bool = Field(default=False)

    # Public No-Account Demo Controls & Staging Access Protection
    PUBLIC_DEMO_ENABLED: bool = Field(default=True)
    PUBLIC_DEMO_RATE_LIMIT_MAX_REQUESTS: int = Field(default=60)
    PUBLIC_DEMO_RATE_LIMIT_WINDOW_SECONDS: int = Field(default=60)
    STAGING_ACCESS_PROTECTION_ENABLED: bool = Field(default=False)
    STAGING_ACCESS_TOKEN: Optional[str] = Field(default=None)
    MAX_REQUEST_BODY_BYTES: int = Field(default=2 * 1024 * 1024)
    AWS_REGION: str = "us-east-1"
    AWS_ROLE_ARN: Optional[str] = None

    @model_validator(mode="after")
    def validate_staging_access_protection(self) -> "Settings":
        if self.STAGING_ACCESS_PROTECTION_ENABLED:
            token = (self.STAGING_ACCESS_TOKEN or "").strip()
            if len(token) < 24:
                raise ValueError(
                    "CRITICAL SECURITY ERROR: STAGING_ACCESS_PROTECTION_ENABLED=True requires a "
                    "STAGING_ACCESS_TOKEN of at least 24 characters."
                )
            self.STAGING_ACCESS_TOKEN = token
        return self

settings = Settings()
