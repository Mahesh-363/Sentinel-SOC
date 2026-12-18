import os
import logging
import secrets
from logging.handlers import RotatingFileHandler
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.app.config import is_development_environment, settings
from backend.app.database import engine
from backend.app.db.seed import seed_database
import backend.app.models

# Configure production-ready structured logging
log_handlers = [logging.StreamHandler()]
if settings.LOG_FILE:
    log_dir = os.path.dirname(settings.LOG_FILE)
    if log_dir:
        os.makedirs(log_dir, exist_ok=True)
    file_handler = RotatingFileHandler(
        settings.LOG_FILE,
        maxBytes=10 * 1024 * 1024,  # 10 MB
        backupCount=5,
        encoding="utf-8"
    )
    log_handlers.append(file_handler)

logging.basicConfig(
    level=getattr(logging, settings.LOG_LEVEL.upper(), logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=log_handlers
)
logger = logging.getLogger("sentinel.app")

# Routers
from backend.app.api.v1.auth import router as auth_router
from backend.app.api.v1.organizations import router as orgs_router
from backend.app.api.v1.dashboard import router as dashboard_router
from backend.app.api.v1.assets import router as assets_router
from backend.app.api.v1.sensors import router as sensors_router
from backend.app.api.v1.posture import router as posture_router
from backend.app.api.v1.network import router as network_router
from backend.app.api.v1.ip_intelligence import router as ip_router
from backend.app.api.v1.events import router as events_router
from backend.app.api.v1.detections import router as detections_router
from backend.app.api.v1.vulnerabilities import router as vulnerabilities_router
from backend.app.api.v1.incidents import router as incidents_router
from backend.app.api.v1.notifications import router as notifications_router
from backend.app.api.v1.ai_analyst import router as ai_analyst_router
from backend.app.api.v1.ai_helpdesk import router as ai_helpdesk_router
from backend.app.api.v1.response import router as response_router
from backend.app.api.v1.aws import router as aws_router
from backend.app.api.v1.simulation import router as simulation_router
from backend.app.api.v1.reports import router as reports_router
from backend.app.api.v1.admin import router as admin_router
from backend.app.api.v1.secrets import router as secrets_router
from backend.app.api.v1.privacy import router as privacy_router
from backend.app.api.v1.public_demo import router as public_demo_router

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: database schema must be managed via Alembic.
    # Never execute privileged bootstrap seeding under runtime sentinel_runtime when RLS is enforced.
    if settings.MIGRATION_DATABASE_URL or (
        not settings.RLS_ENFORCEMENT_ENABLED and is_development_environment(settings.ENVIRONMENT)
    ):
        seed_database()
    else:
        logger.info(
            "Skipping startup seed_database(): runtime process does not hold migration/bootstrap credentials."
        )

    # M4: Warn operators when Redis is absent — rate limits are per-process only
    _redis_url = getattr(settings, "REDIS_URL", None)
    _default_redis = "redis://127.0.0.1:6379/0"
    if not _redis_url or str(_redis_url).strip() in ("", _default_redis):
        logger.warning(
            "PUBLIC DEMO RATE LIMITER: Redis not configured — using per-process "
            "in-memory sliding window. Rate limits reset on every container restart "
            "and are NOT shared across multiple backend instances. Configure REDIS_URL "
            "(e.g. Upstash free tier) for persistent distributed rate limiting."
        )

    yield
    # Shutdown: Clean up any background connections if needed

_is_dev = is_development_environment(settings.ENVIRONMENT)
app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Sentinel Security Operations Center (SOC) — AI-assisted Security Operations Center platform.",
    lifespan=lifespan,
    docs_url="/docs" if _is_dev else None,
    redoc_url="/redoc" if _is_dev else None,
    openapi_url="/openapi.json" if _is_dev else None,
)

# Public Network Visibility Collector, Staging Access Gate, Request Size Cap & Security Headers
@app.middleware("http")
async def observe_public_traffic(request: Request, call_next):
    from backend.app.core.audit import resolve_client_ip
    if (
        settings.STAGING_ACCESS_PROTECTION_ENABLED
        and request.method != "OPTIONS"
        and request.url.path != "/health"
    ):
        provided_key = (request.headers.get("x-staging-access-key") or "").strip()
        expected_key = (settings.STAGING_ACCESS_TOKEN or "").strip()
        if not expected_key or not provided_key or not secrets.compare_digest(provided_key, expected_key):
            return JSONResponse(
                status_code=401,
                content={"detail": "Staging access key required."},
                headers={"Cache-Control": "no-store"},
            )

    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > settings.MAX_REQUEST_BODY_BYTES:
                return JSONResponse(
                    status_code=413,
                    content={"detail": "Request payload too large."},
                )
        except ValueError:
            pass

    request.state.client_ip = resolve_client_ip(request) or "unknown"
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    return response

# Register CORSMiddleware AFTER custom HTTP middlewares so it sits outermost in Starlette's stack
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.BACKEND_CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=[
        "Authorization",
        "Content-Type",
        "X-Organization-Id",
        "X-Staging-Access-Key",
        "Cache-Control",
        "Pragma",
        "Accept",
        "Accept-Language",
        "Content-Language",
    ],
    expose_headers=[
        "X-Total-Count",
        "X-Limit",
        "X-Offset",
        "X-Has-More",
    ],
    allow_private_network=is_development_environment(settings.ENVIRONMENT),
)

# Register API v1 Routers
app.include_router(auth_router, prefix=settings.API_V1_STR)
app.include_router(orgs_router, prefix=settings.API_V1_STR)
app.include_router(dashboard_router, prefix=settings.API_V1_STR)
app.include_router(assets_router, prefix=settings.API_V1_STR)
app.include_router(sensors_router, prefix=settings.API_V1_STR)
app.include_router(posture_router, prefix=settings.API_V1_STR)
app.include_router(network_router, prefix=settings.API_V1_STR)
app.include_router(ip_router, prefix=settings.API_V1_STR)
app.include_router(vulnerabilities_router, prefix=settings.API_V1_STR)
app.include_router(events_router, prefix=settings.API_V1_STR)
app.include_router(detections_router, prefix=settings.API_V1_STR)
app.include_router(incidents_router, prefix=settings.API_V1_STR)
app.include_router(notifications_router, prefix=settings.API_V1_STR)
app.include_router(ai_analyst_router, prefix=settings.API_V1_STR)
app.include_router(ai_helpdesk_router, prefix=settings.API_V1_STR)
app.include_router(response_router, prefix=settings.API_V1_STR)
app.include_router(aws_router, prefix=settings.API_V1_STR)
app.include_router(simulation_router, prefix=settings.API_V1_STR)
app.include_router(reports_router, prefix=settings.API_V1_STR)
app.include_router(admin_router, prefix=settings.API_V1_STR)
app.include_router(secrets_router, prefix=settings.API_V1_STR)
app.include_router(privacy_router, prefix=settings.API_V1_STR)
app.include_router(public_demo_router, prefix=settings.API_V1_STR)

@app.get("/health")
def health():
    db_status = "connected"
    db_error = None
    try:
        from sqlalchemy import text
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception as e:
        db_status = "error"
        # M2: Sanitize raw exception text in production to prevent information leakage
        if is_development_environment(settings.ENVIRONMENT):
            db_error = str(e)
        else:
            db_error = "Database connection failed"

    overall_status = "healthy" if db_status == "connected" else "degraded"
    status_code = 200 if overall_status == "healthy" else 503

    if is_development_environment(settings.ENVIRONMENT):
        content = {
            "status": overall_status,
            "app": settings.APP_NAME,
            "version": settings.APP_VERSION,
            "environment": settings.ENVIRONMENT,
            "database": {
                "status": db_status,
                "dialect": engine.dialect.name,
                "error": db_error
            }
        }
    else:
        content = {
            "status": overall_status,
            "database": {
                "status": db_status,
            }
        }
    return JSONResponse(status_code=status_code, content=content)

@app.get("/")
def root():
    if is_development_environment(settings.ENVIRONMENT):
        return {
            "app": settings.APP_NAME,
            "version": settings.APP_VERSION,
            "docs": "/docs",
            "health": "/health"
        }
    return {
        "app": settings.APP_NAME,
        "status": "online",
        "health": "/health"
    }
