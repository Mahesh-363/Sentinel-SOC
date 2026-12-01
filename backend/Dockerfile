# Sentinel SOC Backend Dockerfile
FROM python:3.11-slim

WORKDIR /app

# Install system dependencies if needed (e.g. for psycopg2/network tools)
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    iproute2 \
    && rm -rf /var/lib/apt/lists/*

# Install Python requirements
COPY backend/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

# Copy backend application source code and migration files
COPY backend /app/backend
COPY alembic.ini /app/alembic.ini
COPY alembic /app/alembic

# Create non-root user and log/evidence directories
RUN useradd -m -u 10001 sentinel && mkdir -p /app/logs /app/var/evidence && chown -R sentinel:sentinel /app

USER sentinel

# Environment defaults
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PORT=8000

EXPOSE 8000

# Health check
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:${PORT:-8000}/health || exit 1

# Start Uvicorn ASGI server with explicit trusted proxy header support
CMD ["sh", "-c", "exec python -m uvicorn backend.app.main:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips=\"${TRUSTED_PROXIES:-127.0.0.1,::1}\""]
