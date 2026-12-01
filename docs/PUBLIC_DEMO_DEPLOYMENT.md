# Sentinel SOC — Public Demo Deployment Guide (₹0 Free-Tier Blueprint)

> **Status:** Deployment configuration prepared locally. **Do not deploy publicly without explicit owner approval.**

## 1. Free-Tier Architecture & Realistic Limitations

| Component | Recommended Free Tier | Known Limitations |
| :--- | :--- | :--- |
| **Frontend** | Vercel Hobby (`frontend/`) | Commercial use restrictions on Hobby; `NEXT_PUBLIC_API_URL` baked at build time. |
| **Backend API** | Render Free Web Service (or Koyeb/Fly) | 512 MB RAM; spins down after 15 min idle (30–50s cold start); ephemeral disk (never store SQLite here). |
| **Database** | Neon or Supabase Free PostgreSQL | 500 MB storage cap; connection limits; pause/compute hour limits on free tiers. |
| **Redis (Optional)** | Upstash Free Redis (or omit `REDIS_URL`) | 10k commands/day on free tier; Sentinel falls back cleanly to in-memory rate limiting if `REDIS_URL` is unset. |

## 2. Required Production Environment Variables

- `APP_ENV=production`
- `DEBUG=false`
- `DATABASE_URL=postgresql://...` (managed PostgreSQL; never SQLite on ephemeral container disk)
- `SECRET_KEY=<48-byte-urlsafe-secret>`
- `ENCRYPTION_KEY=<fernet-key>`
- `INITIAL_ADMIN_PASSWORD=<16+-char-strong-password>`
- `CORS_ORIGINS=https://<your-vercel-domain>` (never `*`)
- `TRUSTED_PROXIES=<reverse-proxy-ip-or-cidr>` (never `*`)
- `PUBLIC_DEMO_ENABLED=true` (set to `false` for instant emergency kill-switch without DB reset)
- `PUBLIC_DEMO_RATE_LIMIT_MAX_REQUESTS=60`
- `PUBLIC_DEMO_RATE_LIMIT_WINDOW_SECONDS=60`
- `NEXT_PUBLIC_API_URL=https://<your-backend-domain>/api/v1`

## 3. Production Startup & Migration Procedure

1. Run Alembic migrations before starting the web server:
   ```bash
   alembic upgrade head
   ```
2. Start FastAPI with explicit trusted proxies:
   ```bash
   uvicorn backend.app.main:app --host 0.0.0.0 --port $PORT --proxy-headers --forwarded-allow-ips="${TRUSTED_PROXIES}"
   ```
3. Verify `/health` returns `200 OK` and run `python scripts/smoke_test_public_demo.py https://<your-backend-domain>`.

## 4. Backup, Recovery & Emergency Disable

- **Emergency Demo Disable:** Set `PUBLIC_DEMO_ENABLED=false` in the backend environment and restart/redeploy. All `/api/v1/public-demo/*` endpoints immediately return `HTTP 503` without touching the database.
- **Database Backup:** Use `pg_dump` before any schema migration (`alembic upgrade head`) and test restore on a staging DB.
- **HTTPS & Domain Checklist:** Enforce TLS 1.2+, set `CORS_ORIGINS` strictly to the HTTPS frontend origin, and verify `X-Content-Type-Options: nosniff` and `X-Frame-Options: DENY` headers.

## 5. Rate Limiting Behaviour

| Scenario | Behaviour |
| :--- | :--- |
| **`REDIS_URL` set (e.g. Upstash)** | Sliding-window rate limits are shared across all backend instances and persist across restarts. Recommended for production. |
| **`REDIS_URL` unset or default** | In-memory per-process sliding window is used. Limits reset on every container restart and are **not shared** across multiple instances. A startup `WARNING` log is emitted. |

**Recommendation:** Add a free [Upstash Redis](https://upstash.com/) instance and set `REDIS_URL` to the Upstash REST URL. The free tier supports 10,000 commands/day, sufficient for a public demo with moderate traffic.

## 6. Free-Tier Dormancy & Cold Start Mitigation

| Issue | Mitigation |
| :--- | :--- |
| **Render spins down after 15 min idle** | Enrolled sensors emit heartbeats every 30s — keeping the backend warm during active use. For unattended demo periods, consider [UptimeRobot](https://uptimerobot.com/) free-tier monitor (HTTP monitor every 5 min). **Verify Render's Terms of Service regarding keep-alive requests before enabling.** |
| **Supabase pauses after 7 days no queries** | A periodic health-check ping to `/health` (by UptimeRobot or a cron job) prevents Supabase from pausing the database project. |
| **Cold start latency** | First request after spin-down takes 30–50 seconds. The public demo page shows a loading state during this period. |
