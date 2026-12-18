"""Idempotent PostgreSQL 17 RLS, role-privilege, and SECURITY DEFINER helper DDL."""
from __future__ import annotations

from typing import Dict, List, Tuple
from sqlalchemy import text
from sqlalchemy.engine import Engine

DIRECT_ORG_TABLES: Tuple[str, ...] = (
    "organization_invites",
    "encrypted_secrets",
    "assets",
    "sensors",
    "host_posture_snapshots",
    "findings",
    "networks",
    "network_devices",
    "network_integrations",
    "scan_consents",
    "network_scan_runs",
    "device_connection_history",
    "sensor_internet_context",
    "network_topology_links",
    "ip_observations",
    "security_events",
    "ip_investigations",
    "outbox_jobs",
    "detection_results",
    "correlated_event_groups",
    "alert_transition_history",
    "incidents",
    "incident_timeline_entries",
    "incident_evidence",
    "notifications",
    "notification_preferences",
    "ai_investigations",
    "helpdesk_conversations",
    "ai_usage_records",
    "response_playbooks",
    "response_executions",
    "sensor_commands",
    "aws_accounts",
    "aws_findings",
    "aws_resources",
    "installed_software_items",
    "vulnerability_scan_runs",
    "vulnerability_findings",
    "vulnerability_finding_history",
)

NULLABLE_ORG_TABLES: Tuple[str, ...] = (
    "detection_rules",
    "threat_indicators",
    "threat_intel_feed_runs",
)

INDIRECT_FK_TABLES: Dict[str, str] = {
    "sensor_heartbeats": "EXISTS (SELECT 1 FROM public.sensors p WHERE p.id = sensor_heartbeats.sensor_id AND p.organization_id = (SELECT public._ctx_uuid_str('app.current_org_id')))",
    "incident_events": "EXISTS (SELECT 1 FROM public.incidents p WHERE p.id = incident_events.incident_id AND p.organization_id = (SELECT public._ctx_uuid_str('app.current_org_id')))",
    "incident_comments": "EXISTS (SELECT 1 FROM public.incidents p WHERE p.id = incident_comments.incident_id AND p.organization_id = (SELECT public._ctx_uuid_str('app.current_org_id')))",
    "helpdesk_messages": "EXISTS (SELECT 1 FROM public.helpdesk_conversations p WHERE p.id = helpdesk_messages.conversation_id AND p.organization_id = (SELECT public._ctx_uuid_str('app.current_org_id')))",
    "diagnostic_shares": "EXISTS (SELECT 1 FROM public.helpdesk_conversations p WHERE p.id = diagnostic_shares.conversation_id AND p.organization_id = (SELECT public._ctx_uuid_str('app.current_org_id')))",
    "helpdesk_feedbacks": "EXISTS (SELECT 1 FROM public.helpdesk_messages m JOIN public.helpdesk_conversations c ON c.id = m.conversation_id WHERE m.id = helpdesk_feedbacks.message_id AND c.organization_id = (SELECT public._ctx_uuid_str('app.current_org_id')))",
}

USER_SCOPED_TABLES: Tuple[str, ...] = (
    "user_sessions",
    "password_reset_tokens",
    "mfa_attempts",
)

CACHE_READONLY_FOR_APP_TABLES: Tuple[str, ...] = (
    "threat_intel_cache",
    "vulnerability_source_metadata",
    "vulnerability_records",
    "threat_provider_status",
)

NO_DIRECT_DML_GLOBAL_TABLES: Tuple[str, ...] = (
    "login_attempts",
    "ip_addresses",
    "ip_reputations",
)

APP_HELPER_FUNCTION_NAMES: Tuple[str, ...] = (
    "auth_lookup_user_for_login(text)",
    "auth_check_user_exists(text)",
    "auth_count_login_failures(text, text, timestamp)",
    "auth_record_login_attempt(text, text, boolean, text)",
    "auth_register_user(text, text, text, text, boolean)",
    "auth_issue_recovery_token(text, varchar, timestamp)",
    "auth_consume_recovery_token(varchar)",
    "auth_validate_session(varchar, varchar, varchar)",
    "auth_get_user_orgs()",
    "org_lookup_invite_by_hash(varchar)",
    "sensor_lookup_by_api_key(varchar)",
    "sensor_lookup_by_enrollment_token(varchar)",
    "cache_upsert_threat_intel(text, text, text, text, integer, timestamp)",
    "vuln_upsert_source_metadata(text, text, text, text, integer, integer, text, text, timestamp, timestamp, text, timestamp)",
    "vuln_upsert_record(text, text, text, text, text, text, double precision, text, text, boolean, text, text, text, text, text, text, text, timestamp, timestamp, timestamp)",
)

WORKER_HELPER_FUNCTION_NAMES: Tuple[str, ...] = (
    "worker_claim_outbox_jobs(integer, text)",
)

HELPER_FUNCTION_NAMES: Tuple[str, ...] = APP_HELPER_FUNCTION_NAMES + WORKER_HELPER_FUNCTION_NAMES


def build_rls_ddl_statements() -> List[str]:
    stmts: List[str] = []

    # 1. Role creation & SET membership for current_user
    stmts.append("""
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_app') THEN
    CREATE ROLE sentinel_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_auth_members m
    JOIN pg_roles r ON r.oid = m.roleid
    JOIN pg_roles u ON u.oid = m.member
    WHERE r.rolname = 'sentinel_app' AND u.rolname = current_user
  ) THEN
    EXECUTE format('GRANT sentinel_app TO %I WITH INHERIT FALSE, SET TRUE', current_user);
  END IF;
END $$;
""")

    # 2. Privilege remediation scoped strictly to SCHEMA public (preserving service_role if present)
    stmts.append("""
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE CREATE, USAGE ON SCHEMA public FROM anon';
    EXECUTE 'REVOKE ALL ON ALL TABLES IN SCHEMA public FROM anon';
    EXECUTE 'REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM anon';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE CREATE, USAGE ON SCHEMA public FROM authenticated';
    EXECUTE 'REVOKE ALL ON ALL TABLES IN SCHEMA public FROM authenticated';
    EXECUTE 'REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM authenticated';
  END IF;
  REVOKE CREATE, USAGE ON SCHEMA public FROM PUBLIC;
  REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
  REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
  GRANT USAGE ON SCHEMA public TO sentinel_app;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_worker') THEN
    EXECUTE 'GRANT USAGE ON SCHEMA public TO sentinel_worker';
    EXECUTE 'REVOKE ALL ON ALL TABLES IN SCHEMA public FROM sentinel_worker';
    EXECUTE 'REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM sentinel_worker';
    IF NOT EXISTS (
      SELECT 1 FROM pg_auth_members m
      JOIN pg_roles r ON r.oid = m.roleid
      JOIN pg_roles u ON u.oid = m.member
      WHERE r.rolname = 'sentinel_app' AND u.rolname = 'sentinel_worker'
    ) THEN
      EXECUTE 'GRANT sentinel_app TO sentinel_worker WITH INHERIT FALSE, SET TRUE';
    END IF;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'service_role') THEN
    EXECUTE 'GRANT USAGE ON SCHEMA public TO service_role';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'rls_auto_enable') THEN
    EXECUTE 'REVOKE ALL ON FUNCTION public.rls_auto_enable() FROM PUBLIC';
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
      EXECUTE 'REVOKE ALL ON FUNCTION public.rls_auto_enable() FROM anon';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
      EXECUTE 'REVOKE ALL ON FUNCTION public.rls_auto_enable() FROM authenticated';
    END IF;
  END IF;
END $$;
""")

    # 3. Type-safe VARCHAR(36) context extractor
    stmts.append(r"""
CREATE OR REPLACE FUNCTION public._ctx_uuid_str(guc_name text)
RETURNS varchar(36)
LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = public, pg_catalog
AS $$
  SELECT CASE
    WHEN current_setting(guc_name, true) ~ '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
    THEN current_setting(guc_name, true)::varchar(36)
    ELSE NULL::varchar(36)
  END;
$$;
REVOKE ALL ON FUNCTION public._ctx_uuid_str(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public._ctx_uuid_str(text) TO sentinel_app;
""")

    # 4. SECURITY DEFINER helpers
    stmts.append(r"""
DROP FUNCTION IF EXISTS public.auth_lookup_user_for_login(text);
CREATE OR REPLACE FUNCTION public.auth_lookup_user_for_login(p_email text)
RETURNS TABLE (
  id varchar(36), hashed_password varchar(255), is_active boolean
)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = public, pg_catalog
AS $$
DECLARE v_email text := lower(btrim(coalesce(p_email, '')));
BEGIN
  IF length(v_email) < 3 OR length(v_email) > 255 THEN
    RAISE EXCEPTION 'Invalid email parameter' USING ERRCODE = '22023';
  END IF;
  RETURN QUERY
  SELECT u.id, u.hashed_password, u.is_active
  FROM public.users u
  WHERE u.email = v_email
  LIMIT 1;
END $$;

CREATE OR REPLACE FUNCTION public.auth_check_user_exists(p_email text)
RETURNS TABLE (id varchar(36), is_active boolean)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = public, pg_catalog
AS $$
DECLARE v_email text := lower(btrim(coalesce(p_email, '')));
BEGIN
  IF length(v_email) < 3 OR length(v_email) > 255 THEN
    RAISE EXCEPTION 'Invalid email parameter' USING ERRCODE = '22023';
  END IF;
  RETURN QUERY
  SELECT u.id, u.is_active
  FROM public.users u
  WHERE u.email = v_email
  LIMIT 1;
END $$;

CREATE OR REPLACE FUNCTION public.auth_count_login_failures(p_email text, p_ip text, p_since timestamp)
RETURNS TABLE (email_failures bigint, ip_failures bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = public, pg_catalog
AS $$
DECLARE
  v_email text := lower(btrim(coalesce(p_email, '')));
  v_ip text := btrim(coalesce(p_ip, ''));
BEGIN
  IF p_since IS NULL THEN
    RAISE EXCEPTION 'p_since is required' USING ERRCODE = '22023';
  END IF;
  RETURN QUERY
  SELECT
    (SELECT count(*) FROM public.login_attempts la WHERE la.email = v_email AND la.succeeded = false AND la.created_at >= p_since),
    (SELECT count(*) FROM public.login_attempts la WHERE v_ip <> '' AND la.ip_address = v_ip AND la.succeeded = false AND la.created_at >= p_since);
END $$;

CREATE OR REPLACE FUNCTION public.auth_record_login_attempt(p_email text, p_ip text, p_succeeded boolean, p_reason text)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = public, pg_catalog
AS $$
DECLARE v_email text := lower(btrim(coalesce(p_email, '')));
BEGIN
  IF length(v_email) = 0 OR length(v_email) > 255 THEN
    RAISE EXCEPTION 'Invalid email for login attempt' USING ERRCODE = '22023';
  END IF;
  INSERT INTO public.login_attempts (id, email, ip_address, succeeded, reason, created_at)
  VALUES (
    md5(random()::text || clock_timestamp()::text)::varchar(36),
    v_email,
    left(btrim(coalesce(p_ip, '')), 45),
    coalesce(p_succeeded, false),
    left(coalesce(p_reason, ''), 120),
    timezone('utc', now())
  );
END $$;

CREATE OR REPLACE FUNCTION public.auth_register_user(
  p_email text, p_hashed_password text, p_full_name text, p_account_type text, p_must_change_password boolean
)
RETURNS varchar(36)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = public, pg_catalog
AS $$
DECLARE
  v_id varchar(36);
  v_email text := lower(btrim(coalesce(p_email, '')));
  v_acct text := lower(btrim(coalesce(p_account_type, 'organization')));
BEGIN
  IF length(v_email) < 3 OR length(v_email) > 255 OR length(coalesce(p_hashed_password, '')) < 20 THEN
    RAISE EXCEPTION 'Invalid registration parameters' USING ERRCODE = '22023';
  END IF;
  IF v_acct NOT IN ('individual', 'organization') THEN
    RAISE EXCEPTION 'Invalid account_type' USING ERRCODE = '22023';
  END IF;
  v_id := (
    substr(md5(random()::text || clock_timestamp()::text), 1, 8) || '-' ||
    substr(md5(random()::text || clock_timestamp()::text), 9, 4) || '-4' ||
    substr(md5(random()::text || clock_timestamp()::text), 14, 3) || '-a' ||
    substr(md5(random()::text || clock_timestamp()::text), 18, 3) || '-' ||
    substr(md5(random()::text || clock_timestamp()::text), 21, 12)
  )::varchar(36);
  INSERT INTO public.users (
    id, email, hashed_password, full_name, account_type,
    is_active, is_platform_admin, must_change_password, mfa_enabled, created_at, updated_at
  ) VALUES (
    v_id, v_email, p_hashed_password, left(btrim(coalesce(p_full_name, '')), 255), v_acct,
    true, false, coalesce(p_must_change_password, false), false, timezone('utc', now()), timezone('utc', now())
  );
  RETURN v_id;
END $$;

CREATE OR REPLACE FUNCTION public.auth_issue_recovery_token(p_email text, p_token_hash varchar(64), p_expires_at timestamp)
RETURNS varchar(36)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = public, pg_catalog
AS $$
DECLARE
  v_uid varchar(36);
  v_tid varchar(36);
  v_email text := lower(btrim(coalesce(p_email, '')));
BEGIN
  IF coalesce(p_token_hash, '') !~ '^[0-9a-fA-F]{64}$' OR p_expires_at IS NULL THEN
    RAISE EXCEPTION 'Invalid recovery token parameters' USING ERRCODE = '22023';
  END IF;
  SELECT u.id INTO v_uid FROM public.users u WHERE u.email = v_email AND u.is_active = true LIMIT 1;
  IF v_uid IS NULL THEN
    RETURN NULL;
  END IF;
  UPDATE public.password_reset_tokens SET used_at = timezone('utc', now())
  WHERE user_id = v_uid AND used_at IS NULL;
  v_tid := (
    substr(md5(random()::text || clock_timestamp()::text), 1, 8) || '-' ||
    substr(md5(random()::text || clock_timestamp()::text), 9, 4) || '-4' ||
    substr(md5(random()::text || clock_timestamp()::text), 14, 3) || '-a' ||
    substr(md5(random()::text || clock_timestamp()::text), 18, 3) || '-' ||
    substr(md5(random()::text || clock_timestamp()::text), 21, 12)
  )::varchar(36);
  INSERT INTO public.password_reset_tokens (id, user_id, token_hash, expires_at, created_at)
  VALUES (v_tid, v_uid, p_token_hash, p_expires_at, timezone('utc', now()));
  RETURN v_uid;
END $$;

CREATE OR REPLACE FUNCTION public.auth_consume_recovery_token(p_token_hash varchar(64))
RETURNS varchar(36)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = public, pg_catalog
AS $$
DECLARE v_uid varchar(36);
BEGIN
  IF coalesce(p_token_hash, '') !~ '^[0-9a-fA-F]{64}$' THEN
    RETURN NULL;
  END IF;
  UPDATE public.password_reset_tokens
  SET used_at = timezone('utc', now())
  WHERE token_hash = p_token_hash
    AND used_at IS NULL
    AND expires_at > timezone('utc', now())
  RETURNING user_id INTO v_uid;
  RETURN v_uid;
END $$;

CREATE OR REPLACE FUNCTION public.auth_validate_session(p_user_id varchar(36), p_session_id varchar(36), p_token_hash varchar(64))
RETURNS TABLE (is_valid boolean, is_active boolean, is_platform_admin boolean)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = public, pg_catalog
AS $$
BEGIN
  IF coalesce(p_user_id, '') = '' OR coalesce(p_session_id, '') = '' OR coalesce(p_token_hash, '') !~ '^[0-9a-fA-F]{64}$' THEN
    RETURN QUERY SELECT false, false, false;
    RETURN;
  END IF;
  RETURN QUERY
  SELECT
    (s.id IS NOT NULL AND s.is_revoked = false AND s.expires_at > timezone('utc', now()) AND coalesce(s.user_agent, '') <> 'mfa_login_challenge'),
    u.is_active,
    u.is_platform_admin
  FROM public.users u
  LEFT JOIN public.user_sessions s
    ON s.id = p_session_id AND s.user_id = u.id AND s.token_hash = p_token_hash
  WHERE u.id = p_user_id
  LIMIT 1;
END $$;

CREATE OR REPLACE FUNCTION public.auth_get_user_orgs()
RETURNS TABLE (organization_id varchar(36), name varchar(255), slug varchar(100), account_type varchar(32), role varchar(50))
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = public, pg_catalog
AS $$
  SELECT o.id, o.name, o.slug, o.account_type, m.role
  FROM public.organization_memberships m
  JOIN public.organizations o ON o.id = m.organization_id
  WHERE m.user_id = public._ctx_uuid_str('app.current_user_id')
    AND o.is_active = true;
$$;

CREATE OR REPLACE FUNCTION public.org_lookup_invite_by_hash(p_token_hash varchar(64))
RETURNS TABLE (id varchar(36), organization_id varchar(36), email varchar(255), role varchar(50), status varchar(32), expires_at timestamp)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = public, pg_catalog
AS $$
BEGIN
  IF coalesce(p_token_hash, '') !~ '^[0-9a-fA-F]{64}$' THEN
    RETURN;
  END IF;
  RETURN QUERY
  SELECT i.id, i.organization_id, i.email, i.role, i.status, i.expires_at
  FROM public.organization_invites i
  WHERE i.token_hash = p_token_hash
  LIMIT 1;
END $$;

CREATE OR REPLACE FUNCTION public.sensor_lookup_by_api_key(p_key_hash varchar(128))
RETURNS TABLE (sensor_id varchar(36), organization_id varchar(36), status varchar(50), name varchar(255), org_is_active boolean)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = public, pg_catalog
AS $$
BEGIN
  IF length(coalesce(p_key_hash, '')) < 32 OR length(coalesce(p_key_hash, '')) > 128 THEN
    RETURN;
  END IF;
  RETURN QUERY
  SELECT s.id, s.organization_id, s.status, s.name, o.is_active
  FROM public.sensors s
  JOIN public.organizations o ON o.id = s.organization_id
  WHERE s.api_key_hash = p_key_hash
  LIMIT 1;
END $$;

CREATE OR REPLACE FUNCTION public.sensor_lookup_by_enrollment_token(p_token varchar(128))
RETURNS TABLE (sensor_id varchar(36), organization_id varchar(36), asset_id varchar(36), token_expires_at timestamp, is_token_used boolean, status varchar(50))
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = public, pg_catalog
AS $$
BEGIN
  IF length(coalesce(p_token, '')) < 16 OR length(coalesce(p_token, '')) > 128 THEN
    RETURN;
  END IF;
  RETURN QUERY
  SELECT s.id, s.organization_id, s.asset_id, s.token_expires_at, s.is_token_used, s.status
  FROM public.sensors s
  WHERE s.enrollment_token = p_token
  LIMIT 1;
END $$;

CREATE OR REPLACE FUNCTION public.worker_claim_outbox_jobs(p_limit integer, p_worker_id text)
RETURNS TABLE (id varchar(36), organization_id varchar(36), is_demo boolean, job_type varchar(64), payload_json text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = public, pg_catalog
AS $$
DECLARE v_limit integer := greatest(1, least(coalesce(p_limit, 25), 100));
BEGIN
  RETURN QUERY
  WITH due AS (
    SELECT j.id
    FROM public.outbox_jobs j
    WHERE j.status IN ('PENDING', 'RETRY')
      AND j.next_retry_at <= timezone('utc', now())
    ORDER BY j.created_at ASC
    LIMIT v_limit
    FOR UPDATE SKIP LOCKED
  )
  UPDATE public.outbox_jobs o
  SET status = 'CLAIMED',
      claimed_by = left(coalesce(p_worker_id, 'worker'), 128),
      claimed_at = timezone('utc', now()),
      attempts = o.attempts + 1,
      updated_at = timezone('utc', now())
  FROM due
  WHERE o.id = due.id
  RETURNING o.id, o.organization_id, o.is_demo, o.job_type, o.payload_json;
END $$;

CREATE OR REPLACE FUNCTION public.cache_upsert_threat_intel(
  p_indicator_value text, p_indicator_type text, p_normalized_json text,
  p_reputation text, p_confidence integer, p_expires_at timestamp
)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = public, pg_catalog
AS $$
DECLARE
  v_val text := btrim(coalesce(p_indicator_value, ''));
  v_rep text := coalesce(p_reputation, 'Unknown');
BEGIN
  IF p_indicator_type NOT IN ('IPv4', 'IPv6') OR length(v_val) < 3 OR length(v_val) > 45 OR v_val ~ '\s' THEN
    RAISE EXCEPTION 'Invalid threat intel cache parameters' USING ERRCODE = '22023';
  END IF;
  IF v_rep NOT IN ('Benign', 'Clean', 'Low Risk', 'Suspicious', 'Malicious', 'Unknown') THEN
    RAISE EXCEPTION 'Invalid threat intel reputation value' USING ERRCODE = '22023';
  END IF;
  IF p_expires_at IS NULL OR p_expires_at > timezone('utc', now()) + interval '30 days' THEN
    RAISE EXCEPTION 'Invalid threat intel cache expiration' USING ERRCODE = '22023';
  END IF;
  INSERT INTO public.threat_intel_cache (
    id, indicator_value, indicator_type, normalized_json, reputation, confidence, expires_at, created_at
  ) VALUES (
    md5(v_val)::varchar(36), v_val, p_indicator_type,
    coalesce(p_normalized_json, '{}'), left(v_rep, 50),
    greatest(0, least(coalesce(p_confidence, 0), 100)), p_expires_at, timezone('utc', now())
  )
  ON CONFLICT (indicator_value) DO UPDATE SET
    normalized_json = EXCLUDED.normalized_json,
    reputation = EXCLUDED.reputation,
    confidence = EXCLUDED.confidence,
    expires_at = EXCLUDED.expires_at;
END $$;

CREATE OR REPLACE FUNCTION public.vuln_upsert_source_metadata(
  p_source_name text, p_endpoint_url text, p_rate_limit_rule text, p_status text,
  p_cache_ttl_seconds integer, p_record_count integer, p_etag text, p_last_modified_header text,
  p_last_sync_at timestamp, p_last_success_at timestamp, p_last_error text, p_updated_at timestamp
)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = public, pg_catalog
AS $$
BEGIN
  IF p_source_name NOT IN ('CISA_KEV', 'OSV', 'NVD') THEN
    RAISE EXCEPTION 'Invalid vulnerability source_name' USING ERRCODE = '22023';
  END IF;
  IF p_endpoint_url IS NOT NULL AND btrim(p_endpoint_url) <> '' AND btrim(p_endpoint_url) !~* '^https://' THEN
    RAISE EXCEPTION 'Invalid vulnerability source endpoint_url' USING ERRCODE = '22023';
  END IF;
  INSERT INTO public.vulnerability_source_metadata (
    id, source_name, endpoint_url, rate_limit_rule, status, cache_ttl_seconds,
    record_count, etag, last_modified_header, last_sync_at, last_success_at, last_error, updated_at
  ) VALUES (
    md5(p_source_name)::varchar(36), p_source_name, left(p_endpoint_url, 255), left(p_rate_limit_rule, 255),
    left(p_status, 32), coalesce(p_cache_ttl_seconds, 21600), coalesce(p_record_count, 0),
    p_etag, p_last_modified_header, p_last_sync_at, p_last_success_at, p_last_error, coalesce(p_updated_at, timezone('utc', now()))
  )
  ON CONFLICT (source_name) DO UPDATE SET
    status = EXCLUDED.status,
    record_count = EXCLUDED.record_count,
    etag = EXCLUDED.etag,
    last_modified_header = EXCLUDED.last_modified_header,
    last_sync_at = EXCLUDED.last_sync_at,
    last_success_at = EXCLUDED.last_success_at,
    last_error = EXCLUDED.last_error,
    updated_at = EXCLUDED.updated_at;
END $$;

CREATE OR REPLACE FUNCTION public.vuln_upsert_record(
  p_vuln_id text, p_cve_id text, p_source_primary text, p_sources_json text,
  p_title text, p_description text, p_cvss_score double precision, p_cvss_vector text,
  p_severity text, p_is_kev boolean, p_kev_date_added text, p_kev_due_date text,
  p_kev_required_action text, p_affected_ranges_json text, p_fixed_versions_json text,
  p_advisory_urls_json text, p_remediation_summary text, p_published_at timestamp,
  p_last_modified_at timestamp, p_fetched_at timestamp
)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = public, pg_catalog
AS $$
DECLARE
  v_vid text := btrim(coalesce(p_vuln_id, ''));
  v_sev text := coalesce(p_severity, 'Medium');
BEGIN
  IF p_source_primary NOT IN ('CISA_KEV', 'OSV', 'NVD') OR length(v_vid) < 3 OR length(v_vid) > 64 THEN
    RAISE EXCEPTION 'Invalid vulnerability record parameters' USING ERRCODE = '22023';
  END IF;
  IF p_cvss_score IS NOT NULL AND (p_cvss_score < 0.0 OR p_cvss_score > 10.0) THEN
    RAISE EXCEPTION 'Invalid vulnerability CVSS score' USING ERRCODE = '22023';
  END IF;
  IF v_sev NOT IN ('Critical', 'High', 'Medium', 'Low', 'None', 'Unknown') THEN
    RAISE EXCEPTION 'Invalid vulnerability severity' USING ERRCODE = '22023';
  END IF;
  INSERT INTO public.vulnerability_records (
    id, vuln_id, cve_id, source_primary, sources_json, title, description,
    cvss_score, cvss_vector, severity, is_kev, kev_date_added, kev_due_date,
    kev_required_action, affected_ranges_json, fixed_versions_json, advisory_urls_json,
    remediation_summary, published_at, last_modified_at, fetched_at
  ) VALUES (
    md5(v_vid)::varchar(36), left(v_vid, 64), left(p_cve_id, 40), p_source_primary,
    coalesce(p_sources_json, '[]'), left(coalesce(p_title, v_vid), 255),
    left(coalesce(p_description, v_vid), 4000), p_cvss_score, left(p_cvss_vector, 128),
    left(v_sev, 32), coalesce(p_is_kev, false), left(p_kev_date_added, 32),
    left(p_kev_due_date, 32), p_kev_required_action, coalesce(p_affected_ranges_json, '[]'),
    coalesce(p_fixed_versions_json, '[]'), coalesce(p_advisory_urls_json, '[]'),
    p_remediation_summary, p_published_at, p_last_modified_at, coalesce(p_fetched_at, timezone('utc', now()))
  )
  ON CONFLICT (vuln_id) DO UPDATE SET
    sources_json = EXCLUDED.sources_json,
    cvss_score = COALESCE(EXCLUDED.cvss_score, public.vulnerability_records.cvss_score),
    cvss_vector = COALESCE(EXCLUDED.cvss_vector, public.vulnerability_records.cvss_vector),
    severity = COALESCE(EXCLUDED.severity, public.vulnerability_records.severity),
    is_kev = public.vulnerability_records.is_kev OR EXCLUDED.is_kev,
    kev_date_added = COALESCE(EXCLUDED.kev_date_added, public.vulnerability_records.kev_date_added),
    kev_due_date = COALESCE(EXCLUDED.kev_due_date, public.vulnerability_records.kev_due_date),
    kev_required_action = COALESCE(EXCLUDED.kev_required_action, public.vulnerability_records.kev_required_action),
    description = CASE WHEN length(EXCLUDED.description) > length(public.vulnerability_records.description) THEN EXCLUDED.description ELSE public.vulnerability_records.description END,
    affected_ranges_json = EXCLUDED.affected_ranges_json,
    fixed_versions_json = EXCLUDED.fixed_versions_json,
    advisory_urls_json = EXCLUDED.advisory_urls_json,
    remediation_summary = COALESCE(public.vulnerability_records.remediation_summary, EXCLUDED.remediation_summary),
    fetched_at = EXCLUDED.fetched_at;
END $$;
""")

    for fn in APP_HELPER_FUNCTION_NAMES:
        stmts.append(f"""
DO $$
BEGIN
  EXECUTE 'REVOKE ALL ON FUNCTION public.{fn} FROM PUBLIC';
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL ON FUNCTION public.{fn} FROM anon';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL ON FUNCTION public.{fn} FROM authenticated';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_runtime') THEN
    EXECUTE 'REVOKE ALL ON FUNCTION public.{fn} FROM sentinel_runtime';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_backup_ro') THEN
    EXECUTE 'REVOKE ALL ON FUNCTION public.{fn} FROM sentinel_backup_ro';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_worker') THEN
    EXECUTE 'REVOKE ALL ON FUNCTION public.{fn} FROM sentinel_worker';
  END IF;
  EXECUTE 'GRANT EXECUTE ON FUNCTION public.{fn} TO sentinel_app';
END $$;
""")

    for fn in WORKER_HELPER_FUNCTION_NAMES:
        stmts.append(f"""
DO $$
BEGIN
  EXECUTE 'REVOKE ALL ON FUNCTION public.{fn} FROM PUBLIC';
  EXECUTE 'REVOKE ALL ON FUNCTION public.{fn} FROM sentinel_app';
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL ON FUNCTION public.{fn} FROM anon';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL ON FUNCTION public.{fn} FROM authenticated';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_runtime') THEN
    EXECUTE 'REVOKE ALL ON FUNCTION public.{fn} FROM sentinel_runtime';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_backup_ro') THEN
    EXECUTE 'REVOKE ALL ON FUNCTION public.{fn} FROM sentinel_backup_ro';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_worker') THEN
    EXECUTE 'GRANT EXECUTE ON FUNCTION public.{fn} TO sentinel_worker';
  END IF;
END $$;
""")

    # 5. Table grants & RLS policies for all 63 tables
    org_expr = "(SELECT public._ctx_uuid_str('app.current_org_id'))"
    usr_expr = "(SELECT public._ctx_uuid_str('app.current_user_id'))"

    def _reset_and_enable(tbl: str) -> str:
        return f"""
ALTER TABLE public.{tbl} ENABLE ROW LEVEL SECURITY;
DO $$
DECLARE pol record;
BEGIN
  FOR pol IN SELECT policyname FROM pg_policies WHERE schemaname = 'public' AND tablename = '{tbl}' LOOP
    EXECUTE format('DROP POLICY IF EXISTS %I ON public.{tbl}', pol.policyname);
  END LOOP;
END $$;
"""

    for tbl in DIRECT_ORG_TABLES:
        stmts.append(_reset_and_enable(tbl) + f"""
GRANT SELECT, INSERT, UPDATE, DELETE ON public.{tbl} TO sentinel_app;
CREATE POLICY sel_tenant ON public.{tbl} FOR SELECT TO sentinel_app USING (organization_id = {org_expr});
CREATE POLICY ins_tenant ON public.{tbl} FOR INSERT TO sentinel_app WITH CHECK (organization_id = {org_expr});
CREATE POLICY upd_tenant ON public.{tbl} FOR UPDATE TO sentinel_app USING (organization_id = {org_expr}) WITH CHECK (organization_id = {org_expr});
CREATE POLICY del_tenant ON public.{tbl} FOR DELETE TO sentinel_app USING (organization_id = {org_expr});
""")

    for tbl in NULLABLE_ORG_TABLES:
        stmts.append(_reset_and_enable(tbl) + f"""
GRANT SELECT, INSERT, UPDATE, DELETE ON public.{tbl} TO sentinel_app;
CREATE POLICY sel_tenant_or_global ON public.{tbl} FOR SELECT TO sentinel_app USING (organization_id IS NULL OR organization_id = {org_expr});
CREATE POLICY ins_tenant_only ON public.{tbl} FOR INSERT TO sentinel_app WITH CHECK (organization_id = {org_expr});
CREATE POLICY upd_tenant_only ON public.{tbl} FOR UPDATE TO sentinel_app USING (organization_id = {org_expr}) WITH CHECK (organization_id = {org_expr});
CREATE POLICY del_tenant_only ON public.{tbl} FOR DELETE TO sentinel_app USING (organization_id = {org_expr});
""")

    for tbl, exists_pred in INDIRECT_FK_TABLES.items():
        stmts.append(_reset_and_enable(tbl) + f"""
GRANT SELECT, INSERT, UPDATE, DELETE ON public.{tbl} TO sentinel_app;
CREATE POLICY sel_via_parent ON public.{tbl} FOR SELECT TO sentinel_app USING ({exists_pred});
CREATE POLICY ins_via_parent ON public.{tbl} FOR INSERT TO sentinel_app WITH CHECK ({exists_pred});
CREATE POLICY upd_via_parent ON public.{tbl} FOR UPDATE TO sentinel_app USING ({exists_pred}) WITH CHECK ({exists_pred});
CREATE POLICY del_via_parent ON public.{tbl} FOR DELETE TO sentinel_app USING ({exists_pred});
""")

    # audit_logs: append-only
    stmts.append(_reset_and_enable("audit_logs") + f"""
GRANT SELECT, INSERT ON public.audit_logs TO sentinel_app;
CREATE POLICY sel_audit ON public.audit_logs FOR SELECT TO sentinel_app USING (organization_id = {org_expr} OR user_id = {usr_expr});
CREATE POLICY ins_audit ON public.audit_logs FOR INSERT TO sentinel_app WITH CHECK (organization_id IS NULL OR organization_id = {org_expr});
""")

    # User-scoped tables
    for tbl in USER_SCOPED_TABLES:
        stmts.append(_reset_and_enable(tbl) + f"""
GRANT SELECT, INSERT, UPDATE, DELETE ON public.{tbl} TO sentinel_app;
CREATE POLICY sel_user ON public.{tbl} FOR SELECT TO sentinel_app USING (user_id = {usr_expr});
CREATE POLICY ins_user ON public.{tbl} FOR INSERT TO sentinel_app WITH CHECK (user_id = {usr_expr});
CREATE POLICY upd_user ON public.{tbl} FOR UPDATE TO sentinel_app USING (user_id = {usr_expr}) WITH CHECK (user_id = {usr_expr});
CREATE POLICY del_user ON public.{tbl} FOR DELETE TO sentinel_app USING (user_id = {usr_expr});
""")

    # Tenant root: organizations & organization_memberships (break circular RLS on org listing)
    stmts.append(_reset_and_enable("organization_memberships") + f"""
GRANT SELECT, INSERT, UPDATE, DELETE ON public.organization_memberships TO sentinel_app;
CREATE POLICY sel_membership ON public.organization_memberships FOR SELECT TO sentinel_app USING (user_id = {usr_expr} OR organization_id = {org_expr});
CREATE POLICY ins_membership ON public.organization_memberships FOR INSERT TO sentinel_app WITH CHECK (organization_id = {org_expr});
CREATE POLICY upd_membership ON public.organization_memberships FOR UPDATE TO sentinel_app USING (organization_id = {org_expr}) WITH CHECK (organization_id = {org_expr});
CREATE POLICY del_membership ON public.organization_memberships FOR DELETE TO sentinel_app USING (organization_id = {org_expr});
""")

    stmts.append(_reset_and_enable("organizations") + f"""
GRANT SELECT, INSERT, UPDATE ON public.organizations TO sentinel_app;
CREATE POLICY sel_org ON public.organizations FOR SELECT TO sentinel_app USING (
  id = {org_expr} OR EXISTS (SELECT 1 FROM public.organization_memberships m WHERE m.organization_id = organizations.id AND m.user_id = {usr_expr})
);
CREATE POLICY ins_org ON public.organizations FOR INSERT TO sentinel_app WITH CHECK ({usr_expr} IS NOT NULL);
CREATE POLICY upd_org ON public.organizations FOR UPDATE TO sentinel_app USING (id = {org_expr}) WITH CHECK (id = {org_expr});
""")

    # users
    stmts.append(_reset_and_enable("users") + f"""
GRANT SELECT, UPDATE ON public.users TO sentinel_app;
CREATE POLICY sel_users ON public.users FOR SELECT TO sentinel_app USING (
  id = {usr_expr} OR EXISTS (SELECT 1 FROM public.organization_memberships m WHERE m.user_id = users.id AND m.organization_id = {org_expr})
);
CREATE POLICY upd_users ON public.users FOR UPDATE TO sentinel_app USING (id = {usr_expr}) WITH CHECK (id = {usr_expr});
""")

    # Global read-only caches (writes via SECURITY DEFINER upserts)
    for tbl in CACHE_READONLY_FOR_APP_TABLES:
        stmts.append(_reset_and_enable(tbl) + f"""
GRANT SELECT ON public.{tbl} TO sentinel_app;
CREATE POLICY sel_auth_cache ON public.{tbl} FOR SELECT TO sentinel_app USING ({org_expr} IS NOT NULL OR {usr_expr} IS NOT NULL);
""")

    # knowledge_documents: read-only to authenticated users
    stmts.append(_reset_and_enable("knowledge_documents") + f"""
GRANT SELECT ON public.knowledge_documents TO sentinel_app;
CREATE POLICY sel_docs ON public.knowledge_documents FOR SELECT TO sentinel_app USING ({usr_expr} IS NOT NULL);
""")

    # login_attempts, ip_addresses, ip_reputations: no direct DML for sentinel_app (explicit deny policy)
    for tbl in NO_DIRECT_DML_GLOBAL_TABLES:
        stmts.append(_reset_and_enable(tbl) + f"""
CREATE POLICY deny_direct_select ON public.{tbl} FOR SELECT TO sentinel_app USING (false);
""")

    return stmts


def apply_rls_architecture(engine: Engine) -> None:
    """Apply the complete Phase 2/3 PostgreSQL RLS & role DDL to a PostgreSQL engine."""
    with engine.begin() as conn:
        for stmt in build_rls_ddl_statements():
            conn.execute(text(stmt))
