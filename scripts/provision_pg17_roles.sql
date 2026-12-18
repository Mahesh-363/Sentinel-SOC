-- =============================================================================
-- Sentinel SOC — PostgreSQL 17 Role Provisioning Script (Disposable / Staging)
-- =============================================================================
-- Chosen Migration Authentication Model (Option 2):
--   - `sentinel_runtime`:  LOGIN, NOSUPERUSER, NOCREATEDB, NOCREATEROLE,
--                          NOBYPASSRLS, NOINHERIT. Used by API & OutboxWorker
--                          (`DATABASE_URL`). Owns 0 tables; holds 0 direct table
--                          or sequence grants; only has SET membership in
--                          `sentinel_app`.
--   - `sentinel_app`:      NOLOGIN, NOSUPERUSER, NOCREATEDB, NOCREATEROLE,
--                          NOBYPASSRLS. Target of transaction-local
--                          `SET LOCAL ROLE sentinel_app` and 63-table RLS.
--   - `sentinel_migrator`: LOGIN, NOSUPERUSER, NOCREATEDB, NOCREATEROLE,
--                          NOBYPASSRLS. Used exclusively by Alembic and
--                          `seed_database()` (`MIGRATION_DATABASE_URL`).
--                          Owns application tables in `public` (table owner
--                          bypasses RLS during DDL/seed unless FORCE RLS).
--   - `sentinel_worker`:   LOGIN, NOSUPERUSER, NOCREATEDB, NOCREATEROLE,
--                          NOBYPASSRLS, NOINHERIT. Used exclusively by OutboxWorker
--                          (`WORKER_DATABASE_URL`). Owns 0 tables; holds 0 direct
--                          table/sequence grants; granted EXECUTE on
--                          `worker_claim_outbox_jobs(integer, text)` and SET
--                          membership in `sentinel_app` for tenant-scoped job execution.
--   - `sentinel_backup_ro`:NOLOGIN, NOSUPERUSER, NOCREATEDB, NOCREATEROLE,
--                          BYPASSRLS. Used exclusively via `SET ROLE` in
--                          read-only `pg_dump` / backup rehearsal sessions by
--                          the invoking admin role (`current_user`, e.g. `postgres`)
--                          via `WITH INHERIT FALSE, SET TRUE` membership.
--
-- Usage (psql — prefer passing \set via stdin or prompt to avoid CLI history):
--   psql -v runtime_password='<STRONG_RUNTIME_PW>' \
--        -v migrator_password='<STRONG_MIGRATOR_PW>' \
--        -v worker_password='<STRONG_WORKER_PW>' \
--        -f scripts/provision_pg17_roles.sql
--
-- PowerShell secure-stdin example (no passwords in process args or history):
--   @("`n\set runtime_password '...'", "\set migrator_password '...'",
--     "\set worker_password '...'", "\i 'scripts/provision_pg17_roles.sql'") | psql "$dbUrl"
-- =============================================================================

\set ON_ERROR_STOP on

BEGIN;

-- Substitute psql variables OUTSIDE DO $$ (psql ignores :var inside dollar-quoted blocks).
-- Using :'var' performs safe SQL literal quoting; SET LOCAL scopes them to this transaction.
\set QUIET on
SET LOCAL sentinel.runtime_password = :'runtime_password';
SET LOCAL sentinel.migrator_password = :'migrator_password';
SET LOCAL sentinel.worker_password = :'worker_password';
\set QUIET off

DO $$
DECLARE
  v_runtime_pw  text := NULLIF(current_setting('sentinel.runtime_password', true), '');
  v_migrator_pw text := NULLIF(current_setting('sentinel.migrator_password', true), '');
  v_worker_pw   text := NULLIF(current_setting('sentinel.worker_password', true), '');
  v_is_super    boolean;
  v_rolsuper    boolean;
  v_mismatch    text;
  r_spec        record;
BEGIN
  SELECT rolsuper INTO v_is_super
  FROM pg_roles
  WHERE rolname = current_user;

  -- Fail closed if any Sentinel role already exists as SUPERUSER or cannot be administered
  FOR r_spec IN
    SELECT * FROM (VALUES
      ('sentinel_app'),
      ('sentinel_runtime'),
      ('sentinel_migrator'),
      ('sentinel_worker'),
      ('sentinel_backup_ro')
    ) AS t(rolname)
  LOOP
    SELECT rolsuper INTO v_rolsuper
    FROM pg_roles
    WHERE rolname = r_spec.rolname;

    IF FOUND THEN
      IF v_rolsuper THEN
        RAISE EXCEPTION 'FAIL CLOSED: Existing role "%" has SUPERUSER=true; refusing to accept or silently downgrade.', r_spec.rolname;
      END IF;
      IF NOT v_is_super AND NOT EXISTS (
        SELECT 1
        FROM pg_auth_members am
        JOIN pg_roles r_target ON r_target.oid = am.roleid
        WHERE r_target.rolname = r_spec.rolname
          AND am.admin_option = true
          AND pg_has_role(current_user, am.member, 'USAGE')
      ) THEN
        RAISE EXCEPTION 'FAIL CLOSED: Current user "%" lacks ADMIN OPTION to reconcile existing role "%".', current_user, r_spec.rolname;
      END IF;
    END IF;
  END LOOP;

  -- 1. sentinel_app (NOLOGIN, INHERIT, NOBYPASSRLS)
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_app') THEN
    CREATE ROLE sentinel_app
      NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION INHERIT;
  ELSE
    ALTER ROLE sentinel_app
      WITH NOLOGIN NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION INHERIT;
  END IF;

  -- 2. sentinel_runtime (LOGIN, NOINHERIT, NOBYPASSRLS)
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_runtime') THEN
    IF v_runtime_pw IS NULL THEN
      RAISE EXCEPTION 'Missing runtime_password for sentinel_runtime creation.';
    END IF;
    EXECUTE format(
      'CREATE ROLE sentinel_runtime LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION NOINHERIT',
      v_runtime_pw
    );
  ELSIF v_runtime_pw IS NOT NULL THEN
    EXECUTE format(
      'ALTER ROLE sentinel_runtime WITH LOGIN PASSWORD %L NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION NOINHERIT',
      v_runtime_pw
    );
  ELSE
    ALTER ROLE sentinel_runtime
      WITH LOGIN NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION NOINHERIT;
  END IF;

  -- 3. sentinel_migrator (LOGIN, INHERIT, NOBYPASSRLS)
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_migrator') THEN
    IF v_migrator_pw IS NULL THEN
      RAISE EXCEPTION 'Missing migrator_password for sentinel_migrator creation.';
    END IF;
    EXECUTE format(
      'CREATE ROLE sentinel_migrator LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION INHERIT',
      v_migrator_pw
    );
  ELSIF v_migrator_pw IS NOT NULL THEN
    EXECUTE format(
      'ALTER ROLE sentinel_migrator WITH LOGIN PASSWORD %L NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION INHERIT',
      v_migrator_pw
    );
  ELSE
    ALTER ROLE sentinel_migrator
      WITH LOGIN NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION INHERIT;
  END IF;

  -- 4. sentinel_worker (LOGIN, NOINHERIT, NOBYPASSRLS)
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_worker') THEN
    IF v_worker_pw IS NULL THEN
      RAISE EXCEPTION 'Missing worker_password for sentinel_worker creation.';
    END IF;
    EXECUTE format(
      'CREATE ROLE sentinel_worker LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION NOINHERIT',
      v_worker_pw
    );
  ELSIF v_worker_pw IS NOT NULL THEN
    EXECUTE format(
      'ALTER ROLE sentinel_worker WITH LOGIN PASSWORD %L NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION NOINHERIT',
      v_worker_pw
    );
  ELSE
    ALTER ROLE sentinel_worker
      WITH LOGIN NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION NOINHERIT;
  END IF;

  -- 5. sentinel_backup_ro (NOLOGIN, INHERIT, BYPASSRLS — never weaken BYPASSRLS)
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_backup_ro') THEN
    CREATE ROLE sentinel_backup_ro
      NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS NOREPLICATION INHERIT;
  ELSE
    ALTER ROLE sentinel_backup_ro
      WITH NOLOGIN NOCREATEDB NOCREATEROLE BYPASSRLS NOREPLICATION INHERIT;
  END IF;

  -- Post-condition: verify exact expected attributes for all 5 Sentinel roles
  SELECT string_agg(
    format(
      '%s(login=%s/%s super=%s/%s bypassrls=%s/%s inherit=%s/%s createrole=%s/%s createdb=%s/%s repl=%s/%s)',
      ea.rolname,
      r.rolcanlogin, ea.exp_login,
      r.rolsuper, ea.exp_super,
      r.rolbypassrls, ea.exp_bypassrls,
      r.rolinherit, ea.exp_inherit,
      r.rolcreaterole, ea.exp_createrole,
      r.rolcreatedb, ea.exp_createdb,
      r.rolreplication, ea.exp_replication
    ),
    '; '
  )
  INTO v_mismatch
  FROM (VALUES
    ('sentinel_app',       false, false, false, true,  false, false, false),
    ('sentinel_runtime',   true,  false, false, false, false, false, false),
    ('sentinel_migrator',  true,  false, false, true,  false, false, false),
    ('sentinel_worker',    true,  false, false, false, false, false, false),
    ('sentinel_backup_ro', false, false, true,  true,  false, false, false)
  ) AS ea(rolname, exp_login, exp_super, exp_bypassrls, exp_inherit, exp_createrole, exp_createdb, exp_replication)
  LEFT JOIN pg_roles r ON r.rolname = ea.rolname
  WHERE r.rolname IS NULL
     OR r.rolcanlogin    <> ea.exp_login
     OR r.rolsuper       <> ea.exp_super
     OR r.rolbypassrls   <> ea.exp_bypassrls
     OR r.rolinherit     <> ea.exp_inherit
     OR r.rolcreaterole  <> ea.exp_createrole
     OR r.rolcreatedb    <> ea.exp_createdb
     OR r.rolreplication <> ea.exp_replication;

  IF v_mismatch IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL CLOSED: Role attribute verification failed: %', v_mismatch;
  END IF;
END $$;

RESET sentinel.runtime_password;
RESET sentinel.migrator_password;
RESET sentinel.worker_password;

-- Schema privileges
REVOKE CREATE, USAGE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO sentinel_runtime;
GRANT USAGE ON SCHEMA public TO sentinel_app;
GRANT USAGE, CREATE ON SCHEMA public TO sentinel_migrator;
GRANT USAGE ON SCHEMA public TO sentinel_worker;
GRANT USAGE ON SCHEMA public TO sentinel_backup_ro;

-- Role memberships (strictly least-privilege)
GRANT sentinel_app TO sentinel_runtime WITH INHERIT FALSE, SET TRUE;
GRANT sentinel_app TO sentinel_migrator WITH INHERIT FALSE, SET TRUE;
GRANT sentinel_app TO sentinel_worker WITH INHERIT FALSE, SET TRUE;

-- Backup-role SET ROLE workflow:
-- In PG 16/17, CREATEROLE no longer implies SET ROLE unless createrole_self_grant includes 'set'
-- or explicit membership is granted. Grant minimum SET-only membership (INHERIT FALSE, SET TRUE)
-- to the invoking admin role (current_user, e.g. postgres) so `SET ROLE sentinel_backup_ro` and
-- `pg_dump --role=sentinel_backup_ro` work without granting passive inheritance or app access.
DO $$
DECLARE
  v_is_super          boolean;
  v_bad_backup_member text;
BEGIN
  SELECT rolsuper INTO v_is_super
  FROM pg_roles
  WHERE rolname = current_user;

  IF NOT pg_has_role(current_user, 'sentinel_backup_ro', 'SET') THEN
    IF v_is_super OR EXISTS (
      SELECT 1
      FROM pg_auth_members am
      JOIN pg_roles r_target ON r_target.oid = am.roleid
      WHERE r_target.rolname = 'sentinel_backup_ro'
        AND am.admin_option = true
        AND pg_has_role(current_user, am.member, 'USAGE')
    ) THEN
      EXECUTE format('GRANT sentinel_backup_ro TO %I WITH INHERIT FALSE, SET TRUE', current_user);
    ELSE
      RAISE EXCEPTION 'FAIL CLOSED: Current user "%" lacks SET and ADMIN privilege on sentinel_backup_ro for SET ROLE backup workflow.', current_user;
    END IF;
  END IF;

  IF NOT pg_has_role(current_user, 'sentinel_backup_ro', 'SET') THEN
    RAISE EXCEPTION 'FAIL CLOSED: Current user "%" still cannot SET ROLE sentinel_backup_ro.', current_user;
  END IF;

  -- Ensure no application, worker, or migration role holds membership in BYPASSRLS role sentinel_backup_ro
  SELECT string_agg(r_m.rolname, ', ' ORDER BY r_m.rolname)
  INTO v_bad_backup_member
  FROM pg_auth_members am
  JOIN pg_roles r_g ON r_g.oid = am.roleid
  JOIN pg_roles r_m ON r_m.oid = am.member
  WHERE r_g.rolname = 'sentinel_backup_ro'
    AND r_m.rolname IN ('sentinel_app', 'sentinel_runtime', 'sentinel_migrator', 'sentinel_worker');

  IF v_bad_backup_member IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL CLOSED: Forbidden role(s) [%] hold membership in sentinel_backup_ro.', v_bad_backup_member;
  END IF;
END $$;

-- Ensure sentinel_runtime and sentinel_worker have ZERO direct table/sequence privileges
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM sentinel_runtime;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM sentinel_runtime;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM sentinel_worker;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM sentinel_worker;

-- Transfer ownership of existing non-extension public tables/sequences to sentinel_migrator
-- (Checks PG 17 / Supabase prerequisites explicitly; never assumes postgres can transfer ownership)
DO $$
DECLARE
  v_is_super     boolean;
  v_unowned_objs text;
  r              record;
BEGIN
  SELECT rolsuper INTO v_is_super
  FROM pg_roles
  WHERE rolname = current_user;

  SELECT string_agg(
    format('%s(%s, owner=%s)', c.relname, CASE WHEN c.relkind = 'S' THEN 'seq' ELSE 'table' END, pg_get_userbyid(c.relowner)),
    ', ' ORDER BY c.relname
  )
  INTO v_unowned_objs
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public'
    AND c.relkind IN ('r', 'p', 'S')
    AND pg_get_userbyid(c.relowner) <> 'sentinel_migrator'
    AND NOT EXISTS (
      SELECT 1 FROM pg_depend d WHERE d.objid = c.oid AND d.deptype = 'e'
    )
    AND NOT v_is_super
    AND NOT pg_has_role(current_user, c.relowner, 'USAGE');

  IF v_unowned_objs IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL CLOSED: Current user "%" lacks ownership/USAGE privilege to transfer public object(s): %', current_user, v_unowned_objs;
  END IF;

  IF EXISTS (
    SELECT 1
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public'
      AND c.relkind IN ('r', 'p', 'S')
      AND pg_get_userbyid(c.relowner) <> 'sentinel_migrator'
      AND NOT EXISTS (
        SELECT 1 FROM pg_depend d WHERE d.objid = c.oid AND d.deptype = 'e'
      )
  ) THEN
    IF NOT v_is_super AND NOT pg_has_role(current_user, 'sentinel_migrator', 'SET') THEN
      RAISE EXCEPTION 'FAIL CLOSED: PostgreSQL 17 ownership transfer requires SUPERUSER or SET membership in sentinel_migrator for current user "%".', current_user;
    END IF;
  END IF;

  FOR r IN
    SELECT c.relname
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public'
      AND c.relkind IN ('r', 'p')
      AND pg_get_userbyid(c.relowner) <> 'sentinel_migrator'
      AND NOT EXISTS (
        SELECT 1 FROM pg_depend d WHERE d.objid = c.oid AND d.deptype = 'e'
      )
  LOOP
    EXECUTE format('ALTER TABLE public.%I OWNER TO sentinel_migrator', r.relname);
  END LOOP;

  FOR r IN
    SELECT c.relname
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public'
      AND c.relkind = 'S'
      AND pg_get_userbyid(c.relowner) <> 'sentinel_migrator'
      AND NOT EXISTS (
        SELECT 1 FROM pg_depend d WHERE d.objid = c.oid AND d.deptype = 'e'
      )
  LOOP
    EXECUTE format('ALTER SEQUENCE public.%I OWNER TO sentinel_migrator', r.relname);
  END LOOP;
END $$;

-- Ensure sentinel_migrator can manage objects in public
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO sentinel_migrator;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO sentinel_migrator;
-- NOTE: Default privileges for `sentinel_migrator` (`ALTER DEFAULT PRIVILEGES IN SCHEMA public
-- REVOKE ALL ON TABLES/SEQUENCES/FUNCTIONS FROM PUBLIC`) are applied in Stage 2 by
-- `scripts/run_provision_pg17_roles.ps1` authenticating directly as `sentinel_migrator`,
-- because PG 17 non-superuser `postgres` lacks `USAGE` membership in `sentinel_migrator`.

-- Read-only backup role privileges
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM sentinel_backup_ro;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM sentinel_backup_ro;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO sentinel_backup_ro;
GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO sentinel_backup_ro;

-- Worker helper function privilege (idempotent if RLS functions are already installed)
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'public' AND p.proname = 'worker_claim_outbox_jobs'
      AND pg_get_function_identity_arguments(p.oid) = 'integer, text'
  ) THEN
    EXECUTE 'REVOKE ALL ON FUNCTION public.worker_claim_outbox_jobs(integer, text) FROM PUBLIC';
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
      EXECUTE 'REVOKE ALL ON FUNCTION public.worker_claim_outbox_jobs(integer, text) FROM anon';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
      EXECUTE 'REVOKE ALL ON FUNCTION public.worker_claim_outbox_jobs(integer, text) FROM authenticated';
    END IF;
    EXECUTE 'REVOKE ALL ON FUNCTION public.worker_claim_outbox_jobs(integer, text) FROM sentinel_app';
    EXECUTE 'REVOKE ALL ON FUNCTION public.worker_claim_outbox_jobs(integer, text) FROM sentinel_runtime';
    EXECUTE 'REVOKE ALL ON FUNCTION public.worker_claim_outbox_jobs(integer, text) FROM sentinel_backup_ro';
    EXECUTE 'GRANT EXECUTE ON FUNCTION public.worker_claim_outbox_jobs(integer, text) TO sentinel_worker';
  END IF;
END $$;

COMMIT;
