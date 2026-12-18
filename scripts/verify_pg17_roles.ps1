#Requires -Version 5.1
param(
    [ValidateSet('PreMigration', 'PostMigration')]
    [string]$Phase = 'PreMigration'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Approved staging target constants (never allow production or any other project)
$expectedProjectRef = 'ribcfxlaeddfkvghsbpy'
$expectedHost       = 'aws-1-ap-south-1.pooler.supabase.com'
$expectedUsername   = "postgres.$expectedProjectRef"
$expectedDatabase   = 'postgres'
$expectedPort       = 5432
$allowedSslModes    = @('require', 'verify-ca', 'verify-full')

# 1. Obtain and strictly validate passwordless staging URI before any connection
$rawUri = $env:STAGING_POSTGRES_URL
if ([string]::IsNullOrWhiteSpace($rawUri)) {
    $rawUri = Read-Host -Prompt 'Enter passwordless staging Session Pooler URI'
}
if ([string]::IsNullOrWhiteSpace($rawUri)) {
    Write-Host '[FAIL] target_validation | No staging URI provided.' -ForegroundColor Red
    exit 1
}

try {
    $uriBuilder = [System.UriBuilder]$rawUri
} catch {
    Write-Host '[FAIL] target_validation | Invalid URI format.' -ForegroundColor Red
    exit 1
}

if ($uriBuilder.Scheme -notin @('postgres', 'postgresql')) {
    Write-Host '[FAIL] target_validation | URI scheme must be postgres or postgresql.' -ForegroundColor Red
    exit 1
}
if (-not [string]::IsNullOrEmpty($uriBuilder.Password)) {
    Write-Host '[FAIL] target_validation | URI must NOT contain an embedded password. Use PGPASSWORD prompt.' -ForegroundColor Red
    exit 1
}
if ($uriBuilder.UserName -cne $expectedUsername) {
    Write-Host "[FAIL] target_validation | Username mismatch. Expected '$expectedUsername'." -ForegroundColor Red
    exit 1
}
if ($uriBuilder.Host.ToLowerInvariant() -ne $expectedHost) {
    Write-Host "[FAIL] target_validation | Host mismatch. Expected '$expectedHost'." -ForegroundColor Red
    exit 1
}
if ($uriBuilder.Port -ne $expectedPort) {
    Write-Host "[FAIL] target_validation | Port mismatch. Expected '$expectedPort'." -ForegroundColor Red
    exit 1
}
if ($uriBuilder.Path.TrimStart('/') -cne $expectedDatabase) {
    Write-Host "[FAIL] target_validation | Database mismatch. Expected '$expectedDatabase'." -ForegroundColor Red
    exit 1
}

# Reject fragments and every query parameter except one explicit sslmode.
if (-not [string]::IsNullOrEmpty($uriBuilder.Fragment)) {
    Write-Host '[FAIL] target_validation | URI fragments are not permitted.' -ForegroundColor Red
    exit 1
}
$queryText = $uriBuilder.Query.TrimStart('?')
$queryPairs = @()
if (-not [string]::IsNullOrWhiteSpace($queryText)) {
    $queryPairs = @($queryText -split '&')
}
if ($queryPairs.Count -ne 1 -or $queryPairs[0] -notmatch '^sslmode=(require|verify-ca|verify-full)$') {
    Write-Host '[FAIL] target_validation | Only one explicit sslmode query parameter is permitted (require, verify-ca, verify-full).' -ForegroundColor Red
    exit 1
}
$sslMode = $Matches[1].ToLowerInvariant()
if ($sslMode -notin $allowedSslModes) {
    Write-Host '[FAIL] target_validation | Unapproved SSL mode.' -ForegroundColor Red
    exit 1
}

$validatedUri = $uriBuilder.Uri.AbsoluteUri

# 2. Secure credential handling with guaranteed cleanup and PGPASSWORD restoration
$hadPgPassword  = Test-Path Env:PGPASSWORD
$prevPgPassword = if ($hadPgPassword) { $env:PGPASSWORD } else { $null }
$secPw          = $null
$bstr           = [IntPtr]::Zero
$plainPw        = $null

$verifySql = @"
WITH
params AS (
  SELECT '$Phase'::text AS phase
),

-- 1. Exactly five Sentinel roles
expected_roles(rolname) AS (
  VALUES
    ('sentinel_app'),
    ('sentinel_runtime'),
    ('sentinel_migrator'),
    ('sentinel_worker'),
    ('sentinel_backup_ro')
),
actual_roles AS (
  SELECT rolname
  FROM pg_roles
  WHERE rolname LIKE 'sentinel\_%' ESCAPE '\'
),
missing_roles AS (
  SELECT e.rolname FROM expected_roles e LEFT JOIN actual_roles a USING (rolname) WHERE a.rolname IS NULL
),
extra_roles AS (
  SELECT a.rolname FROM actual_roles a LEFT JOIN expected_roles e USING (rolname) WHERE e.rolname IS NULL
),
chk_roles AS (
  SELECT
    1 AS ord,
    'exactly_five_roles' AS check_name,
    CASE
      WHEN (SELECT count(*) FROM actual_roles) = 5
       AND (SELECT count(*) FROM missing_roles) = 0
       AND (SELECT count(*) FROM extra_roles) = 0
      THEN 'PASS' ELSE 'FAIL'
    END AS status,
    format(
      'count=%s/5 missing=[%s] extra=[%s]',
      (SELECT count(*) FROM actual_roles),
      COALESCE((SELECT string_agg(rolname, ',') FROM missing_roles), ''),
      COALESCE((SELECT string_agg(rolname, ',') FROM extra_roles), '')
    ) AS detail
),

-- 2. Role attributes
expected_attrs(rolname, exp_login, exp_super, exp_bypassrls, exp_inherit, exp_createrole, exp_createdb, exp_replication) AS (
  VALUES
    ('sentinel_app',       false, false, false, true,  false, false, false),
    ('sentinel_runtime',   true,  false, false, false, false, false, false),
    ('sentinel_migrator',  true,  false, false, true,  false, false, false),
    ('sentinel_worker',    true,  false, false, false, false, false, false),
    ('sentinel_backup_ro', false, false, true,  true,  false, false, false)
),
attr_mismatches AS (
  SELECT
    ea.rolname,
    CASE
      WHEN r.rolname IS NULL THEN ea.rolname || '(missing)'
      ELSE format(
        '%s(login=%s/%s super=%s/%s bypassrls=%s/%s inherit=%s/%s createrole=%s/%s createdb=%s/%s replication=%s/%s)',
        ea.rolname,
        r.rolcanlogin, ea.exp_login,
        r.rolsuper, ea.exp_super,
        r.rolbypassrls, ea.exp_bypassrls,
        r.rolinherit, ea.exp_inherit,
        r.rolcreaterole, ea.exp_createrole,
        r.rolcreatedb, ea.exp_createdb,
        r.rolreplication, ea.exp_replication
      )
    END AS msg
  FROM expected_attrs ea
  LEFT JOIN pg_roles r ON r.rolname = ea.rolname
  WHERE r.rolname IS NULL
     OR r.rolcanlogin   <> ea.exp_login
     OR r.rolsuper      <> ea.exp_super
     OR r.rolbypassrls  <> ea.exp_bypassrls
     OR r.rolinherit     <> ea.exp_inherit
     OR r.rolcreaterole  <> ea.exp_createrole
     OR r.rolcreatedb    <> ea.exp_createdb
     OR r.rolreplication <> ea.exp_replication
),
chk_attrs AS (
  SELECT
    2 AS ord,
    'role_attributes' AS check_name,
    CASE WHEN (SELECT count(*) FROM attr_mismatches) = 0 THEN 'PASS' ELSE 'FAIL' END AS status,
    CASE
      WHEN (SELECT count(*) FROM attr_mismatches) = 0 THEN 'all 5 roles match expected LOGIN/SUPERUSER/BYPASSRLS/INHERIT/CREATEROLE/CREATEDB/REPLICATION'
      ELSE COALESCE((SELECT string_agg(msg, '; ') FROM attr_mismatches), '')
    END AS detail
),

-- 3. Memberships in sentinel_app (per provision_pg17_roles.sql lines 111-113)
expected_members(member_name, exp_inherit_opt, exp_set_opt) AS (
  VALUES
    ('sentinel_runtime',  false, true),
    ('sentinel_worker',   false, true),
    ('sentinel_migrator', false, true)
),
membership_mismatches AS (
  SELECT
    em.member_name,
    CASE
      WHEN am.member IS NULL THEN em.member_name || '(not_member)'
      ELSE format('%s(inherit_opt=%s/%s set_opt=%s/%s)',
        em.member_name, am.inherit_option, em.exp_inherit_opt, am.set_option, em.exp_set_opt)
    END AS msg
  FROM expected_members em
  LEFT JOIN pg_roles rm ON rm.rolname = em.member_name
  LEFT JOIN pg_roles rg ON rg.rolname = 'sentinel_app'
  LEFT JOIN pg_auth_members am ON am.roleid = rg.oid AND am.member = rm.oid
  WHERE am.member IS NULL
     OR am.inherit_option <> em.exp_inherit_opt
     OR am.set_option     <> em.exp_set_opt
),
unexpected_members AS (
  SELECT r_m.rolname AS msg
  FROM pg_auth_members am
  JOIN pg_roles r_g ON r_g.oid = am.roleid
  JOIN pg_roles r_m ON r_m.oid = am.member
  WHERE r_g.rolname = 'sentinel_app'
    AND r_m.rolname NOT IN ('sentinel_runtime', 'sentinel_worker', 'sentinel_migrator')
    AND NOT (
      r_m.rolname = 'postgres'
      AND am.admin_option = true
      AND am.inherit_option = false
      AND am.set_option = false
    )
),
backup_admin_check AS (
  SELECT
    EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_backup_ro')
    AND pg_has_role(current_user, 'sentinel_backup_ro', 'SET')
    AND NOT EXISTS (
      SELECT 1
      FROM pg_auth_members am
      JOIN pg_roles r_g ON r_g.oid = am.roleid
      JOIN pg_roles r_m ON r_m.oid = am.member
      WHERE r_g.rolname = 'sentinel_backup_ro'
        AND r_m.rolname = current_user
        AND am.inherit_option = true
    ) AS ok
),
unexpected_backup_members AS (
  SELECT r_m.rolname AS msg
  FROM pg_auth_members am
  JOIN pg_roles r_g ON r_g.oid = am.roleid
  JOIN pg_roles r_m ON r_m.oid = am.member
  WHERE r_g.rolname = 'sentinel_backup_ro'
    AND r_m.rolname <> current_user
),
chk_memberships AS (
  SELECT
    3 AS ord,
    'role_memberships' AS check_name,
    CASE
      WHEN (SELECT count(*) FROM membership_mismatches) = 0
       AND (SELECT count(*) FROM unexpected_members) = 0
       AND (SELECT ok FROM backup_admin_check)
       AND (SELECT count(*) FROM unexpected_backup_members) = 0
      THEN 'PASS' ELSE 'FAIL'
    END AS status,
    format(
      'mismatches=[%s] unexpected=[%s] backup_admin_set=%s unexpected_backup=[%s]',
      COALESCE((SELECT string_agg(msg, '; ') FROM membership_mismatches), ''),
      COALESCE((SELECT string_agg(msg, ',') FROM unexpected_members), ''),
      (SELECT ok FROM backup_admin_check),
      COALESCE((SELECT string_agg(msg, ',') FROM unexpected_backup_members), '')
    ) AS detail
),

-- Non-extension application tables and sequences in public
app_tables AS (
  SELECT c.oid, n.nspname, c.relname, c.relowner
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public'
    AND c.relkind IN ('r', 'p')
    AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.objid = c.oid AND d.deptype = 'e')
),
app_sequences AS (
  SELECT c.oid, n.nspname, c.relname, c.relowner
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public'
    AND c.relkind = 'S'
    AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.objid = c.oid AND d.deptype = 'e')
),

-- 4. Backup security (sentinel_backup_ro SELECT-only, zero write privileges)
backup_table_write_privs AS (
  SELECT c.oid
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r', 'p')
    AND n.nspname NOT IN ('pg_catalog', 'information_schema')
    AND n.nspname NOT LIKE 'pg_toast%'
    AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_backup_ro')
    AND (
      has_table_privilege('sentinel_backup_ro', c.oid, 'INSERT') OR
      has_table_privilege('sentinel_backup_ro', c.oid, 'UPDATE') OR
      has_table_privilege('sentinel_backup_ro', c.oid, 'DELETE') OR
      has_table_privilege('sentinel_backup_ro', c.oid, 'TRUNCATE') OR
      has_table_privilege('sentinel_backup_ro', c.oid, 'REFERENCES') OR
      has_table_privilege('sentinel_backup_ro', c.oid, 'TRIGGER')
    )
),
backup_seq_write_privs AS (
  SELECT c.oid
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind = 'S'
    AND n.nspname NOT IN ('pg_catalog', 'information_schema')
    AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_backup_ro')
    AND (
      has_sequence_privilege('sentinel_backup_ro', c.oid, 'USAGE') OR
      has_sequence_privilege('sentinel_backup_ro', c.oid, 'UPDATE')
    )
),
backup_missing_select AS (
  SELECT oid FROM app_tables
  WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_backup_ro')
    AND NOT has_table_privilege('sentinel_backup_ro', oid, 'SELECT')
  UNION ALL
  SELECT oid FROM app_sequences
  WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_backup_ro')
    AND NOT has_sequence_privilege('sentinel_backup_ro', oid, 'SELECT')
),
chk_backup AS (
  SELECT
    4 AS ord,
    'backup_security' AS check_name,
    CASE
      WHEN (SELECT phase FROM params) = 'PreMigration'
       AND (SELECT count(*) FROM app_tables) = 0
       AND (SELECT count(*) FROM app_sequences) = 0
      THEN 'SKIP'
      WHEN (SELECT phase FROM params) = 'PostMigration'
       AND (SELECT count(*) FROM app_tables) <> 64
      THEN 'FAIL'
      WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_backup_ro')
       AND (SELECT count(*) FROM app_tables) > 0
       AND (SELECT count(*) FROM backup_table_write_privs) = 0
       AND (SELECT count(*) FROM backup_seq_write_privs) = 0
       AND (SELECT count(*) FROM backup_missing_select) = 0
      THEN 'PASS' ELSE 'FAIL'
    END AS status,
    format(
      'tables=%s sequences=%s write_table_violations=%s write_seq_violations=%s missing_select=%s',
      (SELECT count(*) FROM app_tables),
      (SELECT count(*) FROM app_sequences),
      (SELECT count(*) FROM backup_table_write_privs),
      (SELECT count(*) FROM backup_seq_write_privs),
      (SELECT count(*) FROM backup_missing_select)
    ) AS detail
),

-- 5. Direct table/sequence grant boundaries (zero direct grants for runtime/worker)
direct_priv_violations AS (
  SELECT r.rolname || ':' || t.nspname || '.' || t.relname AS item
  FROM app_tables t
  CROSS JOIN (VALUES ('sentinel_runtime'), ('sentinel_worker')) AS r(rolname)
  WHERE EXISTS (SELECT 1 FROM pg_roles pr WHERE pr.rolname = r.rolname)
    AND (
      has_table_privilege(r.rolname, t.oid, 'SELECT') OR
      has_table_privilege(r.rolname, t.oid, 'INSERT') OR
      has_table_privilege(r.rolname, t.oid, 'UPDATE') OR
      has_table_privilege(r.rolname, t.oid, 'DELETE') OR
      has_table_privilege(r.rolname, t.oid, 'TRUNCATE') OR
      has_table_privilege(r.rolname, t.oid, 'REFERENCES') OR
      has_table_privilege(r.rolname, t.oid, 'TRIGGER')
    )
  UNION ALL
  SELECT r.rolname || ':' || s.nspname || '.' || s.relname AS item
  FROM app_sequences s
  CROSS JOIN (VALUES ('sentinel_runtime'), ('sentinel_worker')) AS r(rolname)
  WHERE EXISTS (SELECT 1 FROM pg_roles pr WHERE pr.rolname = r.rolname)
    AND (
      has_sequence_privilege(r.rolname, s.oid, 'SELECT') OR
      has_sequence_privilege(r.rolname, s.oid, 'USAGE') OR
      has_sequence_privilege(r.rolname, s.oid, 'UPDATE')
    )
),
chk_direct_grants AS (
  SELECT
    5 AS ord,
    'direct_grant_boundaries' AS check_name,
    CASE WHEN (SELECT count(*) FROM direct_priv_violations) = 0 THEN 'PASS' ELSE 'FAIL' END AS status,
    format(
      'runtime_worker_direct_grant_violations=%s [%s]',
      (SELECT count(*) FROM direct_priv_violations),
      COALESCE((SELECT string_agg(item, ',') FROM direct_priv_violations), '')
    ) AS detail
),

-- 6. Migration ownership & schema table count
misowned_objects AS (
  SELECT obj.nspname || '.' || obj.relname || '(owner=' || pg_get_userbyid(obj.relowner) || ')' AS msg
  FROM (
    SELECT nspname, relname, relowner FROM app_tables
    UNION ALL
    SELECT nspname, relname, relowner FROM app_sequences
  ) obj
  WHERE pg_get_userbyid(obj.relowner) <> 'sentinel_migrator'
),
chk_ownership AS (
  SELECT
    6 AS ord,
    'migration_ownership' AS check_name,
    CASE
      WHEN (SELECT count(*) FROM misowned_objects) > 0 THEN 'FAIL'
      WHEN (SELECT phase FROM params) = 'PreMigration' AND (SELECT count(*) FROM app_tables) <> 0 THEN 'FAIL'
      WHEN (SELECT phase FROM params) = 'PostMigration' AND (
        (SELECT count(*) FROM app_tables) <> 64 OR
        NOT EXISTS (SELECT 1 FROM app_tables WHERE relname = 'alembic_version')
      ) THEN 'FAIL'
      ELSE 'PASS'
    END AS status,
    format(
      'phase=%s app_tables=%s(expected=%s) app_sequences=%s misowned=%s [%s]',
      (SELECT phase FROM params),
      (SELECT count(*) FROM app_tables),
      CASE WHEN (SELECT phase FROM params) = 'PostMigration' THEN '64' ELSE '0' END,
      (SELECT count(*) FROM app_sequences),
      (SELECT count(*) FROM misowned_objects),
      COALESCE((SELECT string_agg(msg, ',') FROM misowned_objects), '')
    ) AS detail
),

-- 7. Alembic head verification (a2b3c4d5e6f8)
alembic_state AS (
  SELECT
    to_regclass('public.alembic_version') IS NOT NULL AS has_table,
    CASE
      WHEN to_regclass('public.alembic_version') IS NOT NULL THEN
        (xpath(
          '/table/row/version_num/text()',
          query_to_xml('SELECT version_num FROM public.alembic_version', false, false, '')
        ))::text[]
      ELSE ARRAY[]::text[]
    END AS versions
),
chk_alembic AS (
  SELECT
    7 AS ord,
    'alembic_migration' AS check_name,
    CASE
      WHEN (SELECT phase FROM params) = 'PreMigration' THEN
        CASE WHEN NOT (SELECT has_table FROM alembic_state) THEN 'SKIP' ELSE 'FAIL' END
      ELSE
        CASE
          WHEN (SELECT has_table FROM alembic_state)
           AND cardinality((SELECT versions FROM alembic_state)) = 1
           AND (SELECT versions[1] FROM alembic_state) = 'a2b3c4d5e6f8'
          THEN 'PASS' ELSE 'FAIL'
        END
    END AS status,
    format(
      'phase=%s has_alembic_version=%s versions=[%s] expected_head=a2b3c4d5e6f8',
      (SELECT phase FROM params),
      (SELECT has_table FROM alembic_state),
      COALESCE(array_to_string((SELECT versions FROM alembic_state), ','), '')
    ) AS detail
),

-- 8. Worker function ownership & EXECUTE isolation (phase-aware)
worker_fn AS (
  SELECT p.oid, p.proowner, pg_get_userbyid(p.proowner) AS owner_name, p.proacl
  FROM pg_proc p
  JOIN pg_namespace n ON n.oid = p.pronamespace
  WHERE n.nspname = 'public'
    AND p.proname = 'worker_claim_outbox_jobs'
    AND oidvectortypes(p.proargtypes) = 'integer, text'
),
worker_fn_acl AS (
  SELECT
    acl.grantee,
    CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(acl.grantee) END AS grantee_name
  FROM worker_fn wf,
       LATERAL aclexplode(COALESCE(wf.proacl, acldefault('f', wf.proowner))) AS acl
  WHERE acl.privilege_type = 'EXECUTE'
),
worker_fn_restricted_exec AS (
  SELECT r.rolname
  FROM worker_fn wf
  CROSS JOIN (
    VALUES ('anon'), ('authenticated'), ('sentinel_app'), ('sentinel_runtime'), ('sentinel_backup_ro')
  ) AS r(rolname)
  WHERE EXISTS (SELECT 1 FROM pg_roles pr WHERE pr.rolname = r.rolname)
    AND has_function_privilege(r.rolname, wf.oid, 'EXECUTE')
),
worker_fn_unexpected_acl AS (
  SELECT a.grantee_name
  FROM worker_fn_acl a
  CROSS JOIN worker_fn wf
  WHERE a.grantee_name NOT IN ('sentinel_worker', wf.owner_name)
),
chk_worker_isolation AS (
  SELECT
    8 AS ord,
    'worker_isolation' AS check_name,
    CASE
      WHEN NOT EXISTS (SELECT 1 FROM worker_fn) THEN
        CASE WHEN (SELECT phase FROM params) = 'PreMigration' THEN 'SKIP' ELSE 'FAIL' END
      WHEN (SELECT owner_name FROM worker_fn) = 'sentinel_migrator'
       AND EXISTS (SELECT 1 FROM worker_fn wf WHERE has_function_privilege('sentinel_worker', wf.oid, 'EXECUTE'))
       AND NOT EXISTS (SELECT 1 FROM worker_fn_acl WHERE grantee_name = 'PUBLIC')
       AND (SELECT count(*) FROM worker_fn_restricted_exec) = 0
       AND (SELECT count(*) FROM worker_fn_unexpected_acl) = 0
      THEN 'PASS' ELSE 'FAIL'
    END AS status,
    CASE
      WHEN NOT EXISTS (SELECT 1 FROM worker_fn) THEN
        format('phase=%s function public.worker_claim_outbox_jobs(integer, text) not deployed', (SELECT phase FROM params))
      ELSE format(
        'owner=%s worker_exec=%s public_acl=%s restricted_exec=[%s] unexpected_acl=[%s]',
        (SELECT owner_name FROM worker_fn),
        (SELECT has_function_privilege('sentinel_worker', oid, 'EXECUTE') FROM worker_fn),
        EXISTS (SELECT 1 FROM worker_fn_acl WHERE grantee_name = 'PUBLIC'),
        COALESCE((SELECT string_agg(rolname, ',') FROM worker_fn_restricted_exec), ''),
        COALESCE((SELECT string_agg(grantee_name, ',') FROM worker_fn_unexpected_acl), '')
      )
    END AS detail
),

-- 9. Schema security & exact default privileges for sentinel_migrator
public_schema_acl AS (
  SELECT
    acl.grantee,
    CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(acl.grantee) END AS grantee_name,
    acl.privilege_type
  FROM pg_namespace n,
       LATERAL aclexplode(COALESCE(n.nspacl, acldefault('n', n.nspowner))) AS acl
  WHERE n.nspname = 'public'
),
public_has_privs AS (
  SELECT count(*) AS cnt FROM public_schema_acl WHERE grantee_name = 'PUBLIC'
),
sentinel_create_violations AS (
  SELECT grantee_name FROM public_schema_acl
  WHERE grantee_name IN ('sentinel_app', 'sentinel_runtime', 'sentinel_worker', 'sentinel_backup_ro')
    AND privilege_type = 'CREATE'
),
sentinel_missing_usage AS (
  SELECT r.rolname
  FROM (VALUES ('sentinel_app'),('sentinel_runtime'),('sentinel_migrator'),('sentinel_worker'),('sentinel_backup_ro')) AS r(rolname)
  WHERE NOT EXISTS (
    SELECT 1 FROM public_schema_acl p
    WHERE p.grantee_name = r.rolname AND p.privilege_type = 'USAGE'
  )
),
migrator_missing_create AS (
  SELECT count(*) AS cnt
  FROM (SELECT 1) t
  WHERE NOT EXISTS (
    SELECT 1 FROM public_schema_acl p
    WHERE p.grantee_name = 'sentinel_migrator' AND p.privilege_type = 'CREATE'
  )
),
migrator_default_acl AS (
  SELECT
    d.defaclrole,
    d.defaclnamespace,
    COALESCE(n.nspname, 'global(0)') AS nsp_label,
    d.defaclobjtype,
    d.defaclacl
  FROM pg_default_acl d
  JOIN pg_roles r ON r.oid = d.defaclrole
  LEFT JOIN pg_namespace n ON n.oid = d.defaclnamespace
  WHERE r.rolname = 'sentinel_migrator'
    AND (d.defaclnamespace = 0 OR n.nspname = 'public')
),
unexpected_default_acl_types AS (
  SELECT defaclobjtype
  FROM migrator_default_acl
  WHERE defaclobjtype NOT IN ('r', 'S', 'f')
),
default_acl_unexpected_grants AS (
  SELECT
    da.nsp_label || ':' ||
    da.defaclobjtype::text || ':' ||
    CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(acl.grantee)::text END || ':' ||
    acl.privilege_type::text AS grant_info
  FROM migrator_default_acl da,
       LATERAL aclexplode(da.defaclacl) AS acl
  WHERE acl.grantee = 0
     OR acl.grantee <> da.defaclrole
),
other_sentinel_default_acls AS (
  SELECT r.rolname
  FROM pg_default_acl d
  JOIN pg_roles r ON r.oid = d.defaclrole
  WHERE r.rolname IN ('sentinel_app', 'sentinel_runtime', 'sentinel_worker', 'sentinel_backup_ro')
),
chk_schema AS (
  SELECT
    9 AS ord,
    'schema_security' AS check_name,
    CASE
      WHEN (SELECT cnt FROM public_has_privs) = 0
       AND (SELECT count(*) FROM sentinel_create_violations) = 0
       AND (SELECT count(*) FROM sentinel_missing_usage) = 0
       AND (SELECT cnt FROM migrator_missing_create) = 0
       AND EXISTS (SELECT 1 FROM migrator_default_acl WHERE defaclnamespace = 0 AND defaclobjtype = 'f')
       AND (SELECT count(*) FROM unexpected_default_acl_types) = 0
       AND (SELECT count(*) FROM default_acl_unexpected_grants) = 0
       AND (SELECT count(*) FROM other_sentinel_default_acls) = 0
      THEN 'PASS' ELSE 'FAIL'
    END AS status,
    format(
      'public_privs=%s create_violations=[%s] missing_usage=[%s] migrator_missing_create=%s global_function_defacl=%s default_acl_types=%s unexpected_default_grants=[%s] other_sentinel_defacls=%s',
      (SELECT cnt FROM public_has_privs),
      COALESCE((SELECT string_agg(grantee_name, ',') FROM sentinel_create_violations), ''),
      COALESCE((SELECT string_agg(rolname, ',') FROM sentinel_missing_usage), ''),
      (SELECT cnt FROM migrator_missing_create),
      EXISTS (SELECT 1 FROM migrator_default_acl WHERE defaclnamespace = 0 AND defaclobjtype = 'f'),
      (SELECT count(DISTINCT defaclobjtype) FROM migrator_default_acl WHERE defaclobjtype IN ('r', 'S', 'f')),
      COALESCE((SELECT string_agg(grant_info, ',') FROM default_acl_unexpected_grants), ''),
      (SELECT count(*) FROM other_sentinel_default_acls)
    ) AS detail
)

SELECT status || '|' || check_name || '|' || detail
FROM (
  SELECT * FROM chk_roles
  UNION ALL SELECT * FROM chk_attrs
  UNION ALL SELECT * FROM chk_memberships
  UNION ALL SELECT * FROM chk_backup
  UNION ALL SELECT * FROM chk_direct_grants
  UNION ALL SELECT * FROM chk_ownership
  UNION ALL SELECT * FROM chk_alembic
  UNION ALL SELECT * FROM chk_worker_isolation
  UNION ALL SELECT * FROM chk_schema
) all_checks
ORDER BY ord;
"@

$psqlExit = 1
$rawOutput = @()

try {
    $secPw = Read-Host -Prompt 'Enter database password for staging connection (hidden)' -AsSecureString
    $bstr  = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secPw)
    $plainPw = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)

    if ([string]::IsNullOrEmpty($plainPw)) {
        Write-Host '[FAIL] credential_input | No database password provided.' -ForegroundColor Red
        exit 1
    }

    $env:PGPASSWORD = $plainPw
    $plainPw = $null

    $rawOutput = $verifySql | & psql -X -v ON_ERROR_STOP=1 -q -t -A -d $validatedUri 2>&1
    $psqlExit = $LASTEXITCODE
} finally {
    $plainPw = $null
    if ($bstr -ne [IntPtr]::Zero) {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        $bstr = [IntPtr]::Zero
    }
    if ($null -ne $secPw) {
        $secPw.Dispose()
        $secPw = $null
    }
    if ($hadPgPassword) {
        $env:PGPASSWORD = $prevPgPassword
    } else {
        Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
    }
    $prevPgPassword = $null
}

if ($psqlExit -ne 0) {
    Write-Host "[FAIL] psql execution failed (exit code $psqlExit). Connection details suppressed." -ForegroundColor Red
    exit 1
}

$lines = @($rawOutput | Where-Object { $_ -and $_.ToString().Trim() -ne '' })
$failCount = 0
$skipCount = 0
$expectedChecks = 9

foreach ($line in $lines) {
    $parts = $line.ToString().Split('|', 3)
    if ($parts.Count -lt 3) {
        Write-Host "[FAIL] unexpected_output | $line" -ForegroundColor Red
        $failCount++
        continue
    }
    $status = $parts[0].Trim()
    $name   = $parts[1].Trim()
    $detail = $parts[2].Trim()

    switch ($status) {
        'PASS' { Write-Host "[PASS] $name | $detail" -ForegroundColor Green }
        'SKIP' {
            Write-Host "[SKIP] $name | $detail" -ForegroundColor Yellow
            $skipCount++
        }
        default {
            Write-Host "[FAIL] $name | $detail" -ForegroundColor Red
            $failCount++
        }
    }
}

if ($lines.Count -ne $expectedChecks) {
    Write-Host "[FAIL] check_count | Expected $expectedChecks checks, received $($lines.Count)" -ForegroundColor Red
    $failCount++
}

if ($failCount -gt 0) {
    Write-Host "`nVerification FAILED ($failCount failure(s), $skipCount skipped)." -ForegroundColor Red
    exit 1
}

Write-Host "`nVerification succeeded ($($expectedChecks - $skipCount) PASSED, $skipCount SKIPPED, 0 FAILED) [Phase: $Phase]." -ForegroundColor Green
exit 0