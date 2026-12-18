<#
.SYNOPSIS
  Hardened, isolated PostgreSQL 17 migration rehearsal script for Sentinel SOC (Supabase -> Local PG17).
.DESCRIPTION
  Performs an end-to-end, non-destructive rehearsal against a disposable local Docker PostgreSQL 17
  container:
    1. Enforces strict read-only source usage and disposable local target guards.
    2. Connects to the Supabase session-pooler endpoint as administrator (TLS required,
       interactive password prompt; never embedded in files, CLI args, command history, or logs)
       and executes `SET ROLE sentinel_backup_ro` in a read-only preflight session to verify:
       schema USAGE, table/view SELECT, sequence SELECT, RLS/BYPASSRLS, zero write privileges
       (no INSERT/UPDATE/DELETE/TRUNCATE or schema CREATE), and no dependencies on
       Supabase-managed schemas (auth, storage, realtime, extensions, vault, etc.).
    3. Dumps ONLY the public schema using `pg_dump --role=sentinel_backup_ro -Fc --schema=public --no-owner --no-acl`
       (NOTE: scoped to public schema only; this is NOT a complete Supabase cluster backup),
       encrypts with Fernet ($env:BACKUP_FERNET_KEY), writes SHA-256, and deletes the raw dump.
    4. Verifies SHA-256, decrypts into an ACL-restricted temp directory, and validates pg_restore --list.
    5. Scans the rendered SQL stream for excluded Supabase schema/extension dependencies.
    6. Spins up a uniquely named disposable local PostgreSQL 17 Docker container (127.0.0.1:55432)
       and tracks only the created container ID for cleanup.
    7. Builds a reference baseline database (sentinel_baseline_ref) via `alembic upgrade 6b9ee0d25d10`
       after live-connection verification of Alembic's resolved target.
    8. Restores the decrypted backup into sentinel_pg17_rehearsal using `--no-owner --no-acl --single-transaction`.
    9. Verifies the complete initial schema baseline against 6b9ee0d25d10 (tables, columns, types,
       nullability, defaults via pg_attrdef, indexes, primary keys, unique/check constraints, foreign keys).
   10. Captures pre-migration exact row counts and streamed primary-key digests inside a read-only
       transaction (autocommit=False) for all original tables (and explicitly verifies organizations,
       users, sensors, sensor_heartbeats, ip_observations, assets, network_devices, security_events,
       incidents).
   11. Independently verifies Alembic's live PostgreSQL connection (current_database, inet_server_addr,
       inet_server_port) immediately before `alembic stamp 6b9ee0d25d10` and `alembic upgrade head`.
   12. Verifies post-migration data preservation (exact row counts + streamed PK-set digest equality).
   13. Verifies `users.must_change_password` is exactly `boolean NOT NULL DEFAULT false`.
   14. Cleans up temp files, restores original DATABASE_URL, preserves accepted encrypted backup +
       checksum, and removes only the container ID created by this script.

  SAFETY:
    - Never prints database credentials or encryption keys.
    - Never modifies Supabase or production configuration.
    - Aborts immediately on any failed backup, restore, schema check, data check, or migration step.
#>
[CmdletBinding()]
param(
  [string]$SupabasePoolerUrl = $env:SUPABASE_POOLER_URL,
  [string]$BackupRole = "sentinel_backup_ro",
  [string]$OutDir = "F:\Sentinel SOC\var\backups\rehearsal",
  [int]$LocalPgPort = 55432,
  [string]$ContainerNamePrefix = "sentinel_pg17_rehearsal",
  [string]$LocalPgImage = "postgres:17-alpine",
  [switch]$KeepContainer
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Get-RedactedDbUrl {
  param([string]$Url)
  if (-not $Url) { return "<empty>" }
  return ($Url -replace "(?i)(postgresql(?:\+psycopg2)?://)([^:@/]+)(?::[^@/]+)?@", '$1***:***@')
}

function Assert-DisposableLocalRehearsalUrl {
  param(
    [Parameter(Mandatory = $true)][string]$Url,
    [Parameter(Mandatory = $true)][int]$ExpectedPort,
    [Parameter(Mandatory = $true)][string[]]$AllowedDbNames
  )
  $trimmed = $Url.Trim()
  if ($trimmed -match "(?i)sqlite|\.db($|\?)") {
    throw "SAFETY BLOCK: Refusing SQLite/local .db URL for Alembic/rehearsal."
  }
  if ($trimmed -notmatch "^postgresql(\+psycopg2)?://") {
    throw "SAFETY BLOCK: Rehearsal URL must use postgresql:// or postgresql+psycopg2://."
  }
  if ($trimmed -match "(?i)(supabase\.co|supabase\.com|neon\.tech|render\.com|amazonaws\.com|rds\.)") {
    throw "SAFETY BLOCK: Refusing remote/production hostname in Alembic/rehearsal URL."
  }
  if ($trimmed -notmatch "^postgresql(?:\+psycopg2)?://[^@/]+@127\.0\.0\.1:$ExpectedPort/([A-Za-z0-9_]+)(\?.*)?$") {
    throw "SAFETY BLOCK: URL does not match disposable local rehearsal target (127.0.0.1:$ExpectedPort)."
  }
  $dbName = $Matches[1]
  if ($AllowedDbNames -notcontains $dbName) {
    throw "SAFETY BLOCK: Database '$dbName' is not in allowed disposable rehearsal databases: $($AllowedDbNames -join ', ')."
  }
}

function Invoke-Checked {
  param(
    [Parameter(Mandatory = $true)][string]$Description,
    [Parameter(Mandatory = $true)][scriptblock]$Action
  )
  Write-Host "==> $Description"
  & $Action
  if ($LASTEXITCODE -ne 0) {
    throw "ABORT: '$Description' failed with exit code $LASTEXITCODE."
  }
}

function Assert-AlembicLiveTarget {
  param(
    [Parameter(Mandatory = $true)][string]$ExpectedDbName,
    [Parameter(Mandatory = $true)][int]$ExpectedPort,
    [Parameter(Mandatory = $true)][string]$ExpectedUrl,
    [Parameter(Mandatory = $true)][string]$ContainerId,
    [Parameter(Mandatory = $true)][string]$PythonExe,
    [Parameter(Mandatory = $true)][string]$RepoRoot
  )
  if (-not $ContainerId -or $ContainerId -notmatch "^[0-9a-f]{12,64}$") {
    throw "SAFETY BLOCK: Invalid or missing script-created Docker container ID '$ContainerId'."
  }

  $inspectRaw = & docker inspect $ContainerId
  if ($LASTEXITCODE -ne 0 -or -not $inspectRaw) {
    throw "SAFETY BLOCK: Failed to inspect script-created Docker container '$ContainerId' (exit code $LASTEXITCODE)."
  }
  $inspectArr = @($inspectRaw | ConvertFrom-Json)
  if ($inspectArr.Count -ne 1) {
    throw "SAFETY BLOCK: Expected exactly 1 container from docker inspect '$ContainerId', got $($inspectArr.Count)."
  }
  $cInfo = $inspectArr[0]
  if (-not $cInfo.Id -or -not $cInfo.Id.StartsWith($ContainerId, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "SAFETY BLOCK: Inspected container ID '$($cInfo.Id)' does not match script-created container '$ContainerId'."
  }
  if (-not $cInfo.State -or $cInfo.State.Running -ne $true) {
    throw "SAFETY BLOCK: Script-created Docker container '$ContainerId' is not running."
  }

  $portsObj = $cInfo.NetworkSettings.Ports
  if ($null -eq $portsObj) {
    throw "SAFETY BLOCK: Container '$ContainerId' has no NetworkSettings.Ports."
  }
  $boundPortKeys = @($portsObj.PSObject.Properties | Where-Object { $null -ne $_.Value -and @($_.Value).Count -gt 0 } | ForEach-Object { $_.Name })
  if ($boundPortKeys.Count -ne 1 -or $boundPortKeys[0] -ne "5432/tcp") {
    throw "SAFETY BLOCK: Container '$ContainerId' must publish exclusively '5432/tcp'; found published ports: $($boundPortKeys -join ', ')."
  }
  $pgBindings = @($portsObj.'5432/tcp')
  if ($pgBindings.Count -ne 1) {
    throw "SAFETY BLOCK: Container '$ContainerId' has $($pgBindings.Count) bindings for 5432/tcp; expected exactly 1."
  }
  $bindingHostIp = [string]$pgBindings[0].HostIp
  $bindingHostPort = [int]$pgBindings[0].HostPort
  if ($bindingHostIp -ne "127.0.0.1" -or $bindingHostPort -ne $ExpectedPort) {
    throw "SAFETY BLOCK: Container '$ContainerId' 5432/tcp bound to '${bindingHostIp}:${bindingHostPort}', expected '127.0.0.1:${ExpectedPort}'."
  }

  $containerIps = @()
  if ($cInfo.NetworkSettings.Networks) {
    foreach ($netProp in $cInfo.NetworkSettings.Networks.PSObject.Properties) {
      $ipVal = [string]$netProp.Value.IPAddress
      if ($ipVal) { $containerIps += $ipVal.Trim() }
    }
  }
  if ($containerIps.Count -eq 0 -and $cInfo.NetworkSettings.IPAddress) {
    $containerIps += ([string]$cInfo.NetworkSettings.IPAddress).Trim()
  }
  $containerIps = @($containerIps | Select-Object -Unique)
  if ($containerIps.Count -ne 1 -or -not $containerIps[0]) {
    throw "SAFETY BLOCK: Container '$ContainerId' must have exactly 1 non-empty IP address; found: $($containerIps -join ', ')."
  }
  $expectedContainerIp = $containerIps[0]

  $env:SENTINEL_ALEMBIC_EXPECTED_DB = $ExpectedDbName
  $env:SENTINEL_ALEMBIC_EXPECTED_PORT = [string]$ExpectedPort
  $env:SENTINEL_ALEMBIC_EXPECTED_URL = $ExpectedUrl
  $env:SENTINEL_ALEMBIC_EXPECTED_CONTAINER_IP = $expectedContainerIp
  try {
    Invoke-Checked -Description "Verify live Alembic SQLAlchemy connection targets 127.0.0.1:${ExpectedPort}/${ExpectedDbName} (container=$expectedContainerIp:5432)" -Action {
      Push-Location $RepoRoot
      try {
        @'
import os, sys
from alembic.config import Config
from sqlalchemy import engine_from_config, pool, text
from backend.app.config import settings
from backend.app.database import engine as app_engine

expected_db = os.environ["SENTINEL_ALEMBIC_EXPECTED_DB"]
expected_port = int(os.environ["SENTINEL_ALEMBIC_EXPECTED_PORT"])
expected_url = os.environ["SENTINEL_ALEMBIC_EXPECTED_URL"]
expected_container_ip = os.environ["SENTINEL_ALEMBIC_EXPECTED_CONTAINER_IP"]

cfg = Config("alembic.ini")
ini_url = cfg.get_main_option("sqlalchemy.url")
if not ini_url or ini_url.startswith("driver://"):
    cfg.set_main_option("sqlalchemy.url", settings.DATABASE_URL)

resolved_url = cfg.get_main_option("sqlalchemy.url")
if resolved_url != expected_url:
    print("ERROR: Alembic resolved URL does not match expected disposable target.", file=sys.stderr)
    sys.exit(2)

if resolved_url != settings.DATABASE_URL:
    connectable = engine_from_config(
        cfg.get_section(cfg.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    dispose_after = True
else:
    connectable = app_engine
    dispose_after = False

if (
    connectable.url.host != "127.0.0.1"
    or int(connectable.url.port or 0) != expected_port
    or connectable.url.database != expected_db
):
    print(
        f"ERROR: SQLAlchemy client URL mismatch: host={connectable.url.host!r}, "
        f"port={connectable.url.port!r}, db={connectable.url.database!r}",
        file=sys.stderr,
    )
    if dispose_after:
        connectable.dispose()
    sys.exit(2)

try:
    with connectable.connect() as conn:
        row = conn.execute(
            text("SELECT current_database(), inet_server_addr()::text, inet_server_port()")
        ).fetchone()
    if not row:
        print("ERROR: Failed to query live PostgreSQL connection identity.", file=sys.stderr)
        sys.exit(3)
    live_db, live_addr, live_port = row[0], (row[1] or "").split("/")[0], int(row[2] or 0)
    if live_db != expected_db or live_addr != expected_container_ip or live_port != 5432:
        print(
            f"ERROR: Live Alembic target mismatch: db={live_db!r} (expected {expected_db!r}), "
            f"addr={live_addr!r} (expected {expected_container_ip!r}), port={live_port} (expected 5432)",
            file=sys.stderr,
        )
        sys.exit(4)
    print(
        f"OK: Live Alembic connection verified (client=127.0.0.1:{expected_port}/{expected_db}, "
        f"container_ip={live_addr}, container_port={live_port})."
    )
finally:
    if dispose_after:
        connectable.dispose()
'@ | & $PythonExe -
      } finally {
        Pop-Location
      }
    }
  } finally {
    Remove-Item Env:SENTINEL_ALEMBIC_EXPECTED_DB -ErrorAction SilentlyContinue
    Remove-Item Env:SENTINEL_ALEMBIC_EXPECTED_PORT -ErrorAction SilentlyContinue
    Remove-Item Env:SENTINEL_ALEMBIC_EXPECTED_URL -ErrorAction SilentlyContinue
    Remove-Item Env:SENTINEL_ALEMBIC_EXPECTED_CONTAINER_IP -ErrorAction SilentlyContinue
  }
}

# --- 1. Validate required pooler endpoint, backup role, Fernet key & prompt for admin password ---
if (-not $SupabasePoolerUrl) {
  throw "Set `$env:SUPABASE_POOLER_URL (or pass -SupabasePoolerUrl) to the passwordless Supabase session-pooler URI (e.g. postgresql://postgres.<project_ref>@<region>.pooler.supabase.com:5432/postgres?sslmode=require)."
}
$sourceUrl = $SupabasePoolerUrl.Trim()
if ($sourceUrl -notmatch "^postgresql://") {
  throw "SAFETY BLOCK: SUPABASE_POOLER_URL must use postgresql:// (without +psycopg2)."
}
if ($sourceUrl -notmatch "(?i)(?:^|[?&])sslmode=(require|verify-ca|verify-full)(?:&|$)") {
  throw "SAFETY BLOCK: SUPABASE_POOLER_URL must include sslmode=require (or verify-ca/verify-full)."
}
if ($BackupRole -notmatch "^[A-Za-z_][A-Za-z0-9_]*$") {
  throw "SAFETY BLOCK: Invalid BackupRole identifier '$BackupRole'."
}

try {
  $poolerUri = [System.Uri]$sourceUrl
} catch {
  throw "SAFETY BLOCK: Invalid SUPABASE_POOLER_URL format."
}
if (-not $poolerUri.UserInfo) {
  throw "SAFETY BLOCK: SUPABASE_POOLER_URL must include the administrator username (e.g. postgres.<project_ref>)."
}
if ($poolerUri.UserInfo -match ":") {
  throw "SAFETY BLOCK: Do not embed a password in SUPABASE_POOLER_URL. Omit the password; the script will prompt interactively."
}
$sourceAdminUser = [System.Uri]::UnescapeDataString($poolerUri.UserInfo)
$sourceHost = $poolerUri.Host
if (-not $sourceHost -or $sourceHost -match "^(localhost|127\.0\.0\.1|\[::1\])$") {
  throw "SAFETY BLOCK: SUPABASE_POOLER_URL must target the remote Supabase session-pooler endpoint, not localhost."
}
$sourcePort = if ($poolerUri.IsDefaultPort) { 5432 } else { $poolerUri.Port }
if ($sourcePort -eq 6543) {
  throw "SAFETY BLOCK: Port 6543 is the Supabase transaction pooler, which does not support session-level SET ROLE / pg_dump. Use session pooler port 5432."
}
$sourceDb = $poolerUri.AbsolutePath.TrimStart("/")
if (-not $sourceDb) {
  throw "SAFETY BLOCK: SUPABASE_POOLER_URL must include the database name (e.g. /postgres)."
}

if (-not $env:BACKUP_FERNET_KEY) {
  throw "Set `$env:BACKUP_FERNET_KEY (Fernet key) before running."
}

$adminSecurePass = Read-Host -Prompt "Enter Supabase administrator password for '$sourceAdminUser' (input hidden)" -AsSecureString
$bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($adminSecurePass)
try {
  $adminPlainPass = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
} finally {
  if ($bstr -ne [IntPtr]::Zero) {
    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
  }
}
if ([string]::IsNullOrEmpty($adminPlainPass)) {
  throw "ABORT: Empty Supabase administrator password."
}

# --- 2. Locate required tools ---
$repoRoot = Split-Path -Parent $PSScriptRoot
$venvPython = Join-Path $repoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $venvPython)) {
  throw "Python virtualenv not found at '$venvPython'."
}
$venvAlembic = Join-Path $repoRoot ".venv\Scripts\alembic.exe"
if (-not (Test-Path $venvAlembic)) {
  throw "Alembic executable not found at '$venvAlembic'."
}
foreach ($tool in @("pg_dump", "pg_restore", "psql", "docker")) {
  if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
    throw "Required tool '$tool' not found on PATH."
  }
}

# --- 3. Disposable local PG17 connection strings (ephemeral random password) ---
$ts = Get-Date -Format "yyyyMMdd_HHmmss"
$randSuffix = [guid]::NewGuid().ToString("N").Substring(0, 8)
$ContainerName = "${ContainerNamePrefix}_${ts}_${randSuffix}"

$localUser = "postgres"
$localPass = [guid]::NewGuid().ToString("N")
$rehearsalDb = "sentinel_pg17_rehearsal"
$baselineDb = "sentinel_baseline_ref"
$allowedDbs = @($rehearsalDb, $baselineDb)

$localAdminUrl = "postgresql://${localUser}:${localPass}@127.0.0.1:${LocalPgPort}/postgres"
$rehearsalUrl  = "postgresql://${localUser}:${localPass}@127.0.0.1:${LocalPgPort}/${rehearsalDb}"
$baselineUrl   = "postgresql://${localUser}:${localPass}@127.0.0.1:${LocalPgPort}/${baselineDb}"

Assert-DisposableLocalRehearsalUrl -Url $rehearsalUrl -ExpectedPort $LocalPgPort -AllowedDbNames $allowedDbs
Assert-DisposableLocalRehearsalUrl -Url $baselineUrl  -ExpectedPort $LocalPgPort -AllowedDbNames $allowedDbs

# --- 4. Prepare ACL-restricted temp workspace & backup output directory ---
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$encDump = Join-Path $OutDir "supabase_rehearsal_$ts.dump.enc"
$shaFile = "$encDump.sha256"

$tempDir = Join-Path $env:TEMP ("sentinel_pg17_rehearsal_" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tempDir | Out-Null
$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
& icacls $tempDir /inheritance:r /grant:r "${currentUser}:(OI)(CI)F" | Out-Null

$rawDump        = Join-Path $tempDir "raw.dump"
$decryptedDump  = Join-Path $tempDir "decrypted.dump"
$renderedSql    = Join-Path $tempDir "rendered_public.sql"
$preSnapshot    = Join-Path $tempDir "pre_snapshot.json"
$sourceMetaFile = Join-Path $tempDir "source_meta.json"

$origDatabaseUrl = $env:DATABASE_URL
$origPgEnv = @{}
foreach ($pgVar in @("PGHOST", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD", "PGSSLMODE")) {
  $origPgEnv[$pgVar] = [Environment]::GetEnvironmentVariable($pgVar, "Process")
}
$backupAccepted = $false
$createdContainerId = $null

function Clear-SupabasePgEnv {
  foreach ($pgVar in @("PGHOST", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD", "PGSSLMODE")) {
    Remove-Item "Env:$pgVar" -ErrorAction SilentlyContinue
  }
}

try {
  Write-Host "Source session pooler (redacted): $(Get-RedactedDbUrl $sourceUrl) (role-switch -> $BackupRole, TLS=require)"
  Write-Host "Scope: public schema only (--schema=public; NOT a complete Supabase cluster backup)"
  Write-Host "Target (disposable local PG17): 127.0.0.1:${LocalPgPort}/${rehearsalDb} (container=$ContainerName)"

  # Set process-scoped libpq env vars so credentials are never passed on CLI args or logged
  $env:PGHOST     = $sourceHost
  $env:PGPORT     = [string]$sourcePort
  $env:PGDATABASE = $sourceDb
  $env:PGUSER     = $sourceAdminUser
  $env:PGPASSWORD = $adminPlainPass
  $env:PGSSLMODE  = "require"
  $adminPlainPass = $null

  # --- 5. Read-only inspection of source Supabase role-switch, privileges, extensions & cross-schema deps ---
  $env:SENTINEL_BACKUP_ROLE = $BackupRole
  $env:SENTINEL_SOURCE_META = $sourceMetaFile
  Invoke-Checked -Description "Preflight source Supabase SET ROLE '$BackupRole', privileges, zero-write check, extensions & cross-schema deps (read-only)" -Action {
    @'
import json, os, sys, psycopg2
from psycopg2 import sql

backup_role = os.environ["SENTINEL_BACKUP_ROLE"]

conn = psycopg2.connect(
    host=os.environ["PGHOST"],
    port=int(os.environ["PGPORT"]),
    dbname=os.environ["PGDATABASE"],
    user=os.environ["PGUSER"],
    password=os.environ["PGPASSWORD"],
    sslmode="require",
)
conn.set_session(readonly=True, autocommit=True)
try:
    cur = conn.cursor()

    cur.execute("SELECT current_user, session_user;")
    init_user, sess_user = cur.fetchone()
    print(f"Connected as admin session_user='{sess_user}' (initial current_user='{init_user}').")

    # 5a. Verify role switch via SET ROLE
    cur.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(backup_role)))
    cur.execute("SELECT current_user, session_user;")
    switched_user, post_sess_user = cur.fetchone()
    if switched_user != backup_role:
        print(f"ERROR: SET ROLE '{backup_role}' resulted in current_user='{switched_user}'.", file=sys.stderr)
        sys.exit(2)
    print(f"OK: SET ROLE '{backup_role}' succeeded (session_user='{post_sess_user}', current_user='{switched_user}').")

    # 5b. Full role attribute audit (never assume read-only from role name)
    cur.execute("""
        SELECT rolcanlogin, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolreplication, rolinherit
        FROM pg_roles
        WHERE rolname = current_user;
    """)
    rol_row = cur.fetchone()
    if not rol_row:
        print(f"ERROR: Role '{backup_role}' not found in pg_roles.", file=sys.stderr)
        sys.exit(2)
    rol_canlogin, rol_super, rol_bypassrls, rol_createdb, rol_createrole, rol_repl, rol_inherit = [bool(x) for x in rol_row]
    print(
        f"Role attributes for '{backup_role}': LOGIN={rol_canlogin}, SUPERUSER={rol_super}, "
        f"BYPASSRLS={rol_bypassrls}, CREATEDB={rol_createdb}, CREATEROLE={rol_createrole}, "
        f"REPLICATION={rol_repl}, INHERIT={rol_inherit}"
    )
    if rol_super or rol_createdb or rol_createrole or rol_repl:
        print(
            f"VERIFIED UNSAFE: Backup role '{backup_role}' has dangerous cluster attributes "
            f"(SUPERUSER={rol_super}, CREATEDB={rol_createdb}, CREATEROLE={rol_createrole}, REPLICATION={rol_repl}).",
            file=sys.stderr,
        )
        sys.exit(2)
    print(f"VERIFIED SAFE: Role '{backup_role}' has no SUPERUSER/CREATEDB/CREATEROLE/REPLICATION attributes.")

    cur.execute("SELECT has_schema_privilege(current_user, 'public', 'CREATE');")
    if cur.fetchone()[0]:
        print(f"VERIFIED UNSAFE: Backup role '{backup_role}' has CREATE privilege on schema 'public'.", file=sys.stderr)
        sys.exit(2)

    for write_priv in ("INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"):
        cur.execute("""
            SELECT c.relname
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
              AND has_table_privilege(current_user, c.oid, %s);
        """, (write_priv,))
        writable = [r[0] for r in cur.fetchall()]
        if writable:
            print(
                f"VERIFIED UNSAFE: Backup role '{backup_role}' has unexpected {write_priv} privilege on public tables: {writable}",
                file=sys.stderr,
            )
            sys.exit(2)
    print(f"VERIFIED SAFE: '{backup_role}' has zero INSERT/UPDATE/DELETE/TRUNCATE/REFERENCES/TRIGGER/CREATE privileges on public.")

    # 5c. Schema USAGE/CREATE coverage across public, auth, storage, vault, extensions
    cur.execute("SELECT has_schema_privilege(current_user, 'public', 'USAGE');")
    if not cur.fetchone()[0]:
        print("VERIFIED UNSAFE: Backup role lacks USAGE privilege on schema 'public'.", file=sys.stderr)
        sys.exit(2)

    for extra_schema in ("auth", "storage", "vault", "extensions"):
        cur.execute("SELECT 1 FROM pg_namespace WHERE nspname = %s;", (extra_schema,))
        if not cur.fetchone():
            print(f"NOT VERIFIED: Schema '{extra_schema}' does not exist in this cluster.")
            continue
        cur.execute("SELECT has_schema_privilege(current_user, %s, 'USAGE'), has_schema_privilege(current_user, %s, 'CREATE');", (extra_schema, extra_schema))
        u_priv, c_priv = cur.fetchone()
        if c_priv:
            print(f"VERIFIED UNSAFE: Backup role has CREATE on schema '{extra_schema}'.", file=sys.stderr)
            sys.exit(2)
        if extra_schema in ("auth", "storage", "vault") and u_priv:
            print(f"VERIFIED UNSAFE: Backup role has unexpected USAGE on sensitive schema '{extra_schema}'.", file=sys.stderr)
            sys.exit(2)
        print(f"VERIFIED SAFE: Schema '{extra_schema}' USAGE={bool(u_priv)}, CREATE={bool(c_priv)}.")

    # 5d. SELECT privilege on all public tables and views
    cur.execute("""
        SELECT c.relname
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
        ORDER BY c.relname;
    """)
    pub_tables = [r[0] for r in cur.fetchall()]

    cur.execute("""
        SELECT c.relname, c.relkind
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v')
          AND NOT has_table_privilege(current_user, c.oid, 'SELECT');
    """)
    missing_sel = cur.fetchall()
    if missing_sel:
        print(f"VERIFIED UNSAFE: Backup role lacks SELECT on public tables/views: {missing_sel}", file=sys.stderr)
        sys.exit(2)

    # 5e. Sequence privileges: SELECT required for pg_dump; USAGE and UPDATE forbidden
    cur.execute("""
        SELECT c.relname
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind = 'S'
          AND NOT has_sequence_privilege(current_user, c.oid, 'SELECT');
    """)
    missing_seq = [r[0] for r in cur.fetchall()]
    if missing_seq:
        print(f"VERIFIED UNSAFE: Backup role lacks SELECT on public sequences: {missing_seq}", file=sys.stderr)
        sys.exit(2)

    for forbidden_seq_priv in ("USAGE", "UPDATE"):
        cur.execute("""
            SELECT c.relname
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public' AND c.relkind = 'S'
              AND has_sequence_privilege(current_user, c.oid, %s);
        """, (forbidden_seq_priv,))
        seq_privs = [r[0] for r in cur.fetchall()]
        if seq_privs:
            print(
                f"VERIFIED UNSAFE: Backup role has unexpected {forbidden_seq_priv} privilege on public sequences: {seq_privs}",
                file=sys.stderr,
            )
            sys.exit(2)
    print(f"VERIFIED SAFE: '{backup_role}' has SELECT-only privileges on public sequences (USAGE=false, UPDATE=false).")

    # 5e2. SECURITY DEFINER helper EXECUTE check (15 Phase 3 helpers)
    helper_names = (
        "auth_lookup_user_for_login",
        "auth_count_login_failures",
        "auth_record_login_attempt",
        "auth_register_user",
        "auth_issue_recovery_token",
        "auth_consume_recovery_token",
        "auth_validate_session",
        "auth_get_user_orgs",
        "org_lookup_invite_by_hash",
        "sensor_lookup_by_api_key",
        "sensor_lookup_by_enrollment_token",
        "worker_claim_outbox_jobs",
        "cache_upsert_threat_intel",
        "vuln_upsert_source_metadata",
        "vuln_upsert_record",
    )
    for fn in helper_names:
        cur.execute("""
            SELECT p.oid::regprocedure::text
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'public' AND p.proname = %s;
        """, (fn,))
        sigs = [r[0] for r in cur.fetchall()]
        if not sigs:
            print(f"NOT VERIFIED: Helper function 'public.{fn}' not present in this database.")
            continue
        for sig in sigs:
            cur.execute("SELECT has_function_privilege(current_user, %s, 'EXECUTE');", (sig,))
            if cur.fetchone()[0]:
                print(f"VERIFIED UNSAFE: Backup role can EXECUTE SECURITY DEFINER function '{sig}'.", file=sys.stderr)
                sys.exit(2)
    print(f"VERIFIED SAFE: Backup role cannot EXECUTE any present Phase 3 SECURITY DEFINER helpers.")

    # 5e3. Role membership & privilege-escalation check
    cur.execute("""
        SELECT r.rolname, m.inherit_option, m.set_option, m.admin_option
        FROM pg_auth_members m
        JOIN pg_roles r ON r.oid = m.roleid
        JOIN pg_roles u ON u.oid = m.member
        WHERE u.rolname = current_user;
    """)
    memberships = cur.fetchall()
    if memberships:
        privileged_targets = {"postgres", "supabase_admin", "service_role", "rds_superuser", "sentinel_migrator", "sentinel_app"}
        for target_role, inh_opt, set_opt, adm_opt in memberships:
            if target_role in privileged_targets or set_opt or adm_opt:
                print(
                    f"VERIFIED UNSAFE: Backup role has membership in '{target_role}' "
                    f"(inherit={inh_opt}, set={set_opt}, admin={adm_opt}).",
                    file=sys.stderr,
                )
                sys.exit(2)
    print(f"VERIFIED SAFE: '{backup_role}' holds zero privileged role memberships or SET/ADMIN escalation paths.")

    # 5f. RLS / BYPASSRLS check on public tables (backup completeness vs runtime isolation)
    cur.execute("""
        SELECT c.relname
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND c.relrowsecurity = true;
    """)
    rls_tables = [r[0] for r in cur.fetchall()]
    if rls_tables and not rol_bypassrls:
        print(
            f"VERIFIED UNSAFE: Public tables {rls_tables} have RLS enabled, and '{backup_role}' lacks BYPASSRLS; "
            "pg_dump cannot guarantee complete data capture.",
            file=sys.stderr,
        )
        sys.exit(2)
    if rol_bypassrls:
        print(f"INFO: '{backup_role}' has BYPASSRLS=true for complete pg_dump; must NEVER be used as application runtime identity.")

    # 5g. Installed extensions
    cur.execute("""
        SELECT e.extname, n.nspname AS ext_schema, e.extversion
        FROM pg_extension e
        JOIN pg_namespace n ON n.oid = e.extnamespace
        ORDER BY e.extname;
    """)
    exts = cur.fetchall()
    print("Source installed extensions:")
    for name, schema, ver in exts:
        print(f"  - {name} ({ver}) in schema '{schema}'")

    # 5h. Check FKs from public referencing non-public schemas
    cur.execute("""
        SELECT conrelid::regclass::text, conname, confrelid::regclass::text, n.nspname
        FROM pg_constraint c
        JOIN pg_class r ON r.oid = c.confrelid
        JOIN pg_namespace n ON n.oid = r.relnamespace
        WHERE c.contype = 'f'
          AND c.connamespace = 'public'::regnamespace
          AND n.nspname <> 'public';
    """)
    cross_fks = cur.fetchall()
    if cross_fks:
        for tbl, cname, ref, nsp in cross_fks:
            print(f"ERROR: public FK '{tbl}.{cname}' references excluded schema '{nsp}' ({ref})", file=sys.stderr)
        sys.exit(2)

    # 5i. Check public objects depending on excluded Supabase-managed schemas
    excluded_schemas = ('auth', 'storage', 'realtime', 'vault', 'pgsodium', 'supabase_functions', 'graphql')
    cur.execute("""
        SELECT DISTINCT n_dep.nspname AS dep_schema, c.relname AS obj_name, c.relkind
        FROM pg_depend d
        JOIN pg_class c ON c.oid = d.objid
        JOIN pg_class c_ref ON c_ref.oid = d.refobjid
        JOIN pg_namespace n_ref ON n_ref.oid = c_ref.relnamespace
        JOIN pg_namespace n_dep ON n_dep.oid = c.relnamespace
        WHERE n_dep.nspname = 'public'
          AND n_ref.nspname = ANY(%s);
    """, (list(excluded_schemas),))
    deps = cur.fetchall()
    if deps:
        for d_schema, obj, kind in deps:
            print(f"ERROR: public object '{obj}' (kind={kind}) depends on excluded Supabase schema", file=sys.stderr)
        sys.exit(3)

    with open(os.environ["SENTINEL_SOURCE_META"], "w", encoding="utf-8") as fh:
        json.dump({"public_table_count": len(pub_tables), "backup_role": switched_user}, fh)

    print(
        f"OK: Role-switched read-only preflight passed for '{switched_user}' "
        f"(public_tables={len(pub_tables)}, rls_tables={len(rls_tables)}, bypassrls={rol_bypassrls}, canlogin={rol_canlogin})."
    )
finally:
    conn.close()
'@ | & $venvPython -
  }
  Remove-Item Env:SENTINEL_BACKUP_ROLE -ErrorAction SilentlyContinue
  Remove-Item Env:SENTINEL_SOURCE_META -ErrorAction SilentlyContinue

  # --- 6. Role-switched pg_dump (--role=sentinel_backup_ro -Fc --schema=public) & Fernet encryption ---
  Invoke-Checked -Description "Run role-switched pg_dump (--role=$BackupRole -Fc --schema=public --no-owner --no-acl)" -Action {
    & pg_dump --role="$BackupRole" -Fc --schema=public --no-owner --no-acl -f "$rawDump"
  }
  Clear-SupabasePgEnv
  if (-not (Test-Path $rawDump) -or (Get-Item $rawDump).Length -eq 0) {
    throw "ABORT: pg_dump produced an empty or missing archive."
  }

  $env:SENTINEL_RAW_DUMP = $rawDump
  $env:SENTINEL_ENC_DUMP = $encDump
  $env:SENTINEL_SHA_FILE = $shaFile
  Invoke-Checked -Description "Encrypt backup with Fernet and write SHA-256 checksum" -Action {
    @'
import hashlib, os, pathlib
from cryptography.fernet import Fernet

f = Fernet(os.environ["BACKUP_FERNET_KEY"].strip().encode("utf-8"))
raw = pathlib.Path(os.environ["SENTINEL_RAW_DUMP"])
enc = pathlib.Path(os.environ["SENTINEL_ENC_DUMP"])
sha_path = pathlib.Path(os.environ["SENTINEL_SHA_FILE"])

ciphertext = f.encrypt(raw.read_bytes())
enc.write_bytes(ciphertext)
raw.unlink()

digest = hashlib.sha256(ciphertext).hexdigest()
sha_path.write_text(f"{digest}  {enc.name}\n", encoding="utf-8")
'@ | & $venvPython -
  }
  $backupAccepted = $true

  # --- 7. Verify checksum, decrypt, and validate archive TOC ---
  $env:SENTINEL_DEC_DUMP = $decryptedDump
  Invoke-Checked -Description "Verify SHA-256 checksum and decrypt backup" -Action {
    @'
import hashlib, os, pathlib
from cryptography.fernet import Fernet, InvalidToken

enc = pathlib.Path(os.environ["SENTINEL_ENC_DUMP"])
sha_path = pathlib.Path(os.environ["SENTINEL_SHA_FILE"])
out = pathlib.Path(os.environ["SENTINEL_DEC_DUMP"])
f = Fernet(os.environ["BACKUP_FERNET_KEY"].strip().encode("utf-8"))

expected = sha_path.read_text(encoding="utf-8").strip().split()[0].lower()
ciphertext = enc.read_bytes()
actual = hashlib.sha256(ciphertext).hexdigest().lower()
if expected != actual:
    raise SystemExit("CHECKSUM MISMATCH: Encrypted backup failed SHA-256 verification.")

try:
    out.write_bytes(f.decrypt(ciphertext))
except InvalidToken:
    raise SystemExit("DECRYPTION FAILED: Invalid BACKUP_FERNET_KEY or corrupted archive.")
'@ | & $venvPython -
  }

  Invoke-Checked -Description "Validate decrypted archive with pg_restore --list" -Action {
    $toc = & pg_restore --list "$decryptedDump"
    if ($LASTEXITCODE -ne 0) { return }
    $entries = ($toc | Where-Object { $_ -and -not $_.ToString().TrimStart().StartsWith(";") }).Count
    if ($entries -le 0) { throw "pg_restore --list reported 0 archive entries." }
    Write-Host "  Archive TOC entries: $entries"
  }

  # Render SQL to scan for excluded schema/extension references before restore
  Invoke-Checked -Description "Render decrypted archive SQL for Supabase schema/extension scan" -Action {
    & pg_restore --no-owner --no-acl -f "$renderedSql" "$decryptedDump"
  }
  $env:SENTINEL_RENDERED_SQL = $renderedSql
  Invoke-Checked -Description "Scan dumped public SQL for excluded Supabase-managed schema/extension references" -Action {
    @'
import os, pathlib, re, sys

sql = pathlib.Path(os.environ["SENTINEL_RENDERED_SQL"]).read_text(encoding="utf-8", errors="replace")
patterns = [
    r"\bauth\.[A-Za-z_][A-Za-z0-9_]*",
    r"\bstorage\.[A-Za-z_][A-Za-z0-9_]*",
    r"\brealtime\.[A-Za-z_][A-Za-z0-9_]*",
    r"\bvault\.[A-Za-z_][A-Za-z0-9_]*",
    r"\bpgsodium\.[A-Za-z_][A-Za-z0-9_]*",
    r"\bsupabase_functions\.[A-Za-z_][A-Za-z0-9_]*",
    r"\bextensions\.[A-Za-z_][A-Za-z0-9_]*",
]
hits = []
for pat in patterns:
    for m in re.findall(pat, sql):
        hits.append(m)
if hits:
    print("ERROR: Found references to excluded Supabase-managed schemas in dump:", sorted(set(hits)), file=sys.stderr)
    sys.exit(2)
print("OK: No excluded Supabase-managed schema references found in dumped SQL.")
'@ | & $venvPython -
  }

  # --- 8. Start uniquely named disposable local PostgreSQL 17 container ---
  Write-Host "==> Start disposable local PostgreSQL 17 container ($ContainerName on 127.0.0.1:$LocalPgPort)"
  $cidOut = & docker run -d --name $ContainerName -e "POSTGRES_PASSWORD=$localPass" -p "127.0.0.1:${LocalPgPort}:5432" $LocalPgImage
  if ($LASTEXITCODE -ne 0 -or -not $cidOut) {
    throw "ABORT: Failed to start disposable local PostgreSQL 17 container (exit code $LASTEXITCODE)."
  }
  $cid = ($cidOut | Select-Object -Last 1).ToString().Trim()
  if ($cid -notmatch "^[0-9a-f]{12,64}$") {
    throw "ABORT: Unexpected Docker container ID returned: '$cid'."
  }
  $createdContainerId = $cid

  Write-Host "==> Waiting for local PostgreSQL 17 to accept connections..."
  $ready = $false
  for ($i = 0; $i -lt 30; $i++) {
    & pg_isready -h 127.0.0.1 -p $LocalPgPort -U $localUser 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) { $ready = $true; break }
    Start-Sleep -Seconds 1
  }
  if (-not $ready) { throw "ABORT: Local PostgreSQL 17 container did not become ready in 30s." }

  $pgVer = (& psql "$localAdminUrl" -Atc "SHOW server_version;").Trim()
  Write-Host "  Local PG version: $pgVer"
  if ($pgVer -notmatch "^17\.") {
    throw "ABORT: Expected PostgreSQL 17.x container, got '$pgVer'."
  }

  Invoke-Checked -Description "Create disposable rehearsal database ($rehearsalDb)" -Action {
    & psql "$localAdminUrl" -v "ON_ERROR_STOP=1" -c "CREATE DATABASE $rehearsalDb;" | Out-Null
  }
  Invoke-Checked -Description "Create disposable baseline reference database ($baselineDb)" -Action {
    & psql "$localAdminUrl" -v "ON_ERROR_STOP=1" -c "CREATE DATABASE $baselineDb;" | Out-Null
  }

  # --- 9. Build reference 6b9ee0d25d10 schema in sentinel_baseline_ref ---
  Assert-DisposableLocalRehearsalUrl -Url $baselineUrl -ExpectedPort $LocalPgPort -AllowedDbNames $allowedDbs
  $env:DATABASE_URL = $baselineUrl
  Assert-AlembicLiveTarget -ExpectedDbName $baselineDb -ExpectedPort $LocalPgPort -ExpectedUrl $baselineUrl -ContainerId $createdContainerId -PythonExe $venvPython -RepoRoot $repoRoot
  Invoke-Checked -Description "Run alembic upgrade 6b9ee0d25d10 on sentinel_baseline_ref" -Action {
    Push-Location $repoRoot
    try { & $venvAlembic upgrade 6b9ee0d25d10 } finally { Pop-Location }
  }

  # --- 10. Restore decrypted backup into sentinel_pg17_rehearsal with --no-acl ---
  Invoke-Checked -Description "Restore decrypted backup into sentinel_pg17_rehearsal (--clean --if-exists --no-owner --no-acl --single-transaction)" -Action {
    & pg_restore --clean --if-exists --no-owner --no-acl --single-transaction -d "$rehearsalUrl" "$decryptedDump"
  }

  # --- 11. Verify complete initial schema baseline against 6b9ee0d25d10 ---
  $env:SENTINEL_BASELINE_URL = $baselineUrl
  $env:SENTINEL_REHEARSAL_URL = $rehearsalUrl
  $env:SENTINEL_SOURCE_META = $sourceMetaFile
  Invoke-Checked -Description "Verify restored schema baseline against 6b9ee0d25d10 (tables, columns, types, nullability, defaults, indexes, constraints, FKs)" -Action {
    @'
import collections, json, os, re, sys, psycopg2

def normalize_index_def(idef: str) -> str:
    # Normalize auto-generated index names while preserving uniqueness, table, method, and columns/predicates
    return re.sub(r"^(CREATE\s+(?:UNIQUE\s+)?INDEX\s+)\S+(\s+ON\s+)", r"\1<IDX>\2", idef.strip())

def introspect(url):
    conn = psycopg2.connect(url)
    try:
        cur = conn.cursor()

        cur.execute("""
            SELECT c.relname
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relname <> 'alembic_version'
            ORDER BY c.relname;
        """)
        tables = {r[0] for r in cur.fetchall()}

        cur.execute("""
            SELECT c.relname, a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod),
                   a.attnotnull, pg_get_expr(ad.adbin, ad.adrelid) AS col_default
            FROM pg_attribute a
            JOIN pg_class c ON c.oid = a.attrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            LEFT JOIN pg_attrdef ad ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum
            WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relname <> 'alembic_version'
              AND a.attnum > 0 AND NOT a.attisdropped
            ORDER BY c.relname, a.attnum;
        """)
        columns = {(t, col): (typ, nn, col_def) for t, col, typ, nn, col_def in cur.fetchall()}

        cur.execute("""
            SELECT t.relname, i.indisunique, i.indisprimary, pg_get_indexdef(idx.oid)
            FROM pg_index i
            JOIN pg_class idx ON idx.oid = i.indexrelid
            JOIN pg_class t ON t.oid = i.indrelid
            JOIN pg_namespace n ON n.oid = t.relnamespace
            WHERE n.nspname = 'public' AND t.relname <> 'alembic_version'
            ORDER BY t.relname, idx.relname;
        """)
        indexes = collections.Counter(
            (t, uniq, pk, normalize_index_def(idef))
            for t, uniq, pk, idef in cur.fetchall()
        )

        cur.execute("""
            SELECT t.relname, con.contype, pg_get_constraintdef(con.oid, true)
            FROM pg_constraint con
            JOIN pg_class t ON t.oid = con.conrelid
            JOIN pg_namespace n ON n.oid = t.relnamespace
            WHERE n.nspname = 'public' AND t.relname <> 'alembic_version'
              AND con.contype IN ('p', 'u', 'c', 'f')
            ORDER BY t.relname, con.contype, con.conname;
        """)
        constraints = collections.Counter(
            (t, ctype, cdef.strip())
            for t, ctype, cdef in cur.fetchall()
        )
        return tables, columns, indexes, constraints
    finally:
        conn.close()

b_tbl, b_col, b_idx, b_con = introspect(os.environ["SENTINEL_BASELINE_URL"])
r_tbl, r_col, r_idx, r_con = introspect(os.environ["SENTINEL_REHEARSAL_URL"])

APPROVED_LEGACY_EXTRA_COLUMNS = {
    ("users", "must_change_password"): ("boolean", True),
}

errors = []
missing_tbl = sorted(b_tbl - r_tbl)
extra_tbl = sorted(r_tbl - b_tbl)
if missing_tbl:
    errors.append(f"Missing Tables vs 6b9ee0d25d10: {missing_tbl}")
if extra_tbl:
    errors.append(f"Unexpected extra Tables vs 6b9ee0d25d10: {extra_tbl}")

b_col_keys = set(b_col.keys())
r_col_keys = set(r_col.keys())
missing_cols = sorted(b_col_keys - r_col_keys)
extra_cols = set(r_col_keys - b_col_keys)

for legacy_key, (req_type, req_nn) in APPROVED_LEGACY_EXTRA_COLUMNS.items():
    if legacy_key in extra_cols:
        actual_type, actual_nn, actual_def = r_col[legacy_key]
        if actual_type != req_type or actual_nn != req_nn:
            errors.append(
                f"Approved legacy column {legacy_key} has invalid definition: "
                f"expected (type={req_type}, notnull={req_nn}), got (type={actual_type}, notnull={actual_nn}, default={actual_def})"
            )
        else:
            conn_chk = psycopg2.connect(os.environ["SENTINEL_REHEARSAL_URL"])
            try:
                cur_chk = conn_chk.cursor()
                cur_chk.execute(f"SELECT COUNT(*) FROM public.{legacy_key[0]} WHERE {legacy_key[1]} IS NULL;")
                null_cnt = cur_chk.fetchone()[0]
                if null_cnt != 0:
                    errors.append(f"Approved legacy column {legacy_key} contains {null_cnt} NULL row(s)!")
                else:
                    print(
                        f"[APPROVED LEGACY DEVIATION] public.{legacy_key[0]}.{legacy_key[1]} "
                        f"(type={actual_type}, notnull={actual_nn}, default={actual_def}) "
                        "present in pre-migration baseline; will be reconciled by Phase 1 migration b1f4c8e2a901."
                    )
            finally:
                conn_chk.close()
        extra_cols.remove(legacy_key)

if missing_cols:
    errors.append(f"Missing Columns vs 6b9ee0d25d10: {missing_cols}")
if extra_cols:
    errors.append(f"Unexpected extra Columns vs 6b9ee0d25d10: {sorted(extra_cols)}")

for k in sorted(set(b_col.keys()) & set(r_col.keys())):
    if b_col[k] != r_col[k]:
        errors.append(f"Column mismatch on {k} (type, notnull, default): expected {b_col[k]}, got {r_col[k]}")

for label, base_c, rest_c in [("Indexes", b_idx, r_idx), ("Constraints/FKs", b_con, r_con)]:
    missing_items = list((base_c - rest_c).elements())
    extra_items = list((rest_c - base_c).elements())
    if missing_items:
        errors.append(f"Missing {label} vs 6b9ee0d25d10: {missing_items}")
    if extra_items:
        errors.append(f"Unexpected extra {label} vs 6b9ee0d25d10: {extra_items}")

if errors:
    for e in errors:
        print("BASELINE MISMATCH:", e, file=sys.stderr)
    sys.exit(2)

with open(os.environ["SENTINEL_SOURCE_META"], "r", encoding="utf-8") as fh:
    source_meta = json.load(fh)
expected_src_tables = int(source_meta["public_table_count"])
if len(r_tbl) != expected_src_tables:
    print(
        f"BASELINE MISMATCH: Restored table count ({len(r_tbl)}) does not match source public table count ({expected_src_tables}).",
        file=sys.stderr,
    )
    sys.exit(2)

print(
    f"OK: Initial schema baseline matches 6b9ee0d25d10 and source public table count ({len(r_tbl)}) "
    f"({len(b_tbl)} tables, {len(b_col)} columns, {sum(b_idx.values())} indexes, {sum(b_con.values())} constraints/FKs)."
)
'@ | & $venvPython -
  }
  Remove-Item Env:SENTINEL_SOURCE_META -ErrorAction SilentlyContinue

  # --- 12. Capture pre-migration exact row counts and streamed PK digests ---
  $env:SENTINEL_PRE_SNAPSHOT = $preSnapshot
  Invoke-Checked -Description "Capture pre-migration row counts and PK digests for all original tables" -Action {
    @'
import hashlib, json, os, sys, psycopg2
from psycopg2 import sql

CRITICAL_TABLES = [
    "organizations",
    "users",
    "sensors",
    "sensor_heartbeats",
    "ip_observations",
    "assets",
    "network_devices",
    "security_events",
    "incidents",
]

conn = psycopg2.connect(os.environ["SENTINEL_REHEARSAL_URL"])
conn.set_session(readonly=True, autocommit=False)
try:
    cur = conn.cursor()
    try:
        cur.execute("""
            SELECT c.relname
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relname <> 'alembic_version'
            ORDER BY c.relname;
        """)
        tables = [r[0] for r in cur.fetchall()]

        missing_critical = [t for t in CRITICAL_TABLES if t not in tables]
        if missing_critical:
            print("ERROR: Missing critical tables pre-migration:", missing_critical, file=sys.stderr)
            sys.exit(2)

        snapshot = {}
        for t in tables:
            cur.execute(sql.SQL("SELECT COUNT(*) FROM public.{}").format(sql.Identifier(t)))
            row_count = cur.fetchone()[0]

            cur.execute("""
                SELECT a.attname
                FROM pg_index i
                JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
                WHERE i.indrelid = %s::regclass AND i.indisprimary
                ORDER BY array_position(i.indkey, a.attnum);
            """, (f"public.{t}",))
            pk_cols = [r[0] for r in cur.fetchall()]

            pk_hash = None
            pk_mode = "PK_STREAM_SHA256" if pk_cols else "NO_PRIMARY_KEY_COUNT_ONLY"
            if pk_cols:
                h = hashlib.sha256()
                order_expr = sql.SQL(", ").join(sql.SQL("{} ASC NULLS LAST").format(sql.Identifier(c)) for c in pk_cols)
                select_expr = sql.SQL(", ").join(sql.Identifier(c) for c in pk_cols)
                cur2 = conn.cursor(name=f"pk_pre_{t}")
                cur2.itersize = 5000
                try:
                    cur2.execute(sql.SQL("SELECT {} FROM public.{} ORDER BY {}").format(select_expr, sql.Identifier(t), order_expr))
                    for row in cur2:
                        encoded = [[type(v).__name__, str(v) if v is not None else None] for v in row]
                        h.update(json.dumps(encoded, separators=(",", ":")).encode("utf-8") + b"\n")
                finally:
                    cur2.close()
                pk_hash = h.hexdigest()
            else:
                print(f"  [NO-PK TABLE PRE] {t}: rows={row_count} (count-only verification)")

            snapshot[t] = {"count": row_count, "pk_cols": pk_cols, "pk_mode": pk_mode, "pk_sha256": pk_hash}

        # Pre-migration conflict checks for known migration interactions
        cur.execute("""
            SELECT 1 FROM information_schema.columns
            WHERE table_schema = 'public' AND table_name = 'sensors' AND column_name = 'pending_commands';
        """)
        if cur.fetchone():
            cur.execute("SELECT COUNT(*) FROM public.sensors WHERE pending_commands IS NOT NULL;")
            non_null_cmds = cur.fetchone()[0]
            if non_null_cmds > 0:
                print(
                    f"ERROR: sensors.pending_commands has {non_null_cmds} non-null row(s) that would be dropped by c8e3f9a1b204.",
                    file=sys.stderr,
                )
                sys.exit(2)
            print("  [CONFLICT CHECK] sensors.pending_commands: 0 non-null rows (safe to drop in c8e3f9a1b204).")

        cur.execute("""
            SELECT organization_id, rule_code, COUNT(*)
            FROM public.detection_rules
            GROUP BY organization_id, rule_code
            HAVING COUNT(*) > 1;
        """)
        dup_rules = cur.fetchall()
        if dup_rules:
            print(f"ERROR: detection_rules has duplicate (organization_id, rule_code) groups: {dup_rules}", file=sys.stderr)
            sys.exit(2)
        print("  [CONFLICT CHECK] detection_rules: 0 duplicate (organization_id, rule_code) groups.")

        # Capture exact per-user must_change_password boolean digest if column exists pre-migration
        cur.execute("""
            SELECT 1 FROM information_schema.columns
            WHERE table_schema = 'public' AND table_name = 'users' AND column_name = 'must_change_password';
        """)
        mcp_sha = None
        if cur.fetchone():
            h_mcp = hashlib.sha256()
            cur_mcp = conn.cursor(name="mcp_pre_scan")
            cur_mcp.itersize = 5000
            try:
                cur_mcp.execute("SELECT id, must_change_password FROM public.users ORDER BY id ASC;")
                for uid, mcp_val in cur_mcp:
                    h_mcp.update(json.dumps([str(uid), bool(mcp_val)]).encode("utf-8") + b"\n")
            finally:
                cur_mcp.close()
            mcp_sha = h_mcp.hexdigest()
        snapshot["__meta__"] = {"users_must_change_password_sha256": mcp_sha}
    finally:
        cur.close()

    with open(os.environ["SENTINEL_PRE_SNAPSHOT"], "w", encoding="utf-8") as fh:
        json.dump(snapshot, fh, indent=2)

    print(f"Captured pre-migration snapshot for {len(tables)} tables.")
    for ct in CRITICAL_TABLES:
        print(f"  [CRITICAL PRE] {ct}: rows={snapshot[ct]['count']}, pk_cols={snapshot[ct]['pk_cols']}")
finally:
    try:
        conn.rollback()
    finally:
        conn.close()
'@ | & $venvPython -
  }

  # --- 13. Stamp 6b9ee0d25d10 (never upgrade 6b9ee0d25d10 against restored snapshot) and run sequential checkpoints ---
  Assert-DisposableLocalRehearsalUrl -Url $rehearsalUrl -ExpectedPort $LocalPgPort -AllowedDbNames $allowedDbs
  $env:DATABASE_URL = $rehearsalUrl

  $hasAlembic = (& psql "$rehearsalUrl" -Atc "SELECT to_regclass('public.alembic_version') IS NOT NULL;").Trim()
  if ($hasAlembic -ne "t") {
    Assert-AlembicLiveTarget -ExpectedDbName $rehearsalDb -ExpectedPort $LocalPgPort -ExpectedUrl $rehearsalUrl -ContainerId $createdContainerId -PythonExe $venvPython -RepoRoot $repoRoot
    Invoke-Checked -Description "Stamp initial baseline 6b9ee0d25d10 on $rehearsalDb" -Action {
      Push-Location $repoRoot
      try { & $venvAlembic stamp 6b9ee0d25d10 } finally { Pop-Location }
    }
  }

  function Assert-AlembicRevision {
    param([Parameter(Mandatory = $true)][string]$ExpectedRevision)
    $rev = (& psql "$rehearsalUrl" -Atc "SELECT version_num FROM public.alembic_version LIMIT 1;").Trim()
    if ($LASTEXITCODE -ne 0 -or $rev -ne $ExpectedRevision) {
      throw "ABORT: Expected Alembic revision '$ExpectedRevision' on '$rehearsalDb', got '$rev'."
    }
    Write-Host "  [CHECKPOINT REV] Verified Alembic revision = $rev on $rehearsalDb"
  }

  $checkpoints = @(
    @{
      FromRev = "6b9ee0d25d10"
      ToRev   = "c2a7d9e4f112"
      VerifySql = @'
DO $$
DECLARE
  missing_tbl int;
BEGIN
  SELECT count(*) INTO missing_tbl
  FROM (VALUES ('mfa_attempts'),('organization_invites'),('password_reset_tokens'),('login_attempts'),('encrypted_secrets')) AS t(name)
  WHERE to_regclass('public.' || t.name) IS NULL;
  IF missing_tbl > 0 THEN
    RAISE EXCEPTION 'Checkpoint c2a7d9e4f112 missing % expected table(s)', missing_tbl;
  END IF;
END $$;
'@
    },
    @{
      FromRev = "c2a7d9e4f112"
      ToRev   = "a1b2c3d4e5f6"
      VerifySql = @'
DO $$
DECLARE
  missing_tbl int;
  has_pending int;
  has_cov int;
BEGIN
  SELECT count(*) INTO missing_tbl
  FROM (VALUES ('host_posture_snapshots'),('vulnerability_findings'),('vulnerability_scan_runs')) AS t(name)
  WHERE to_regclass('public.' || t.name) IS NULL;
  IF missing_tbl > 0 THEN
    RAISE EXCEPTION 'Checkpoint a1b2c3d4e5f6 missing % expected table(s)', missing_tbl;
  END IF;
  SELECT count(*) INTO has_pending FROM information_schema.columns
  WHERE table_schema='public' AND table_name='sensors' AND column_name='pending_commands';
  IF has_pending > 0 THEN
    RAISE EXCEPTION 'Checkpoint a1b2c3d4e5f6 expected sensors.pending_commands to be dropped';
  END IF;
  SELECT count(*) INTO has_cov FROM information_schema.columns
  WHERE table_schema='public' AND table_name='vulnerability_scan_runs' AND column_name='coverage_json';
  IF has_cov = 0 THEN
    RAISE EXCEPTION 'Checkpoint a1b2c3d4e5f6 missing vulnerability_scan_runs.coverage_json';
  END IF;
END $$;
'@
    },
    @{
      FromRev = "a1b2c3d4e5f6"
      ToRev   = "a2b3c4d5e6f8"
      VerifySql = @'
DO $$
DECLARE
  missing_tbl int;
  tbl_count int;
  has_fts int;
  has_conn_status int;
BEGIN
  SELECT count(*) INTO missing_tbl
  FROM (VALUES ('outbox_jobs'),('alert_transition_history'),('incident_evidence'),('threat_intel_feed_runs')) AS t(name)
  WHERE to_regclass('public.' || t.name) IS NULL;
  IF missing_tbl > 0 THEN
    RAISE EXCEPTION 'Checkpoint a2b3c4d5e6f8 missing % expected table(s)', missing_tbl;
  END IF;
  SELECT count(*) INTO has_fts FROM pg_indexes
  WHERE schemaname='public' AND tablename='security_events' AND indexname='idx_security_events_pg_fts';
  IF has_fts = 0 THEN
    RAISE EXCEPTION 'Checkpoint a2b3c4d5e6f8 missing idx_security_events_pg_fts';
  END IF;
  SELECT count(*) INTO has_conn_status FROM information_schema.columns
  WHERE table_schema='public' AND table_name='aws_accounts' AND column_name='connection_status';
  IF has_conn_status = 0 THEN
    RAISE EXCEPTION 'Checkpoint a2b3c4d5e6f8 missing aws_accounts.connection_status';
  END IF;
  SELECT count(*) INTO tbl_count FROM information_schema.tables
  WHERE table_schema='public' AND table_type='BASE TABLE';
  IF tbl_count <> 64 THEN
    RAISE EXCEPTION 'Checkpoint a2b3c4d5e6f8 expected 64 public tables (including alembic_version), got %', tbl_count;
  END IF;
END $$;
'@
    }
  )

  foreach ($cp in $checkpoints) {
    Assert-AlembicLiveTarget -ExpectedDbName $rehearsalDb -ExpectedPort $LocalPgPort -ExpectedUrl $rehearsalUrl -ContainerId $createdContainerId -PythonExe $venvPython -RepoRoot $repoRoot
    Assert-AlembicRevision -ExpectedRevision $cp.FromRev
    Invoke-Checked -Description "Run alembic upgrade $($cp.ToRev) on $rehearsalDb" -Action {
      Push-Location $repoRoot
      try { & $venvAlembic upgrade $cp.ToRev } finally { Pop-Location }
    }
    Assert-AlembicLiveTarget -ExpectedDbName $rehearsalDb -ExpectedPort $LocalPgPort -ExpectedUrl $rehearsalUrl -ContainerId $createdContainerId -PythonExe $venvPython -RepoRoot $repoRoot
    Assert-AlembicRevision -ExpectedRevision $cp.ToRev
    Invoke-Checked -Description "Verify schema changes for checkpoint $($cp.ToRev)" -Action {
      $cp.VerifySql | & psql "$rehearsalUrl" -v "ON_ERROR_STOP=1" | Out-Null
    }
  }

  # --- 14. Verify post-migration data preservation (counts + streamed PK digests) ---
  Invoke-Checked -Description "Verify post-migration data preservation across all original & critical tables" -Action {
    @'
import hashlib, json, os, sys, psycopg2
from psycopg2 import sql

CRITICAL_TABLES = [
    "organizations",
    "users",
    "sensors",
    "sensor_heartbeats",
    "ip_observations",
    "assets",
    "network_devices",
    "security_events",
    "incidents",
]

with open(os.environ["SENTINEL_PRE_SNAPSHOT"], "r", encoding="utf-8") as fh:
    pre = json.load(fh)

conn = psycopg2.connect(os.environ["SENTINEL_REHEARSAL_URL"])
conn.set_session(readonly=True, autocommit=False)
try:
    cur = conn.cursor()
    errors = []
    try:
        for t, expected in pre.items():
            if t == "__meta__":
                continue
            cur.execute("SELECT to_regclass(%s) IS NOT NULL;", (f"public.{t}",))
            if not cur.fetchone()[0]:
                errors.append(f"Original table '{t}' missing after migration!")
                continue

            cur.execute(sql.SQL("SELECT COUNT(*) FROM public.{}").format(sql.Identifier(t)))
            post_count = cur.fetchone()[0]
            if post_count != expected["count"]:
                errors.append(f"Row count mismatch on '{t}': pre={expected['count']}, post={post_count}")

            pk_cols = expected["pk_cols"]
            if pk_cols:
                h = hashlib.sha256()
                order_expr = sql.SQL(", ").join(sql.SQL("{} ASC NULLS LAST").format(sql.Identifier(c)) for c in pk_cols)
                select_expr = sql.SQL(", ").join(sql.Identifier(c) for c in pk_cols)
                cur2 = conn.cursor(name=f"pk_post_{t}")
                cur2.itersize = 5000
                try:
                    cur2.execute(sql.SQL("SELECT {} FROM public.{} ORDER BY {}").format(select_expr, sql.Identifier(t), order_expr))
                    for row in cur2:
                        encoded = [[type(v).__name__, str(v) if v is not None else None] for v in row]
                        h.update(json.dumps(encoded, separators=(",", ":")).encode("utf-8") + b"\n")
                finally:
                    cur2.close()
                post_hash = h.hexdigest()
                if post_hash != expected["pk_sha256"]:
                    errors.append(f"Primary-key set mismatch on '{t}'!")
            else:
                print(f"  [NO-PK TABLE POST] {t}: rows={post_count}/{expected['count']} (count-only verified)")

            if t in CRITICAL_TABLES:
                print(f"  [CRITICAL POST] {t}: rows={post_count}/{expected['count']}, pk_match={not any(t in e for e in errors)}")
    finally:
        cur.close()

    if errors:
        for e in errors:
            print("DATA PRESERVATION FAILURE:", e, file=sys.stderr)
        sys.exit(2)

    print(f"OK: Data preservation verified for all {len([k for k in pre if k != '__meta__'])} original tables and all {len(CRITICAL_TABLES)} critical tables.")
finally:
    try:
        conn.rollback()
    finally:
        conn.close()
'@ | & $venvPython -
  }

  # --- 15. Verify exact users.must_change_password column definition, value preservation, and default behavior ---
  Invoke-Checked -Description "Verify users.must_change_password is boolean NOT NULL DEFAULT false, preserves values, and defaults new rows to FALSE" -Action {
    @'
import hashlib, json, os, re, sys, uuid, psycopg2

with open(os.environ["SENTINEL_PRE_SNAPSHOT"], "r", encoding="utf-8") as fh:
    pre_meta = json.load(fh).get("__meta__", {})

conn = psycopg2.connect(os.environ["SENTINEL_REHEARSAL_URL"])
conn.set_session(autocommit=False)
try:
    cur = conn.cursor()
    cur.execute("""
        SELECT c.data_type, c.udt_name, c.is_nullable, c.column_default
        FROM information_schema.columns c
        WHERE c.table_schema = 'public'
          AND c.table_name = 'users'
          AND c.column_name = 'must_change_password';
    """)
    row = cur.fetchone()
    if not row:
        print("ERROR: users.must_change_password column does not exist!", file=sys.stderr)
        sys.exit(2)

    data_type, udt_name, is_nullable, col_default = row
    norm_default = re.sub(r"::boolean$", "", (col_default or "").strip().lower())

    if data_type != "boolean" or udt_name != "bool":
        print(f"ERROR: users.must_change_password type mismatch: data_type={data_type}, udt_name={udt_name}", file=sys.stderr)
        sys.exit(2)
    if is_nullable != "NO":
        print(f"ERROR: users.must_change_password nullability mismatch: is_nullable={is_nullable}", file=sys.stderr)
        sys.exit(2)
    if norm_default != "false":
        print(f"ERROR: users.must_change_password default mismatch: column_default={col_default!r}", file=sys.stderr)
        sys.exit(2)

    pre_mcp_sha = pre_meta.get("users_must_change_password_sha256")
    if pre_mcp_sha:
        h_mcp = hashlib.sha256()
        cur_mcp = conn.cursor(name="mcp_post_scan")
        cur_mcp.itersize = 5000
        try:
            cur_mcp.execute("SELECT id, must_change_password FROM public.users ORDER BY id ASC;")
            for uid, mcp_val in cur_mcp:
                h_mcp.update(json.dumps([str(uid), bool(mcp_val)]).encode("utf-8") + b"\n")
        finally:
            cur_mcp.close()
        if h_mcp.hexdigest() != pre_mcp_sha:
            print("ERROR: Existing users.must_change_password boolean values were altered during migration!", file=sys.stderr)
            sys.exit(2)
        print("OK: All existing users.must_change_password boolean values preserved.")

    # Verify newly inserted row receives FALSE when must_change_password is omitted (inside rolled-back txn)
    test_id = str(uuid.uuid4())
    cur.execute("""
        INSERT INTO public.users (id, email, hashed_password, full_name, is_active, is_platform_admin, mfa_enabled, created_at, updated_at)
        VALUES (%s, %s, 'x', 'Rehearsal Default Test', true, false, false, NOW(), NOW())
        RETURNING must_change_password;
    """, (test_id, f"rehearsal_{test_id}@example.invalid"))
    inserted_mcp = cur.fetchone()[0]
    conn.rollback()
    if inserted_mcp is not False:
        print(f"ERROR: Newly inserted user without must_change_password received {inserted_mcp!r}, expected False!", file=sys.stderr)
        sys.exit(2)

    print(f"OK: users.must_change_password verified (type={data_type}, is_nullable={is_nullable}, default={col_default}, insert_default=False).")
finally:
    try:
        conn.rollback()
    finally:
        conn.close()
'@ | & $venvPython -
  }

  Write-Host "`nREHEARSAL SUCCEEDED: All backup, decryption, restore, baseline, migration, data preservation, and column checks passed."
  Write-Host "Encrypted rehearsal backup retained at: $encDump"
} finally {
  $adminPlainPass = $null
  Clear-SupabasePgEnv
  try {
    foreach ($pgVar in $origPgEnv.Keys) {
      if ($null -eq $origPgEnv[$pgVar]) {
        Remove-Item "Env:$pgVar" -ErrorAction SilentlyContinue
      } else {
        [Environment]::SetEnvironmentVariable($pgVar, $origPgEnv[$pgVar], "Process")
      }
    }
  } catch {
    Write-Warning "Cleanup warning restoring PG* environment variables: $_"
  }

  try {
    if ($null -eq $origDatabaseUrl) {
      Remove-Item Env:DATABASE_URL -ErrorAction SilentlyContinue
    } else {
      $env:DATABASE_URL = $origDatabaseUrl
    }
  } catch {
    Write-Warning "Cleanup warning restoring DATABASE_URL: $_"
  }

  foreach ($v in @(
    "SENTINEL_BACKUP_ROLE", "SENTINEL_SOURCE_META", "SENTINEL_RAW_DUMP", "SENTINEL_ENC_DUMP",
    "SENTINEL_SHA_FILE", "SENTINEL_DEC_DUMP", "SENTINEL_RENDERED_SQL",
    "SENTINEL_BASELINE_URL", "SENTINEL_REHEARSAL_URL", "SENTINEL_PRE_SNAPSHOT",
    "SENTINEL_ALEMBIC_EXPECTED_DB", "SENTINEL_ALEMBIC_EXPECTED_PORT", "SENTINEL_ALEMBIC_EXPECTED_URL", "SENTINEL_ALEMBIC_EXPECTED_CONTAINER_IP"
  )) {
    Remove-Item "Env:$v" -ErrorAction SilentlyContinue
  }

  if ($createdContainerId -and -not $KeepContainer) {
    try {
      $inspectedId = (& docker inspect -f "{{.Id}}" $createdContainerId 2>$null)
      if ($LASTEXITCODE -eq 0 -and $inspectedId -and $inspectedId.Trim().StartsWith($createdContainerId)) {
        & docker rm -f $createdContainerId 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) {
          Write-Warning "Cleanup warning: failed to remove script-owned container '$createdContainerId'."
        }
      }
    } catch {
      Write-Warning "Cleanup warning inspecting/removing container '$createdContainerId': $_"
    }
  }

  if (Test-Path $tempDir) {
    try {
      Remove-Item -Recurse -Force $tempDir -ErrorAction Stop
    } catch {
      Write-Warning "Cleanup warning removing temp directory '$tempDir': $_"
    }
  }

  if (-not $backupAccepted) {
    try {
      if (Test-Path $encDump) { Remove-Item -Force $encDump -ErrorAction SilentlyContinue }
      if (Test-Path $shaFile) { Remove-Item -Force $shaFile -ErrorAction SilentlyContinue }
    } catch {
      Write-Warning "Cleanup warning removing incomplete backup artifacts: $_"
    }
  }
}
