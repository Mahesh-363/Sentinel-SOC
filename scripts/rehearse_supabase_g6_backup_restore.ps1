<#
.SYNOPSIS
  Hardened Phase 3G G6 backup and recovery rehearsal wrapper for Sentinel SOC.
.DESCRIPTION
  Executes a non-destructive G6 backup-and-restore rehearsal:
    1. Enforces exact Supabase staging target (ribcfxlaeddfkvghsbpy) and rejects production (cojiuakcsphgwuaktdcd).
    2. Prompts for staging administrator password via hidden Read-Host -AsSecureString.
    3. Generates an ephemeral in-memory Fernet key (never printed or persisted).
    4. Runs pg_dump --role=sentinel_backup_ro --schema=public --no-owner --no-acl -Fc against staging.
    5. Encrypts the dump with Fernet, writes SHA-256, verifies checksum and pg_restore --list, and deletes plaintext dumps.
    6. Starts a disposable local PostgreSQL 18.7 cluster on 127.0.0.1:<ephemeral_port>.
    7. Recreates the 5 Sentinel roles and 4 memberships, restores into sentinel_g6_restore via staging_db_restore.ps1,
       and builds an independent reference database sentinel_g6_expected from app.models.Base + apply_rls_architecture().
    8. Compares 64 public tables, Alembic head a2b3c4d5e6f8, 63 RLS tables, exact pg_policies (USING + WITH CHECK + roles),
       all 16 SECURITY DEFINER functions (pg_get_functiondef + search_path), 5 role attributes, and 4 memberships.
    9. Explicitly notes that --no-owner and --no-acl do not preserve staging object ownership or ACLs in the archive;
       those properties are verified separately on live staging by verify_pg17_roles.ps1 -Phase PostMigration.
   10. Cleans up the disposable PostgreSQL process, temporary directories, plaintext dumps, keys, and env vars in finally, while retaining verified encrypted archives and SHA-256 checksums for audit.
#>
[CmdletBinding()]
param(
  [string]$StagingPoolerUrl = "postgresql://postgres.ribcfxlaeddfkvghsbpy@aws-1-ap-south-1.pooler.supabase.com:5432/postgres?sslmode=require"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$approvedProjectRef = "ribcfxlaeddfkvghsbpy"
$forbiddenProdRef = "cojiuakcsphgwuaktdcd"
$approvedHost = "aws-1-ap-south-1.pooler.supabase.com"
$approvedUser = "postgres.ribcfxlaeddfkvghsbpy"
$approvedPort = 5432
$approvedDb = "postgres"
$expectedAlembicHead = "a2b3c4d5e6f8"

# --- 1. Pre-connection target validation (no fallback to production or arbitrary DBs) ---
if ([string]::IsNullOrWhiteSpace($StagingPoolerUrl)) {
  throw "SAFETY BLOCK: StagingPoolerUrl cannot be empty."
}
$trimmedUrl = $StagingPoolerUrl.Trim()
if ($trimmedUrl -match [regex]::Escape($forbiddenProdRef)) {
  throw "SAFETY BLOCK: Forbidden production project reference '$forbiddenProdRef' detected."
}
if ($trimmedUrl -notmatch "^postgresql://") {
  throw "SAFETY BLOCK: StagingPoolerUrl must start with postgresql://."
}
try {
  $parsedUri = [System.Uri]$trimmedUrl
} catch {
  throw "SAFETY BLOCK: Invalid StagingPoolerUrl URI format."
}
if ($parsedUri.UserInfo -match ":") {
  throw "SAFETY BLOCK: Do not embed a password in StagingPoolerUrl."
}
$uriUser = [System.Uri]::UnescapeDataString($parsedUri.UserInfo)
$uriHost = $parsedUri.Host
$uriPort = if ($parsedUri.IsDefaultPort) { 5432 } else { $parsedUri.Port }
$uriDb = $parsedUri.AbsolutePath.TrimStart("/")
if ($uriUser -ne $approvedUser -or $uriUser -notmatch [regex]::Escape($approvedProjectRef)) {
  throw "SAFETY BLOCK: Staging username must be '$approvedUser'."
}
if ($uriHost -ne $approvedHost) {
  throw "SAFETY BLOCK: Staging host must be '$approvedHost'."
}
if ($uriPort -ne $approvedPort) {
  throw "SAFETY BLOCK: Staging port must be $approvedPort (session pooler)."
}
if ($uriDb -ne $approvedDb) {
  throw "SAFETY BLOCK: Staging database must be '$approvedDb'."
}
if ($parsedUri.Query -notmatch "(?i)(?:^\?|&)sslmode=(require|verify-ca|verify-full)(?:&|$)") {
  throw "SAFETY BLOCK: StagingPoolerUrl must require TLS (sslmode=require|verify-ca|verify-full)."
}

# --- 2. Locate required local tools ---
$repoRoot = Split-Path -Parent $PSScriptRoot
$pgBin = "C:\Program Files\PostgreSQL\18\bin"
$pgDump = Join-Path $pgBin "pg_dump.exe"
$pgRestore = Join-Path $pgBin "pg_restore.exe"
$psqlExe = Join-Path $pgBin "psql.exe"
$initdbExe = Join-Path $pgBin "initdb.exe"
$pgCtlExe = Join-Path $pgBin "pg_ctl.exe"
$pgIsReadyExe = Join-Path $pgBin "pg_isready.exe"
$pythonExe = Join-Path $repoRoot ".venv\Scripts\python.exe"
$restoreScript = Join-Path $repoRoot "scripts\staging_db_restore.ps1"

foreach ($reqTool in @($pgDump, $pgRestore, $psqlExe, $initdbExe, $pgCtlExe, $pgIsReadyExe, $pythonExe, $restoreScript)) {
  if (-not (Test-Path $reqTool)) {
    throw "Missing required tool/script: $reqTool"
  }
}

$origPgPassword = if (Test-Path Env:PGPASSWORD) { $env:PGPASSWORD } else { $null }
$hadPgPassword = Test-Path Env:PGPASSWORD
$origPgSslMode = if (Test-Path Env:PGSSLMODE) { $env:PGSSLMODE } else { $null }
$hadPgSslMode = Test-Path Env:PGSSLMODE
$origStagingUrl = if (Test-Path Env:STAGING_DATABASE_URL) { $env:STAGING_DATABASE_URL } else { $null }
$hadStagingUrl = Test-Path Env:STAGING_DATABASE_URL
$origFernetKey = if (Test-Path Env:BACKUP_FERNET_KEY) { $env:BACKUP_FERNET_KEY } else { $null }
$hadFernetKey = Test-Path Env:BACKUP_FERNET_KEY
$origRepoRoot = if (Test-Path Env:SENTINEL_REPO_ROOT) { $env:SENTINEL_REPO_ROOT } else { $null }
$hadRepoRoot = Test-Path Env:SENTINEL_REPO_ROOT
$origExpectedHead = if (Test-Path Env:SENTINEL_EXPECTED_ALEMBIC_HEAD) { $env:SENTINEL_EXPECTED_ALEMBIC_HEAD } else { $null }
$hadExpectedHead = Test-Path Env:SENTINEL_EXPECTED_ALEMBIC_HEAD

$secPw = $null
$bstr = [IntPtr]::Zero
$plainPw = $null
$fernetKey = $null
$tempDir = $null
$pgData = $null
$g6PgPid = $null
$g6PgCreationDate = $null
$rawDump = $null
$verifyDump = $null
$encDump = $null
$shaFile = $null
$archiveIntegrityVerified = $false
$g6Succeeded = $false
$mainError = $null
$cleanupErrors = [System.Collections.Generic.List[string]]::new()

try {
  # --- 3. Hidden credential collection ---
  $secPw = Read-Host -Prompt "Enter staging password for '$approvedUser' (hidden)" -AsSecureString
  $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secPw)
  $plainPw = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
  if ([string]::IsNullOrWhiteSpace($plainPw)) {
    throw "Staging password cannot be empty."
  }

  # --- 4. ACL-restricted workspace & ephemeral Fernet key ---
  $tempDir = Join-Path $env:TEMP ("sentinel_g6_" + [Guid]::NewGuid().ToString("N"))
  New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
  $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
  $global:LASTEXITCODE = 0
  & icacls $tempDir /inheritance:r /grant:r "${currentUser}:(OI)(CI)F" | Out-Null
  if ($LASTEXITCODE -ne 0) {
    throw "Failed to restrict ACLs on temporary directory."
  }

  $rawDump = Join-Path $tempDir "staging_g6.dump"
  $verifyDump = Join-Path $tempDir "staging_g6_verify.dump"
  $outDir = Join-Path $repoRoot "var\backups\staging"
  New-Item -ItemType Directory -Path $outDir -Force | Out-Null
  $stamp = Get-Date -Format "yyyyMMdd_HHmmss"
  $encDump = Join-Path $outDir "staging_g6_${stamp}.dump.enc"
  $shaFile = "$encDump.sha256"

  $global:LASTEXITCODE = 0
  $fernetKey = & $pythonExe -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode('ascii'))"
  if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($fernetKey)) {
    throw "Failed to generate ephemeral Fernet key."
  }
  $env:BACKUP_FERNET_KEY = $fernetKey.Trim()

  # --- 5. Staging pg_dump as sentinel_backup_ro (--schema=public --no-owner --no-acl -Fc) ---
  $env:PGPASSWORD = $plainPw
  $env:PGSSLMODE = "require"
  $global:LASTEXITCODE = 0
  & $pgDump `
    "--host=$approvedHost" `
    "--port=$approvedPort" `
    "--username=$approvedUser" `
    "--dbname=$approvedDb" `
    "--role=sentinel_backup_ro" `
    "--schema=public" `
    "--no-owner" `
    "--no-acl" `
    "-Fc" `
    "-f" $rawDump
  if ($LASTEXITCODE -ne 0 -or -not (Test-Path $rawDump) -or (Get-Item $rawDump).Length -eq 0) {
    throw "pg_dump against staging failed with exit code $LASTEXITCODE."
  }

  # Clear staging credentials immediately after pg_dump
  Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
  Remove-Item Env:PGSSLMODE -ErrorAction SilentlyContinue

  # --- 6. Encrypt, write SHA-256, verify checksum + TOC, remove plaintext dumps ---
  $pyEncrypt = @'
import hashlib, os, sys
from pathlib import Path
from cryptography.fernet import Fernet

raw_path, enc_path, sha_path, verify_path = map(Path, sys.argv[1:5])
key = os.environ["BACKUP_FERNET_KEY"].strip().encode("ascii")
f = Fernet(key)
enc_bytes = f.encrypt(raw_path.read_bytes())
enc_path.write_bytes(enc_bytes)
raw_path.unlink()

digest = hashlib.sha256(enc_bytes).hexdigest()
sha_path.write_text(
    f"{digest}  {enc_path.name}\n",
    encoding="utf-8"
)

expected_hash = sha_path.read_text(encoding="utf-8").strip().split()[0].lower()
actual_hash = hashlib.sha256(enc_path.read_bytes()).hexdigest().lower()
if expected_hash != actual_hash:
    raise SystemExit("Checksum verification failed.")

verify_path.write_bytes(f.decrypt(enc_path.read_bytes()))
print(f"Encrypted archive bytes={len(enc_bytes)} sha256={digest}")
'@
  $encryptScript = Join-Path $tempDir "g6_encrypt.py"
  [System.IO.File]::WriteAllText($encryptScript, $pyEncrypt, [System.Text.UTF8Encoding]::new($false))
  $global:LASTEXITCODE = 0
  & $pythonExe $encryptScript $rawDump $encDump $shaFile $verifyDump
  if ($LASTEXITCODE -ne 0) {
    throw "Fernet encryption or checksum verification failed with exit code $LASTEXITCODE."
  }

  $global:LASTEXITCODE = 0
  $tocLines = & $pgRestore --list $verifyDump 2>&1
  if ($LASTEXITCODE -ne 0) {
    throw "pg_restore --list verification failed with exit code $LASTEXITCODE."
  }
  $entryCount = @($tocLines | Where-Object { $_ -and -not $_.ToString().TrimStart().StartsWith(";") }).Count
  if ($entryCount -le 0) {
    throw "pg_restore --list reported 0 archive entries."
  }
  Remove-Item -Path $verifyDump -Force -ErrorAction SilentlyContinue
  $archiveIntegrityVerified = $true

  # --- 7. Disposable local PostgreSQL 18.7 on 127.0.0.1:<ephemeral_port> ---
  $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
  $listener.Start()
  $localPort = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
  $listener.Stop()

  $pgData = Join-Path $tempDir "pgdata"
  $pgLog = Join-Path $tempDir "pg.log"

  $global:LASTEXITCODE = 0
  & $initdbExe -D $pgData -U pgadmin --auth=trust -E UTF8 --locale=C | Out-Null
  if ($LASTEXITCODE -ne 0) {
    throw "initdb failed with exit code $LASTEXITCODE."
  }

  $pgOpts = "-p $localPort -h 127.0.0.1"
  $global:LASTEXITCODE = 0
  & $pgCtlExe -D $pgData -l $pgLog -o $pgOpts -w -t 20 start
  $pgStartExit = $LASTEXITCODE
  if ($pgStartExit -ne 0) {
    throw "pg_ctl start failed with exit code $pgStartExit (see '$pgLog')."
  }

  $startPidFile = Join-Path $pgData "postmaster.pid"
  if (Test-Path $startPidFile) {
    $rawStartPid = (Get-Content $startPidFile -TotalCount 1 -ErrorAction SilentlyContinue)
    if ($rawStartPid -match "^\d+$") {
      $g6PgPid = [int]$rawStartPid
      $startProcInfo = Get-CimInstance Win32_Process -Filter "ProcessId = $g6PgPid" -ErrorAction SilentlyContinue
      if ($null -ne $startProcInfo) {
        $g6PgCreationDate = $startProcInfo.CreationDate
      }
    }
  }

  $ready = $false
  for ($i = 0; $i -lt 20; $i++) {
    $global:LASTEXITCODE = 0
    & $pgIsReadyExe -h 127.0.0.1 -p $localPort -U pgadmin | Out-Null
    if ($LASTEXITCODE -eq 0) { $ready = $true; break }
    Start-Sleep -Milliseconds 500
  }
  if (-not $ready) {
    throw "Local PostgreSQL instance did not become ready within timeout."
  }

  # --- 8. Separate CREATE DATABASE + 5-role & 4-membership setup ---
  $roleStmts = @(
    @{ Db = "postgres"; Sql = "CREATE DATABASE sentinel_g6_restore;" },
    @{ Db = "postgres"; Sql = "CREATE DATABASE sentinel_g6_expected;" },
    @{ Db = "postgres"; Sql = "CREATE ROLE sentinel_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION INHERIT;" },
    @{ Db = "postgres"; Sql = "CREATE ROLE sentinel_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION NOINHERIT;" },
    @{ Db = "postgres"; Sql = "CREATE ROLE sentinel_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION INHERIT;" },
    @{ Db = "postgres"; Sql = "CREATE ROLE sentinel_worker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION NOINHERIT;" },
    @{ Db = "postgres"; Sql = "CREATE ROLE sentinel_backup_ro NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS NOREPLICATION INHERIT;" },
    @{ Db = "postgres"; Sql = "GRANT sentinel_app TO sentinel_runtime WITH INHERIT FALSE, SET TRUE;" },
    @{ Db = "postgres"; Sql = "GRANT sentinel_app TO sentinel_migrator WITH INHERIT FALSE, SET TRUE;" },
    @{ Db = "postgres"; Sql = "GRANT sentinel_app TO sentinel_worker WITH INHERIT FALSE, SET TRUE;" },
    @{ Db = "postgres"; Sql = "GRANT sentinel_backup_ro TO pgadmin WITH INHERIT FALSE, SET TRUE;" }
  )
  foreach ($stmt in $roleStmts) {
    $global:LASTEXITCODE = 0
    & $psqlExe -h 127.0.0.1 -p $localPort -U pgadmin -d $stmt.Db -v ON_ERROR_STOP=1 -c $stmt.Sql | Out-Null
    if ($LASTEXITCODE -ne 0) {
      throw "Local setup SQL failed: $($stmt.Sql)"
    }
  }

  # --- 9. Restore exclusively into local sentinel_g6_restore via staging_db_restore.ps1 ---
  $env:STAGING_DATABASE_URL = "postgresql://pgadmin@127.0.0.1:${localPort}/sentinel_g6_restore"
  $global:LASTEXITCODE = 0
  & $restoreScript `
    -EncryptedDumpPath $encDump `
    -ChecksumPath $shaFile `
    -ConfirmDestructiveRestore `
    -AllowInsecureLocalTest `
    -PgBinDirectory $pgBin
  if ($LASTEXITCODE -ne 0) {
    throw "staging_db_restore.ps1 failed with exit code $LASTEXITCODE."
  }

  # --- 10. Build independent sentinel_g6_expected & verify all schema/RLS/function/role invariants ---
  $env:SENTINEL_REPO_ROOT = $repoRoot
  $env:SENTINEL_EXPECTED_ALEMBIC_HEAD = $expectedAlembicHead
  $pyVerify = @'
import os, sys
from pathlib import Path
from sqlalchemy import create_engine, text

repo_root = Path(os.environ["SENTINEL_REPO_ROOT"])
if str(repo_root) not in sys.path:
    sys.path.insert(0, str(repo_root))
from backend.app.core.rls_sql import (
    APP_HELPER_FUNCTION_NAMES,
    WORKER_HELPER_FUNCTION_NAMES,
    apply_rls_architecture,
)
from backend.app.db.base import normalize_db_url
from backend.app.models import Base

expected_head = os.environ["SENTINEL_EXPECTED_ALEMBIC_HEAD"]
expected_rls_tables = set(Base.metadata.tables.keys())
assert len(expected_rls_tables) == 63, f"Expected 63 metadata tables, got {len(expected_rls_tables)}"
expected_funcs = list(APP_HELPER_FUNCTION_NAMES) + list(WORKER_HELPER_FUNCTION_NAMES)
assert len(expected_funcs) == 16, f"Expected 16 helper functions, got {len(expected_funcs)}"

restore_url = normalize_db_url(os.environ["STAGING_DATABASE_URL"])
expected_url = normalize_db_url(restore_url.rsplit("/", 1)[0] + "/sentinel_g6_expected")

expected_engine = create_engine(expected_url)
Base.metadata.create_all(expected_engine)
apply_rls_architecture(expected_engine)

restore_engine = create_engine(restore_url)

with expected_engine.connect() as exp_conn, restore_engine.connect() as act_conn:
    # 1. All 64 expected public tables
    pub_tables = {
        r[0] for r in act_conn.execute(text(
            "SELECT tablename FROM pg_tables WHERE schemaname = 'public'"
        )).fetchall()
    }
    assert len(pub_tables) == 64, f"Expected 64 public tables, got {len(pub_tables)}"
    assert pub_tables == (expected_rls_tables | {"alembic_version"}), (
        f"Public table mismatch: diff={pub_tables ^ (expected_rls_tables | {'alembic_version'})}"
    )

    # 2. Alembic head a2b3c4d5e6f8
    revs = [r[0] for r in act_conn.execute(text("SELECT version_num FROM public.alembic_version")).fetchall()]
    assert revs == [expected_head], f"Unexpected alembic_version rows: {revs} (expected [{expected_head}])"

    # 3. 63 application RLS tables
    rls_tables = {
        r[0] for r in act_conn.execute(text(
            "SELECT c.relname FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relrowsecurity = true"
        )).fetchall()
    }
    assert rls_tables == expected_rls_tables, (
        f"RLS table mismatch: missing={expected_rls_tables - rls_tables}, extra={rls_tables - expected_rls_tables}"
    )

    # 4. Exact RLS policies (tablename, policyname, cmd, roles, qual USING, with_check WITH CHECK)
    pol_sql = text(
        "SELECT tablename, policyname, cmd, roles::text[], qual, with_check "
        "FROM pg_policies WHERE schemaname = 'public' "
        "ORDER BY tablename, policyname"
    )
    exp_policies = {
        (r[0], r[1]): (r[2], tuple(r[3]), r[4], r[5])
        for r in exp_conn.execute(pol_sql).fetchall()
    }
    act_policies = {
        (r[0], r[1]): (r[2], tuple(r[3]), r[4], r[5])
        for r in act_conn.execute(pol_sql).fetchall()
    }
    assert len(exp_policies) > 0, "Expected policies empty in reference DB"
    assert {t for t, _ in exp_policies} == expected_rls_tables, "Reference DB missing policies on expected tables"
    assert act_policies == exp_policies, (
        f"RLS policy mismatch: "
        f"missing={set(exp_policies) - set(act_policies)}, "
        f"extra={set(act_policies) - set(exp_policies)}, "
        f"diff={[k for k in (set(exp_policies) & set(act_policies)) if exp_policies[k] != act_policies[k]][:5]}"
    )

    # 5. All 16 SECURITY DEFINER functions (definition, ownership under --no-owner, security settings, search_path)
    fn_sql = text(
        "SELECT p.proname, oidvectortypes(p.proargtypes), p.prosecdef, p.proconfig, "
        "pg_get_userbyid(p.proowner), pg_get_functiondef(p.oid) "
        "FROM pg_proc p WHERE p.oid = to_regprocedure(:full_sig)"
    )
    for sig in expected_funcs:
        exp_row = exp_conn.execute(fn_sql, {"full_sig": f"public.{sig}"}).fetchone()
        act_row = act_conn.execute(fn_sql, {"full_sig": f"public.{sig}"}).fetchone()
        assert exp_row is not None, f"Reference DB missing function: public.{sig}"
        assert act_row is not None, f"Restored DB missing function: public.{sig}"
        exp_name, exp_args, exp_secdef, exp_cfg, _exp_owner, exp_def = exp_row
        act_name, act_args, act_secdef, act_cfg, act_owner, act_def = act_row
        assert (act_name, act_args) == (exp_name, exp_args), f"Signature mismatch for {sig}"
        assert act_secdef is True and exp_secdef is True, f"Function {sig} is not SECURITY DEFINER"
        assert act_cfg and "search_path=public, pg_catalog" in act_cfg and act_cfg == exp_cfg, (
            f"Function {sig} search_path mismatch: actual={act_cfg} expected={exp_cfg}"
        )
        assert act_def == exp_def, f"Restored function definition mismatch for {sig}"
        assert act_owner == "pgadmin", f"Unexpected local owner for {sig}: {act_owner} (expected pgadmin under --no-owner)"

    # 6. Five role attributes
    roles_rows = {
        r[0]: r[1:] for r in act_conn.execute(text(
            "SELECT rolname, rolcanlogin, rolsuper, rolbypassrls, rolinherit, rolcreatedb, rolcreaterole, rolreplication "
            "FROM pg_roles WHERE rolname LIKE 'sentinel_%'"
        )).fetchall()
    }
    expected_roles = {
        "sentinel_app":       (False, False, False, True,  False, False, False),
        "sentinel_runtime":   (True,  False, False, False, False, False, False),
        "sentinel_migrator":  (True,  False, False, True,  False, False, False),
        "sentinel_worker":    (True,  False, False, False, False, False, False),
        "sentinel_backup_ro": (False, False, True,  True,  False, False, False),
    }
    assert roles_rows == expected_roles, f"Local role attribute mismatch: {roles_rows}"

    # 7. Four expected role memberships (application + explicit local pgadmin bootstrap handling)
    def verify_local_role_memberships(memberships_map):
        expected_app_memberships = {
            ("sentinel_app", "sentinel_runtime"):  (False, True),
            ("sentinel_app", "sentinel_migrator"): (False, True),
            ("sentinel_app", "sentinel_worker"):   (False, True),
        }
        app_memberships = {k: v for k, v in memberships_map.items() if k[1] != "pgadmin"}
        admin_memberships = {k: v for k, v in memberships_map.items() if k[1] == "pgadmin"}

        assert app_memberships == expected_app_memberships, (
            f"Local application membership mismatch: actual={app_memberships} expected={expected_app_memberships}"
        )

        backup_members = {k: v for k, v in memberships_map.items() if k[0] == "sentinel_backup_ro"}
        assert backup_members == {("sentinel_backup_ro", "pgadmin"): (False, True)}, (
            f"Backup role isolation violation: {backup_members}"
        )

        for (role_name, member_name), opts in admin_memberships.items():
            if role_name == "sentinel_backup_ro":
                assert opts == (False, True), f"Unexpected pgadmin options on sentinel_backup_ro: {opts}"
            elif role_name == "sentinel_app":
                assert opts in ((False, True), (False, False)), (
                    f"Unexpected pgadmin bootstrap options on sentinel_app: {opts}"
                )
            else:
                raise AssertionError(
                    f"Unexpected pgadmin grant on {role_name}: {(role_name, member_name)} -> {opts}"
                )

        return app_memberships, admin_memberships

    memberships = {
        (r[0], r[1]): (r[2], r[3]) for r in act_conn.execute(text(
            "SELECT r.rolname, m.rolname, am.inherit_option, am.set_option "
            "FROM pg_auth_members am "
            "JOIN pg_roles r ON r.oid = am.roleid "
            "JOIN pg_roles m ON m.oid = am.member "
            "WHERE r.rolname LIKE 'sentinel_%'"
        )).fetchall()
    }
    app_memberships, admin_memberships = verify_local_role_memberships(memberships)

    for rname, attrs in sorted(roles_rows.items()):
        print(f"ROLE_OK {rname} attrs={attrs}")
    for (rname, mname), opts in sorted(app_memberships.items()):
        print(f"MEMBERSHIP_OK {mname}->{rname} inherit={opts[0]} set={opts[1]}")
    for (rname, mname), opts in sorted(admin_memberships.items()):
        print(f"ADMIN_MEMBERSHIP_OK {mname}->{rname} inherit={opts[0]} set={opts[1]}")

print(
    f"[PASS] G6 restore verification: 64 tables, alembic={expected_head}, 63 RLS tables, "
    f"{len(act_policies)}/{len(exp_policies)} exact policies (USING + WITH CHECK + roles), "
    "16/16 exact SECURITY DEFINER pg_get_functiondef (search_path=public, pg_catalog), 5 roles + 4 memberships."
)
print(
    "[NOTE] --no-owner and --no-acl mean restored object ownership (local pgadmin) and ACLs are not preserved "
    "by the archive; staging sentinel_migrator ownership and role ACLs are verified separately on live staging "
    "by verify_pg17_roles.ps1 -Phase PostMigration."
)
'@
  $verifyScript = Join-Path $tempDir "g6_verify.py"
  [System.IO.File]::WriteAllText($verifyScript, $pyVerify, [System.Text.UTF8Encoding]::new($false))
  $global:LASTEXITCODE = 0
  & $pythonExe $verifyScript
  if ($LASTEXITCODE -ne 0) {
    throw "Expanded restore verification failed with exit code $LASTEXITCODE."
  }

  $g6Succeeded = $true
  Write-Host "[PASS] G6 backup and restore rehearsal completed cleanly."
}
catch {
  $mainError = $_
  throw
}
finally {
  $fernetKey = $null
  foreach ($plaintextDump in @($rawDump, $verifyDump)) {
    if ($plaintextDump -and (Test-Path $plaintextDump)) {
      try { Remove-Item -Path $plaintextDump -Force -ErrorAction Stop }
      catch {
        $msg = "Failed to remove plaintext dump '$plaintextDump': $($_.Exception.Message)"
        $cleanupErrors.Add($msg)
        Write-Warning "[CLEANUP] $msg"
      }
    }
  }
  if ($archiveIntegrityVerified) {
    $retainedPaths = @($encDump, $shaFile) | Where-Object { $_ -and (Test-Path $_) }
    if ($retainedPaths.Count -gt 0) {
      if ($g6Succeeded) {
        if ($encDump -and (Test-Path $encDump)) { Write-Host "[ARTIFACT] Retained encrypted G6 archive: $encDump" }
        if ($shaFile -and (Test-Path $shaFile)) { Write-Host "[ARTIFACT] Retained SHA-256 checksum: $shaFile" }
      } else {
        Write-Warning ("[CLEANUP] Preserved verified encrypted G6 artifacts after failure for audit: " + ($retainedPaths -join ", "))
      }
    }
  } else {
    if ($encDump -and (Test-Path $encDump)) {
      try { Remove-Item -Path $encDump -Force -ErrorAction Stop }
      catch {
        $msg = "Failed to remove unverified encrypted dump '$encDump': $($_.Exception.Message)"
        $cleanupErrors.Add($msg)
        Write-Warning "[CLEANUP] $msg"
      }
    }
    if ($shaFile -and (Test-Path $shaFile)) {
      try { Remove-Item -Path $shaFile -Force -ErrorAction Stop }
      catch {
        $msg = "Failed to remove unverified checksum file '$shaFile': $($_.Exception.Message)"
        $cleanupErrors.Add($msg)
        Write-Warning "[CLEANUP] $msg"
      }
    }
  }
  $pgStoppedConfirmed = $true
  if ($pgData -and (Test-Path $pgData)) {
    $pgStoppedConfirmed = $false
    $pidFile = Join-Path $pgData "postmaster.pid"
    $expectedPgExe = Join-Path $pgBin "postgres.exe"
    $stopFailed = $false

    $verifyNoMatchingPostgres = {
      $recordedPid = Get-Variable -Name g6PgPid -ValueOnly -ErrorAction SilentlyContinue
      $recordedCreationDate = Get-Variable -Name g6PgCreationDate -ValueOnly -ErrorAction SilentlyContinue
      try {
        $allPgProcs = @(Get-CimInstance Win32_Process -Filter "Name = 'postgres.exe'" -ErrorAction Stop)
      } catch {
        return [pscustomobject]@{
          Confirmed = $false
          Reason    = "Failed to enumerate running postgres.exe processes: $($_.Exception.Message)"
        }
      }
      foreach ($proc in $allPgProcs) {
        if ($null -ne $recordedPid -and $proc.ProcessId -eq $recordedPid) {
          if ($null -eq $recordedCreationDate -or $proc.CreationDate -eq $recordedCreationDate) {
            return [pscustomobject]@{
              Confirmed = $false
              Reason    = "Recorded G6 postgres.exe PID $($proc.ProcessId) is still running."
            }
          }
        }
        if ($null -ne $recordedPid -and $proc.ParentProcessId -eq $recordedPid) {
          if ($null -eq $recordedCreationDate -or $null -eq $proc.CreationDate -or $proc.CreationDate -ge $recordedCreationDate) {
            return [pscustomobject]@{
              Confirmed = $false
              Reason    = "Active postgres.exe worker PID $($proc.ProcessId) (ParentProcessId=$recordedPid) is still running."
            }
          }
        }
        $hasExe = -not [string]::IsNullOrWhiteSpace($proc.ExecutablePath)
        $hasCmd = -not [string]::IsNullOrWhiteSpace($proc.CommandLine)
        $exeMatches = ($hasExe -and [string]::Equals($proc.ExecutablePath, $expectedPgExe, [System.StringComparison]::OrdinalIgnoreCase))
        $dataMatches = ($hasCmd -and $proc.CommandLine.IndexOf($pgData, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
        if ($dataMatches -or ($exeMatches -and -not $hasCmd)) {
          return [pscustomobject]@{
            Confirmed = $false
            Reason    = "Active postgres.exe PID $($proc.ProcessId) matches or is ambiguous for '$expectedPgExe' and '$pgData'."
          }
        }
        if (-not $hasExe -and -not $hasCmd) {
          # Unrelated other-user/service postgres.exe (e.g. Windows PostgreSQL service) lacks accessible metadata
          # in unelevated PowerShell; PID/ParentProcessId already ruled out the recorded G6 postmaster and workers.
          continue
        }
      }
      return [pscustomobject]@{
        Confirmed = $true
        Reason    = $null
      }
    }

    try {
      $global:LASTEXITCODE = 0
      & $pgCtlExe -D $pgData -m immediate -t 15 stop
      $stopExit = $LASTEXITCODE
      $global:LASTEXITCODE = 0
      $null = & $pgCtlExe -D $pgData status 2>&1
      $statusExit = $LASTEXITCODE
      $pidExists = Test-Path $pidFile
      if ($stopExit -eq 0) {
        if ($statusExit -eq 3 -and -not $pidExists) {
          $procCheck = & $verifyNoMatchingPostgres
          if ($procCheck.Confirmed) {
            $pgStoppedConfirmed = $true
          } else {
            $stopFailed = $true
            $msg = "pg_ctl stop exited 0 and status=3, but process verification failed: $($procCheck.Reason)"
            $cleanupErrors.Add($msg)
            Write-Warning "[CLEANUP] $msg"
          }
        } else {
          $stopFailed = $true
          $msg = "pg_ctl stop exited 0, but cluster shutdown was not confirmed (status=$statusExit, pidExists=$pidExists)."
          $cleanupErrors.Add($msg)
          Write-Warning "[CLEANUP] $msg"
        }
      } else {
        if ($statusExit -eq 3 -and -not $pidExists) {
          $procCheck = & $verifyNoMatchingPostgres
          if ($procCheck.Confirmed) {
            $pgStoppedConfirmed = $true
            Write-Warning "[CLEANUP] pg_ctl stop exited with code $stopExit, but cluster is already stopped (status=3, no postmaster.pid, no matching postgres.exe)."
          } else {
            $stopFailed = $true
            $msg = "pg_ctl stop exited $stopExit (status=3, no postmaster.pid), but process verification failed: $($procCheck.Reason)"
            $cleanupErrors.Add($msg)
            Write-Warning "[CLEANUP] $msg"
          }
        } else {
          $stopFailed = $true
          $msg = "pg_ctl stop failed (exit=$stopExit, status=$statusExit, pidExists=$pidExists; see '$pgLog')."
          $cleanupErrors.Add($msg)
          Write-Warning "[CLEANUP] $msg"
        }
      }
    } catch {
      $stopFailed = $true
      $msg = "pg_ctl stop threw an exception: $($_.Exception.Message)"
      $cleanupErrors.Add($msg)
      Write-Warning "[CLEANUP] $msg"
    }

    if (-not $pgStoppedConfirmed -and (Test-Path $pidFile)) {
      $pgPid = (Get-Content $pidFile -TotalCount 1 -ErrorAction SilentlyContinue)
      if ($pgPid -match "^\d+$") {
        $pgProc = Get-CimInstance Win32_Process -Filter "ProcessId = $pgPid" -ErrorAction SilentlyContinue
        $currentPid = if (Test-Path $pidFile) { (Get-Content $pidFile -TotalCount 1 -ErrorAction SilentlyContinue) } else { $null }
        $hasPidMatch = ($currentPid -eq $pgPid)
        $hasExeMatch = ($null -ne $pgProc -and $pgProc.Name -eq "postgres.exe" -and -not [string]::IsNullOrWhiteSpace($pgProc.ExecutablePath) -and [string]::Equals($pgProc.ExecutablePath, $expectedPgExe, [System.StringComparison]::OrdinalIgnoreCase))
        $hasDataDirMatch = ($null -ne $pgProc -and -not [string]::IsNullOrWhiteSpace($pgProc.CommandLine) -and $pgProc.CommandLine.IndexOf($pgData, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
        if ($null -eq $pgProc) {
          $global:LASTEXITCODE = 0
          $null = & $pgCtlExe -D $pgData status 2>&1
          $staleStatusExit = $LASTEXITCODE
          if ($staleStatusExit -eq 3) {
            $procCheck = & $verifyNoMatchingPostgres
            if ($procCheck.Confirmed) {
              $pgStoppedConfirmed = $true
              Write-Warning "[CLEANUP] Stale postmaster.pid '$pidFile' (PID $pgPid not running; status=3; no matching postgres.exe)."
            } else {
              $msg = "Stale postmaster.pid '$pidFile' (PID $pgPid not running, status=3), but process verification failed: $($procCheck.Reason)"
              $cleanupErrors.Add($msg)
              Write-Warning "[CLEANUP] $msg"
            }
          } else {
            $msg = "PID $pgPid from '$pidFile' was not found, but pg_ctl status returned $staleStatusExit."
            $cleanupErrors.Add($msg)
            Write-Warning "[CLEANUP] $msg"
          }
        } elseif ($hasPidMatch -and $hasExeMatch -and $hasDataDirMatch) {
          $global:LASTEXITCODE = 0
          $killOut = & taskkill /PID $pgPid /F 2>&1
          $killExit = $LASTEXITCODE
          $procExited = $false
          for ($waitIdx = 0; $waitIdx -lt 10; $waitIdx++) {
            $postKillProc = Get-CimInstance Win32_Process -Filter "ProcessId = $pgPid" -ErrorAction SilentlyContinue
            $stillSamePg = (
              $null -ne $postKillProc -and
              $postKillProc.Name -eq "postgres.exe" -and
              -not [string]::IsNullOrWhiteSpace($postKillProc.ExecutablePath) -and
              [string]::Equals($postKillProc.ExecutablePath, $expectedPgExe, [System.StringComparison]::OrdinalIgnoreCase) -and
              -not [string]::IsNullOrWhiteSpace($postKillProc.CommandLine) -and
              $postKillProc.CommandLine.IndexOf($pgData, [System.StringComparison]::OrdinalIgnoreCase) -ge 0
            )
            if (-not $stillSamePg) {
              $procExited = $true
              break
            }
            Start-Sleep -Milliseconds 200
          }
          if ($procExited) {
            $global:LASTEXITCODE = 0
            $null = & $pgCtlExe -D $pgData status 2>&1
            $postKillStatus = $LASTEXITCODE
            $procCheck = & $verifyNoMatchingPostgres
            if ($postKillStatus -eq 3 -and $procCheck.Confirmed) {
              $pgStoppedConfirmed = $true
              if ($killExit -ne 0) {
                Write-Warning "[CLEANUP] taskkill /PID $pgPid /F exited $killExit, but verified cluster stopped and process exited."
              }
            } else {
              $reason = if ($postKillStatus -ne 3) { "pg_ctl status=$postKillStatus" } else { $procCheck.Reason }
              $msg = "PID $pgPid exited after taskkill (exit=$killExit), but full PostgreSQL shutdown was not confirmed: $reason"
              $cleanupErrors.Add($msg)
              Write-Warning "[CLEANUP] $msg"
            }
          } else {
            $msg = "PostgreSQL PID $pgPid remained running after taskkill (exit=$killExit): $killOut"
            $cleanupErrors.Add($msg)
            Write-Warning "[CLEANUP] $msg"
          }
        } else {
          $msg = "Refused to terminate PID $pgPid from '$pidFile': conclusive postgres.exe + '$pgData' ownership could not be established (Name=$($pgProc.Name), Exe=$($pgProc.ExecutablePath))."
          $cleanupErrors.Add($msg)
          Write-Warning "[CLEANUP] $msg"
        }
      } elseif ($stopFailed) {
        $msg = "postmaster.pid '$pidFile' did not contain a valid numeric PID ('$pgPid') after pg_ctl stop failure."
        $cleanupErrors.Add($msg)
        Write-Warning "[CLEANUP] $msg"
      }
    }
  }
  if ($tempDir -and (Test-Path $tempDir)) {
    if ($pgStoppedConfirmed) {
      try { Remove-Item -Path $tempDir -Recurse -Force -ErrorAction Stop }
      catch {
        $msg = "Failed to remove temporary directory '$tempDir': $($_.Exception.Message)"
        $cleanupErrors.Add($msg)
        Write-Warning "[CLEANUP] $msg"
      }
    } else {
      $msg = "Preserved temporary directory '$tempDir' (data directory '$pgData') because PostgreSQL process termination could not be confirmed."
      $cleanupErrors.Add($msg)
      Write-Warning "[CLEANUP] $msg"
    }
  }
  $plainPw = $null
  if ($bstr -ne [IntPtr]::Zero) {
    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
  }
  if ($secPw -ne $null) { $secPw.Dispose() }
  if ($hadRepoRoot) { $env:SENTINEL_REPO_ROOT = $origRepoRoot } else { Remove-Item Env:SENTINEL_REPO_ROOT -ErrorAction SilentlyContinue }
  if ($hadExpectedHead) { $env:SENTINEL_EXPECTED_ALEMBIC_HEAD = $origExpectedHead } else { Remove-Item Env:SENTINEL_EXPECTED_ALEMBIC_HEAD -ErrorAction SilentlyContinue }
  if ($hadPgPassword) { $env:PGPASSWORD = $origPgPassword } else { Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue }
  if ($hadPgSslMode) { $env:PGSSLMODE = $origPgSslMode } else { Remove-Item Env:PGSSLMODE -ErrorAction SilentlyContinue }
  if ($hadStagingUrl) { $env:STAGING_DATABASE_URL = $origStagingUrl } else { Remove-Item Env:STAGING_DATABASE_URL -ErrorAction SilentlyContinue }
  if ($hadFernetKey) { $env:BACKUP_FERNET_KEY = $origFernetKey } else { Remove-Item Env:BACKUP_FERNET_KEY -ErrorAction SilentlyContinue }

  if ($cleanupErrors.Count -gt 0 -and $null -eq $mainError) {
    throw ("G6 cleanup failed: " + ($cleanupErrors -join " | "))
  }
}
