<#
.SYNOPSIS
  Verifies, decrypts, and restores an encrypted staging backup created by staging_db_backup.ps1.
.DESCRIPTION
  Enforces target database safety checks, verifies SHA-256 checksum, decrypts in an
  ACL-restricted temporary directory, validates archive TOC via pg_restore --list,
  requires explicit destructive confirmation, restores transactionally (--single-transaction)
  unless -NonTransactional is explicitly specified, and verifies restored schema state.
#>
param(
  [Parameter(Mandatory = $true)]
  [string]$EncryptedDumpPath,
  [string]$ChecksumPath = "",
  [switch]$ConfirmDestructiveRestore,
  [switch]$NonTransactional,
  [switch]$AllowInsecureLocalTest,
  [string]$PgBinDirectory = "C:\Program Files\PostgreSQL\18\bin"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not $env:STAGING_DATABASE_URL) {
  throw "Set `$env:STAGING_DATABASE_URL (with ?sslmode=require) before running."
}
$targetUrl = $env:STAGING_DATABASE_URL.Trim()
if ($targetUrl -match "(?i)sqlite|\.db($|\?)") {
  throw "SAFETY BLOCK: Refusing to restore onto a SQLite/local .db target."
}
if ($targetUrl -match "(?i)/(postgres|sentinel_dev|sentinel_test_pg|development|dev)(\?|$)") {
  throw "SAFETY BLOCK: Refusing to overwrite protected/development database name in STAGING_DATABASE_URL."
}
if ($AllowInsecureLocalTest) {
  if ($targetUrl -notmatch "^postgres(?:ql)?://") {
    throw "SAFETY BLOCK: Local test STAGING_DATABASE_URL must start with postgresql:// or postgres://."
  }
  try {
    $parsedTargetUri = [System.Uri]$targetUrl
  } catch {
    throw "SAFETY BLOCK: Invalid local test STAGING_DATABASE_URL URI format."
  }
  $localHost = $parsedTargetUri.Host.ToLowerInvariant()
  if ($localHost -ne "127.0.0.1" -and $localHost -ne "localhost") {
    throw "SAFETY BLOCK: -AllowInsecureLocalTest requires host '127.0.0.1' or 'localhost' (got '$($parsedTargetUri.Host)')."
  }
  $localDbName = $parsedTargetUri.AbsolutePath.TrimStart("/")
  if ($localDbName -cne "sentinel_g6_restore") {
    throw "SAFETY BLOCK: -AllowInsecureLocalTest requires database name exactly 'sentinel_g6_restore' (got '$localDbName')."
  }
} else {
  if ($targetUrl -match "(?i)@(localhost|127\.0\.0\.1|\[::1\])[:/]") {
    throw "SAFETY BLOCK: Refusing to restore to localhost without -AllowInsecureLocalTest."
  }
  if ($targetUrl -notmatch "(?i)sslmode=require") {
    throw "SAFETY BLOCK: STAGING_DATABASE_URL must include sslmode=require for remote staging restores."
  }
}
if (-not $env:BACKUP_FERNET_KEY) {
  throw "Set `$env:BACKUP_FERNET_KEY (Fernet key) before running."
}
if (-not (Test-Path $EncryptedDumpPath)) {
  throw "Encrypted backup file not found: $EncryptedDumpPath"
}

if (-not $ChecksumPath) {
  $ChecksumPath = "$EncryptedDumpPath.sha256"
}
if (-not (Test-Path $ChecksumPath)) {
  throw "Checksum file not found: $ChecksumPath (refusing unverified restore)."
}

if ([string]::IsNullOrWhiteSpace($PgBinDirectory) -or -not (Test-Path -Path $PgBinDirectory -PathType Container)) {
  throw "PostgreSQL binary directory not found: $PgBinDirectory"
}
$pgRestoreExe = Join-Path $PgBinDirectory "pg_restore.exe"
$psqlExe = Join-Path $PgBinDirectory "psql.exe"
foreach ($pgTool in @($pgRestoreExe, $psqlExe)) {
  if (-not (Test-Path -Path $pgTool -PathType Leaf)) {
    throw "Required PostgreSQL 18 executable not found: $pgTool"
  }
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$venvPython = Join-Path $repoRoot ".venv\Scripts\python.exe"
if (Test-Path $venvPython) {
  $pythonExe = $venvPython
} else {
  $pyCmd = Get-Command python -ErrorAction SilentlyContinue
  if (-not $pyCmd) { $pyCmd = Get-Command python3 -ErrorAction SilentlyContinue }
  if (-not $pyCmd) {
    throw "Python executable not found (checked '$venvPython' and PATH)."
  }
  $pythonExe = $pyCmd.Source
}

$origEncDump = if (Test-Path Env:SENTINEL_ENC_DUMP) { $env:SENTINEL_ENC_DUMP } else { $null }
$hadEncDump = Test-Path Env:SENTINEL_ENC_DUMP
$origShaFile = if (Test-Path Env:SENTINEL_SHA_FILE) { $env:SENTINEL_SHA_FILE } else { $null }
$hadShaFile = Test-Path Env:SENTINEL_SHA_FILE
$origTmpDump = if (Test-Path Env:SENTINEL_TMP_DUMP) { $env:SENTINEL_TMP_DUMP } else { $null }
$hadTmpDump = Test-Path Env:SENTINEL_TMP_DUMP
$origSqlTemp = if (Test-Path Env:SENTINEL_SQL_TEMP) { $env:SENTINEL_SQL_TEMP } else { $null }
$hadSqlTemp = Test-Path Env:SENTINEL_SQL_TEMP

$tempDir = $null
$mainError = $null
$cleanupErrors = [System.Collections.Generic.List[string]]::new()

try {
  $tempDir = Join-Path $env:TEMP ("sentinel_restore_" + [guid]::NewGuid().ToString("N"))
  New-Item -ItemType Directory -Force -Path $tempDir | Out-Null
  $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
  $global:LASTEXITCODE = 0
  & icacls $tempDir /inheritance:r /grant:r "${currentUser}:(OI)(CI)F" | Out-Null
  if ($LASTEXITCODE -ne 0) {
    throw "Failed to restrict ACLs on temporary directory '$tempDir' (icacls exit code $LASTEXITCODE)."
  }
  $tempDump = Join-Path $tempDir "restore.dump"

  $env:SENTINEL_ENC_DUMP = (Resolve-Path $EncryptedDumpPath).Path
  $env:SENTINEL_SHA_FILE = (Resolve-Path $ChecksumPath).Path
  $env:SENTINEL_TMP_DUMP = $tempDump

  Write-Host "Verifying encrypted backup SHA-256 checksum and decrypting..."
  @'
import hashlib, os, pathlib
from cryptography.fernet import Fernet, InvalidToken

enc = pathlib.Path(os.environ["SENTINEL_ENC_DUMP"])
sha_path = pathlib.Path(os.environ["SENTINEL_SHA_FILE"])
out = pathlib.Path(os.environ["SENTINEL_TMP_DUMP"])
f = Fernet(os.environ["BACKUP_FERNET_KEY"].strip().encode("utf-8"))

raw_sha = sha_path.read_text(encoding="utf-8").strip().split()
if not raw_sha:
    raise SystemExit("Empty checksum file.")
expected_hash = raw_sha[0].lower()
ciphertext = enc.read_bytes()
actual_hash = hashlib.sha256(ciphertext).hexdigest().lower()
if expected_hash != actual_hash:
    raise SystemExit("CHECKSUM MISMATCH: Encrypted backup failed SHA-256 verification.")

try:
    plaintext = f.decrypt(ciphertext)
except InvalidToken:
    raise SystemExit("DECRYPTION FAILED: Invalid BACKUP_FERNET_KEY or corrupted encrypted archive.")

out.write_bytes(plaintext)
'@ | & $pythonExe -
  if ($LASTEXITCODE -ne 0) { throw "Backup checksum or decryption failed with exit code $LASTEXITCODE" }

  Write-Host "Validating archive contents with pg_restore --list..."
  $global:LASTEXITCODE = 0
  $tocLines = & $pgRestoreExe --list "$tempDump" 2>&1
  if ($LASTEXITCODE -ne 0) {
    throw "Archive validation (pg_restore --list) failed with exit code $LASTEXITCODE"
  }
  $entryCount = @($tocLines | Where-Object { $_ -and -not $_.ToString().TrimStart().StartsWith(";") }).Count
  if ($entryCount -le 0) {
    throw "Archive validation reported 0 TOC entries."
  }

  Write-Host "Checking target database connectivity..."
  $global:LASTEXITCODE = 0
  $targetDbName = & $psqlExe "$targetUrl" -Atc "SELECT current_database();"
  if ($LASTEXITCODE -ne 0 -or -not $targetDbName) {
    throw "Unable to connect to target database for preflight validation."
  }
  $targetDbName = $targetDbName.Trim()
  $global:LASTEXITCODE = 0
  $serverVerOut = & $psqlExe "$targetUrl" -Atc "SHOW server_version_num;"
  if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($serverVerOut)) {
    throw "Unable to query PostgreSQL server_version_num from target database."
  }
  $serverVerNum = [int]($serverVerOut.Trim())
  Write-Host "Target database verified: $targetDbName (PG server_version_num=$serverVerNum, $entryCount archive entries ready)"

  if (-not $ConfirmDestructiveRestore) {
    $reply = Read-Host "Type RESTORE to destructively overwrite database '$targetDbName'"
    if ($reply -ne "RESTORE") {
      throw "Restore aborted: explicit confirmation not provided."
    }
  }

  if ($NonTransactional) {
    Write-Host "Running pg_restore (explicit non-transactional mode)..."
    $global:LASTEXITCODE = 0
    & $pgRestoreExe --clean --if-exists --no-owner -d "$targetUrl" "$tempDump"
    if ($LASTEXITCODE -ne 0) {
      throw "pg_restore failed with exit code $LASTEXITCODE."
    }
  } elseif ($serverVerNum -lt 170000) {
    # pg_dump 17/18 emits 'SET transaction_timeout = 0;' which PG <= 16 rejects inside --single-transaction.
    # Render to SQL in the ACL-restricted temp dir, strip only that PG17+ session GUC, and execute with psql -1 + ON_ERROR_STOP=1.
    $sqlTemp = Join-Path $tempDir "restore.sql"
    Write-Host "Rendering archive for PG <= 16 single-transaction restore..."
    $global:LASTEXITCODE = 0
    & $pgRestoreExe --clean --if-exists --no-owner -f "$sqlTemp" "$tempDump"
    if ($LASTEXITCODE -ne 0) {
      throw "pg_restore SQL rendering failed with exit code $LASTEXITCODE."
    }
    $env:SENTINEL_SQL_TEMP = $sqlTemp
    $global:LASTEXITCODE = 0
    @'
import os, pathlib, re
p = pathlib.Path(os.environ["SENTINEL_SQL_TEMP"])
txt = p.read_text(encoding="utf-8", errors="replace")
txt = re.sub(r"^SET\s+transaction_timeout\s*=\s*0;\s*\r?\n?", "", txt, flags=re.MULTILINE)
p.write_text(txt, encoding="utf-8")
'@ | & $pythonExe -
    if ($LASTEXITCODE -ne 0) {
      throw "Failed to normalize SQL stream for PG <= 16 transactional restore."
    }
    Write-Host "Running psql --single-transaction (ON_ERROR_STOP=1)..."
    $global:LASTEXITCODE = 0
    & $psqlExe "$targetUrl" -v "ON_ERROR_STOP=1" --single-transaction -f "$sqlTemp"
    if ($LASTEXITCODE -ne 0) {
      throw "Transactional restore failed with exit code $LASTEXITCODE (all changes rolled back)."
    }
  } else {
    Write-Host "Running pg_restore (single-transaction)..."
    $global:LASTEXITCODE = 0
    & $pgRestoreExe --clean --if-exists --no-owner --single-transaction -d "$targetUrl" "$tempDump"
    if ($LASTEXITCODE -ne 0) {
      throw "pg_restore failed with exit code $LASTEXITCODE (no silent fallback performed)."
    }
  }

  $global:LASTEXITCODE = 0
  $tableCountOut = & $psqlExe "$targetUrl" -Atc "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public';"
  if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($tableCountOut)) {
    throw "Post-restore verification failed while counting public tables (exit code $LASTEXITCODE)."
  }
  $tableCount = $tableCountOut.Trim()
  $alembicRev = "none"
  $global:LASTEXITCODE = 0
  $hasAlembicOut = & $psqlExe "$targetUrl" -Atc "SELECT to_regclass('public.alembic_version') IS NOT NULL;"
  if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($hasAlembicOut)) {
    throw "Post-restore verification failed while checking alembic_version (exit code $LASTEXITCODE)."
  }
  $hasAlembic = $hasAlembicOut.Trim()
  if ($hasAlembic -eq "t") {
    $global:LASTEXITCODE = 0
    $revOut = & $psqlExe "$targetUrl" -Atc "SELECT version_num FROM alembic_version LIMIT 1;"
    if ($LASTEXITCODE -ne 0) {
      throw "Post-restore verification failed while reading alembic_version (exit code $LASTEXITCODE)."
    }
    if ($revOut) { $alembicRev = $revOut.Trim() }
  }
  Write-Host "Restore completed and verified: database=$targetDbName, public_tables=$tableCount, alembic_version=$alembicRev"
}
catch {
  $mainError = $_
  throw
}
finally {
  if ($hadEncDump) { $env:SENTINEL_ENC_DUMP = $origEncDump } else { Remove-Item Env:SENTINEL_ENC_DUMP -ErrorAction SilentlyContinue }
  if ($hadShaFile) { $env:SENTINEL_SHA_FILE = $origShaFile } else { Remove-Item Env:SENTINEL_SHA_FILE -ErrorAction SilentlyContinue }
  if ($hadTmpDump) { $env:SENTINEL_TMP_DUMP = $origTmpDump } else { Remove-Item Env:SENTINEL_TMP_DUMP -ErrorAction SilentlyContinue }
  if ($hadSqlTemp) { $env:SENTINEL_SQL_TEMP = $origSqlTemp } else { Remove-Item Env:SENTINEL_SQL_TEMP -ErrorAction SilentlyContinue }
  if ($tempDir -and (Test-Path $tempDir)) {
    try { Remove-Item -Recurse -Force -Path $tempDir -ErrorAction Stop }
    catch {
      $msg = "Failed to remove temporary directory '$tempDir': $($_.Exception.Message)"
      $cleanupErrors.Add($msg)
      Write-Warning "[CLEANUP] $msg"
    }
  }
  if ($cleanupErrors.Count -gt 0 -and $null -eq $mainError) {
    throw ("Restore cleanup failed: " + ($cleanupErrors -join " | "))
  }
}
