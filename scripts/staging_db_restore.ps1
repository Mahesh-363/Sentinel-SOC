<#
.SYNOPSIS
  Decrypts and restores a Neon staging backup created by staging_db_backup.ps1.
#>
param(
  [Parameter(Mandatory = $true)]
  [string]$EncryptedDumpPath,
  [switch]$AllowInsecureLocalTest
)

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
if (-not $AllowInsecureLocalTest) {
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

$tempDump = "$EncryptedDumpPath.tmp.dump"
try {
  $env:SENTINEL_ENC_DUMP = $EncryptedDumpPath
  $env:SENTINEL_TMP_DUMP = $tempDump
  @'
import os, pathlib
from cryptography.fernet import Fernet
f = Fernet(os.environ["BACKUP_FERNET_KEY"].encode("utf-8"))
enc = pathlib.Path(os.environ["SENTINEL_ENC_DUMP"])
out = pathlib.Path(os.environ["SENTINEL_TMP_DUMP"])
out.write_bytes(f.decrypt(enc.read_bytes()))
'@ | & "F:\Sentinel SOC\.venv\Scripts\python.exe" -
  if ($LASTEXITCODE -ne 0) { throw "Decryption failed" }

  Write-Host "Restoring to staging database..."
  & pg_restore --clean --if-exists --no-owner -d "$env:STAGING_DATABASE_URL" "$tempDump"
  if ($LASTEXITCODE -ne 0) { throw "pg_restore failed with exit code $LASTEXITCODE" }
  Write-Host "Restore completed successfully."
} finally {
  Remove-Item Env:SENTINEL_ENC_DUMP -ErrorAction SilentlyContinue
  Remove-Item Env:SENTINEL_TMP_DUMP -ErrorAction SilentlyContinue
  if (Test-Path $tempDump) { Remove-Item -Force $tempDump }
}
