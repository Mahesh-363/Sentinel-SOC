<#
.SYNOPSIS
  Encrypted manual PostgreSQL backup script for Neon Free Staging.
.DESCRIPTION
  Runs pg_dump in custom format (-Fc) using $env:STAGING_DATABASE_URL and encrypts
  the output using Python cryptography.fernet ($env:BACKUP_FERNET_KEY).
  Stores encrypted .dump.enc files in var/backups/staging/ (gitignored).
#>
param(
  [string]$OutDir = "F:\Sentinel SOC\var\backups\staging"
)

$ErrorActionPreference = "Stop"

if (-not $env:STAGING_DATABASE_URL) {
  throw "Set `$env:STAGING_DATABASE_URL (with ?sslmode=require) before running."
}
if (-not $env:BACKUP_FERNET_KEY) {
  throw "Set `$env:BACKUP_FERNET_KEY (Fernet key) before running."
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$ts = Get-Date -Format "yyyyMMdd_HHmmss"
$rawDump = Join-Path $OutDir "neon_staging_$ts.dump"
$encDump = "$rawDump.enc"

$env:SENTINEL_RAW_DUMP = $rawDump
$env:SENTINEL_ENC_DUMP = $encDump
try {
  Write-Host "Running pg_dump..."
  & pg_dump "$env:STAGING_DATABASE_URL" -Fc -f "$rawDump"
  if ($LASTEXITCODE -ne 0) { throw "pg_dump failed with exit code $LASTEXITCODE" }

  Write-Host "Encrypting dump with Fernet..."
  @'
import os, pathlib
from cryptography.fernet import Fernet
f = Fernet(os.environ["BACKUP_FERNET_KEY"].encode("utf-8"))
raw = pathlib.Path(os.environ["SENTINEL_RAW_DUMP"])
enc = pathlib.Path(os.environ["SENTINEL_ENC_DUMP"])
enc.write_bytes(f.encrypt(raw.read_bytes()))
raw.unlink()
print("Encrypted backup written:", enc)
'@ | & "F:\Sentinel SOC\.venv\Scripts\python.exe" -
  if ($LASTEXITCODE -ne 0) { throw "Encryption failed with exit code $LASTEXITCODE" }
} finally {
  Remove-Item Env:SENTINEL_RAW_DUMP -ErrorAction SilentlyContinue
  Remove-Item Env:SENTINEL_ENC_DUMP -ErrorAction SilentlyContinue
  if (Test-Path $rawDump) { Remove-Item -Force $rawDump }
}
