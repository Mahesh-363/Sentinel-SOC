<#
.SYNOPSIS
  Encrypted manual PostgreSQL backup script for Neon Staging.
.DESCRIPTION
  Runs pg_dump in custom format (-Fc) using $env:STAGING_DATABASE_URL, encrypts
  the output with Fernet ($env:BACKUP_FERNET_KEY), writes a SHA-256 checksum,
  and verifies the encrypted archive by decrypting it into an ACL-restricted
  temporary directory and running pg_restore --list.
  Stores encrypted .dump.enc and .sha256 files in var/backups/staging/ (gitignored).
#>
param(
  [string]$OutDir = "F:\Sentinel SOC\var\backups\staging",
  [switch]$AllowInsecureLocalTest
)

$ErrorActionPreference = "Stop"

if (-not $env:STAGING_DATABASE_URL) {
  throw "Set `$env:STAGING_DATABASE_URL (with ?sslmode=require) before running."
}
$targetUrl = $env:STAGING_DATABASE_URL.Trim()
if ($targetUrl -match "(?i)sqlite|\.db($|\?)") {
  throw "SAFETY BLOCK: Refusing to back up a SQLite/local .db target."
}
if (-not $AllowInsecureLocalTest) {
  if ($targetUrl -match "(?i)@(localhost|127\.0\.0\.1|\[::1\])[:/]") {
    throw "SAFETY BLOCK: Refusing localhost backup without -AllowInsecureLocalTest."
  }
  if ($targetUrl -notmatch "(?i)sslmode=require") {
    throw "SAFETY BLOCK: STAGING_DATABASE_URL must include sslmode=require for remote backups."
  }
}
if (-not $env:BACKUP_FERNET_KEY) {
  throw "Set `$env:BACKUP_FERNET_KEY (Fernet key) before running."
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

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$ts = Get-Date -Format "yyyyMMdd_HHmmss"
$encDump = Join-Path $OutDir "neon_staging_$ts.dump.enc"
$shaFile = "$encDump.sha256"

$tempDir = Join-Path $env:TEMP ("sentinel_backup_" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tempDir | Out-Null
$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
& icacls $tempDir /inheritance:r /grant:r "${currentUser}:(OI)(CI)F" | Out-Null

$rawDump = Join-Path $tempDir "raw.dump"
$verifyDump = Join-Path $tempDir "verify.dump"

$env:SENTINEL_RAW_DUMP = $rawDump
$env:SENTINEL_ENC_DUMP = $encDump
$env:SENTINEL_VERIFY_DUMP = $verifyDump
$env:SENTINEL_SHA_FILE = $shaFile

$accepted = $false
try {
  Write-Host "Running pg_dump (-Fc)..."
  & pg_dump "$targetUrl" -Fc -f "$rawDump"
  if ($LASTEXITCODE -ne 0) { throw "pg_dump failed with exit code $LASTEXITCODE" }
  if (-not (Test-Path $rawDump) -or (Get-Item $rawDump).Length -eq 0) {
    throw "pg_dump produced an empty or missing archive."
  }

  Write-Host "Encrypting archive with Fernet and writing SHA-256 checksum..."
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
'@ | & $pythonExe -
  if ($LASTEXITCODE -ne 0) { throw "Encryption or checksum generation failed with exit code $LASTEXITCODE" }

  Write-Host "Verifying SHA-256 checksum and decrypting archive for pg_restore --list..."
  @'
import hashlib, os, pathlib
from cryptography.fernet import Fernet

enc = pathlib.Path(os.environ["SENTINEL_ENC_DUMP"])
sha_path = pathlib.Path(os.environ["SENTINEL_SHA_FILE"])
verify = pathlib.Path(os.environ["SENTINEL_VERIFY_DUMP"])
f = Fernet(os.environ["BACKUP_FERNET_KEY"].strip().encode("utf-8"))

expected_hash = sha_path.read_text(encoding="utf-8").strip().split()[0].lower()
actual_hash = hashlib.sha256(enc.read_bytes()).hexdigest().lower()
if expected_hash != actual_hash:
    raise SystemExit("Checksum verification failed for encrypted backup.")

verify.write_bytes(f.decrypt(enc.read_bytes()))
'@ | & $pythonExe -
  if ($LASTEXITCODE -ne 0) { throw "Backup checksum or decryption verification failed." }

  $tocLines = & pg_restore --list "$verifyDump" 2>&1
  if ($LASTEXITCODE -ne 0) {
    throw "pg_restore --list verification failed with exit code $LASTEXITCODE"
  }
  $entryCount = ($tocLines | Where-Object { $_ -and -not $_.ToString().TrimStart().StartsWith(";") }).Count
  if ($entryCount -le 0) {
    throw "pg_restore --list reported 0 archive entries."
  }

  $accepted = $true
  Write-Host "Verified encrypted backup: $encDump ($entryCount TOC entries)"
  Write-Host "Verified SHA-256 checksum: $shaFile"
} finally {
  Remove-Item Env:SENTINEL_RAW_DUMP -ErrorAction SilentlyContinue
  Remove-Item Env:SENTINEL_ENC_DUMP -ErrorAction SilentlyContinue
  Remove-Item Env:SENTINEL_VERIFY_DUMP -ErrorAction SilentlyContinue
  Remove-Item Env:SENTINEL_SHA_FILE -ErrorAction SilentlyContinue
  if (Test-Path $tempDir) { Remove-Item -Recurse -Force $tempDir -ErrorAction SilentlyContinue }
  if (-not $accepted) {
    if (Test-Path $encDump) { Remove-Item -Force $encDump -ErrorAction SilentlyContinue }
    if (Test-Path $shaFile) { Remove-Item -Force $shaFile -ErrorAction SilentlyContinue }
  }
}
