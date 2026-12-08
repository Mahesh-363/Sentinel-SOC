<#
.SYNOPSIS
  Safe, offline Phase 3G staging preflight validation script for Sentinel SOC.
.DESCRIPTION
  Validates staging environment variables, Supabase session-pooler URI format,
  staging project reference isolation, and secret hygiene WITHOUT connecting to
  any database, executing migrations, or printing secret values.

  Explicitly rejects the configured forbidden production Supabase project reference
  via FORBIDDEN_PRODUCTION_PROJECT_REF (fail-closed if unset).
#>
[CmdletBinding()]
param(
  [string]$ExpectedStagingRef = $env:STAGING_SUPABASE_PROJECT_REF,
  [string]$ForbiddenProductionRef = $env:FORBIDDEN_PRODUCTION_PROJECT_REF,
  [switch]$MigrationOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ProductionProjectRef = if ($ForbiddenProductionRef) { $ForbiddenProductionRef.Trim() } else { "" }
$failures = New-Object System.Collections.Generic.List[string]
$warnings = New-Object System.Collections.Generic.List[string]
$discoveredRefs = New-Object System.Collections.Generic.List[string]

function Add-Failure {
  param([string]$Message)
  $failures.Add($Message)
  Write-Host "[FAIL] $Message" -ForegroundColor Red
}

function Add-Warning {
  param([string]$Message)
  $warnings.Add($Message)
  Write-Host "[WARN] $Message" -ForegroundColor Yellow
}

function Add-Pass {
  param([string]$Message)
  Write-Host "[PASS] $Message" -ForegroundColor Green
}

function Get-RedactedUrl {
  param([string]$Url)
  if (-not $Url) { return "<unset>" }
  return ($Url -replace "(?i)(postgresql(?:\+psycopg2)?://)([^:@/]+)(?::[^@/]+)?@", '$1<user>:***@')
}

function Test-ProdRefLeak {
  param(
    [string]$Name,
    [string]$Value
  )
  if ($ProductionProjectRef -and $Value -and $Value -match [regex]::Escape($ProductionProjectRef)) {
    Add-Failure "$Name references the forbidden production project ID. Staging MUST NOT target production."
    return $true
  }
  return $false
}

function Test-SupabaseSessionPoolerUrl {
  param(
    [string]$VarName,
    [string]$RawValue,
    [switch]$RequirePasswordless,
    [switch]$AllowPsycopg2Scheme,
    [switch]$Required
  )

  if (-not $RawValue -or -not $RawValue.Trim()) {
    if ($Required) {
      Add-Failure "$VarName is UNSET."
    } else {
      Add-Warning "$VarName is UNSET (required for later gates)."
    }
    return
  }

  $val = $RawValue.Trim()
  if (Test-ProdRefLeak -Name $VarName -Value $val) { return }

  if ($val -match "(?i)sqlite|\.db($|\?)") {
    Add-Failure "$VarName uses SQLite/local .db; staging requires remote Supabase PostgreSQL 17."
    return
  }

  $schemePattern = if ($AllowPsycopg2Scheme) { "^postgresql(\+psycopg2)?://" } else { "^postgresql://" }
  if ($val -notmatch $schemePattern) {
    $expectedScheme = if ($AllowPsycopg2Scheme) { "postgresql:// or postgresql+psycopg2://" } else { "postgresql://" }
    Add-Failure "$VarName must start with $expectedScheme (got redacted: $(Get-RedactedUrl $val))."
    return
  }

  $uriText = $val -replace "^postgresql\+psycopg2://", "postgresql://"
  try {
    $uri = [System.Uri]$uriText
  } catch {
    Add-Failure "$VarName is not a valid URI."
    return
  }

  $hostName = $uri.Host
  if (-not $hostName -or $hostName -match "^(localhost|127\.0\.0\.1|\[::1\])$") {
    Add-Failure "$VarName targets localhost/loopback ('$hostName'); staging must target a remote Supabase host."
    return
  }

  if ($hostName -notmatch "(?i)\.pooler\.supabase\.com$") {
    Add-Warning "$VarName host '$hostName' is not a standard '*.pooler.supabase.com' session-pooler host."
  }

  $port = if ($uri.IsDefaultPort) { 5432 } else { $uri.Port }
  if ($port -eq 6543) {
    Add-Failure "$VarName uses port 6543 (transaction pooler). Session-pooler port 5432 is required for SET ROLE, pg_dump, and Alembic."
    return
  }
  if ($port -ne 5432) {
    Add-Failure "$VarName uses port $port; expected session-pooler port 5432."
    return
  }

  if ($val -notmatch "(?i)(?:^|[?&])sslmode=(require|verify-ca|verify-full)(?:&|$)") {
    Add-Failure "$VarName must specify ?sslmode=require (or verify-ca / verify-full)."
    return
  }

  $userInfo = $uri.UserInfo
  if (-not $userInfo) {
    Add-Failure "$VarName is missing username (expected <role>.<staging_project_ref>)."
    return
  }

  $hasPassword = $userInfo -match ":"
  if ($RequirePasswordless -and $hasPassword) {
    Add-Failure "$VarName must NOT embed a password (rehearsal script prompts interactively)."
    return
  }
  if (-not $RequirePasswordless -and -not $hasPassword) {
    Add-Failure "$VarName is missing an embedded password for runtime/migration/backup authentication."
    return
  }

  $userPart = [System.Uri]::UnescapeDataString(($userInfo -split ":", 2)[0])
  if ($userPart -match "^([A-Za-z_][A-Za-z0-9_]*)\.([a-z0-9]{20})$") {
    $roleName = $Matches[1]
    $projRef = $Matches[2]
    if ($ProductionProjectRef -and $projRef -eq $ProductionProjectRef) {
      Add-Failure "$VarName project ref matches the forbidden PRODUCTION project."
      return
    }
    $discoveredRefs.Add($projRef)
    Add-Pass "$VarName validated (role=$roleName, ref=$projRef, host=$hostName, port=$port, tls=ok)."
  } else {
    Add-Warning "$VarName username '$userPart' does not match '<role>.<20-char-project-ref>' format."
  }
}

Write-Host "=== Sentinel SOC Phase 3G Staging Preflight Validation (Offline) ==="

if (-not $ProductionProjectRef) {
  Add-Failure "FORBIDDEN_PRODUCTION_PROJECT_REF is UNSET (fail-closed: configure the production project reference guard before running staging preflight)."
} elseif ($ProductionProjectRef -notmatch "^[a-z0-9]{20}$") {
  Add-Failure "FORBIDDEN_PRODUCTION_PROJECT_REF must be a valid 20-char lowercase alphanumeric Supabase project reference."
} else {
  Add-Pass "FORBIDDEN_PRODUCTION_PROJECT_REF guard is configured (value redacted)."
}

if ($ExpectedStagingRef) {
  $ExpectedStagingRef = $ExpectedStagingRef.Trim()
  if ($ProductionProjectRef -and $ExpectedStagingRef -eq $ProductionProjectRef) {
    Add-Failure "STAGING_SUPABASE_PROJECT_REF equals the forbidden production project ID."
  } elseif ($ExpectedStagingRef -notmatch "^[a-z0-9]{20}$") {
    Add-Warning "STAGING_SUPABASE_PROJECT_REF '$ExpectedStagingRef' does not match standard 20-char lowercase alphanumeric Supabase ref."
  } else {
    $discoveredRefs.Add($ExpectedStagingRef)
    Add-Pass "STAGING_SUPABASE_PROJECT_REF is set and distinct from production ($ExpectedStagingRef)."
  }
}

# 1. Database / Pooler URLs
if ($MigrationOnly) {
  if ($env:DATABASE_URL -and $env:DATABASE_URL.Trim()) {
    Add-Failure "SAFETY BLOCK: DATABASE_URL must NOT be set during migration-only CI runs."
  } else {
    Add-Pass "DATABASE_URL is UNSET (runtime credentials isolated from migration job)."
  }
  Test-SupabaseSessionPoolerUrl -VarName "MIGRATION_DATABASE_URL" -RawValue $env:MIGRATION_DATABASE_URL -AllowPsycopg2Scheme -Required
} else {
  Test-SupabaseSessionPoolerUrl -VarName "SUPABASE_POOLER_URL" -RawValue $env:SUPABASE_POOLER_URL -RequirePasswordless -Required
  Test-SupabaseSessionPoolerUrl -VarName "DATABASE_URL" -RawValue $env:DATABASE_URL -AllowPsycopg2Scheme
  Test-SupabaseSessionPoolerUrl -VarName "MIGRATION_DATABASE_URL" -RawValue $env:MIGRATION_DATABASE_URL -AllowPsycopg2Scheme
  Test-SupabaseSessionPoolerUrl -VarName "STAGING_DATABASE_URL" -RawValue $env:STAGING_DATABASE_URL
}

# 2. Cross-URL project ref consistency
$uniqueRefs = @($discoveredRefs | Select-Object -Unique)
if ($uniqueRefs.Count -gt 1) {
  Add-Failure "Inconsistent staging project references detected across variables: $($uniqueRefs -join ', ')."
} elseif ($uniqueRefs.Count -eq 1) {
  Add-Pass "All configured staging references resolve consistently to isolated project '$($uniqueRefs[0])' (distinct from forbidden production ref)."
}

if (-not $MigrationOnly) {
  # 3. Backup encryption key (BACKUP_FERNET_KEY)
  if (-not $env:BACKUP_FERNET_KEY -or -not $env:BACKUP_FERNET_KEY.Trim()) {
    Add-Failure "BACKUP_FERNET_KEY is UNSET."
  } else {
    $repoRoot = Split-Path -Parent $PSScriptRoot
    $venvPython = Join-Path $repoRoot ".venv\Scripts\python.exe"
    $pyExe = if (Test-Path $venvPython) { $venvPython } else { "python" }
    @'
import os, sys
from cryptography.fernet import Fernet
try:
    Fernet(os.environ["BACKUP_FERNET_KEY"].strip().encode("utf-8"))
except Exception:
    sys.exit(1)
'@ | & $pyExe -
    if ($LASTEXITCODE -ne 0) {
      Add-Failure "BACKUP_FERNET_KEY is not a valid Fernet key."
    } else {
      Add-Pass "BACKUP_FERNET_KEY is valid Fernet format (value not printed)."
    }
  }
}

# 4. Application staging security env vars (G4/G5/G7)
$envName = ($env:ENVIRONMENT)
if (-not $envName) {
  if ($MigrationOnly) {
    Add-Failure "ENVIRONMENT is UNSET (must be 'production' for CI migration guardrails)."
  } else {
    Add-Warning "ENVIRONMENT is UNSET (should be 'production' for staging verification)."
  }
} elseif ($envName.Trim().ToLower() -in @("development", "dev", "test", "testing", "local")) {
  if ($MigrationOnly) {
    Add-Failure "ENVIRONMENT='$envName' is a dev/test mode; CI migrations must use ENVIRONMENT=production."
  } else {
    Add-Warning "ENVIRONMENT='$envName' is a dev/test mode; staging should use ENVIRONMENT=production."
  }
} else {
  Add-Pass "ENVIRONMENT='$envName' enforces non-development guardrails."
}

if ($MigrationOnly) {
  Write-Host ""
  Write-Host "Summary: $($failures.Count) failure(s), $($warnings.Count) warning(s)."
  if ($failures.Count -gt 0) {
    Write-Host "PREFLIGHT STATUS: BLOCKED" -ForegroundColor Red
    exit 1
  }
  Write-Host "PREFLIGHT STATUS: READY (offline migration-only checks passed; no database connection made)" -ForegroundColor Green
  exit 0
}

if (-not $env:SECRET_KEY -or $env:SECRET_KEY.Trim().Length -lt 32) {
  Add-Warning "SECRET_KEY is unset or shorter than 32 characters (required for G5/G7 app boot in production mode)."
} else {
  Add-Pass "SECRET_KEY is set (>= 32 chars, value not printed)."
}

$encKey = if ($env:SECRETS_ENCRYPTION_KEY) { $env:SECRETS_ENCRYPTION_KEY } else { $env:ENCRYPTION_KEY }
if (-not $encKey -or -not $encKey.Trim()) {
  Add-Warning "SECRETS_ENCRYPTION_KEY (or ENCRYPTION_KEY) is UNSET (required for G5/G7 app boot)."
} else {
  Add-Pass "SECRETS_ENCRYPTION_KEY is set (value not printed)."
}

if (-not $env:INITIAL_ADMIN_PASSWORD -or $env:INITIAL_ADMIN_PASSWORD.Trim().Length -lt 16) {
  Add-Warning "INITIAL_ADMIN_PASSWORD is unset or shorter than 16 characters (required for G5/G7 app boot in production mode)."
} else {
  Add-Pass "INITIAL_ADMIN_PASSWORD is set (>= 16 chars, value not printed)."
}

Write-Host ""
Write-Host "Summary: $($failures.Count) failure(s), $($warnings.Count) warning(s)."
if ($failures.Count -gt 0) {
  Write-Host "PREFLIGHT STATUS: BLOCKED" -ForegroundColor Red
  exit 1
}
Write-Host "PREFLIGHT STATUS: READY (offline checks passed; no database connection made)" -ForegroundColor Green
exit 0
