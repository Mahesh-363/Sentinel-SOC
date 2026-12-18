#Requires -Version 5.1
<#
.SYNOPSIS
  Secure Windows PowerShell 5.1 execution wrapper for scripts/provision_pg17_roles.sql.
.DESCRIPTION
  Strictly validates the approved Supabase staging Session Pooler target before
  connecting, prompts for hidden SecureString credentials, validates role password
  transport safety for psql \set (rejecting backslashes, single quotes, control
  characters, and non-ASCII characters while allowing empty passwords on reruns),
  preserves/restores PGPASSWORD, and cleans up all temporary credentials.
  Use -Stage2Only to run only Stage 2 (sentinel_migrator default privileges) without
  rerunning Stage 1.
#>
param(
    [switch]$Stage2Only
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Approved staging target constants (never allow production or any other project)
$expectedProjectRef = 'ribcfxlaeddfkvghsbpy'
$expectedHost       = 'aws-1-ap-south-1.pooler.supabase.com'
$expectedUsername   = "postgres.$expectedProjectRef"
$expectedDatabase   = 'postgres'
$expectedPort       = 5432
$expectedSslMode    = 'require'

$sqlScriptPath = Join-Path $PSScriptRoot 'provision_pg17_roles.sql'
if (-not (Test-Path -LiteralPath $sqlScriptPath)) {
    throw "SAFETY BLOCK: Required SQL script not found at '$sqlScriptPath'."
}

function Test-ApprovedStagingUri {
    param([AllowEmptyString()][string]$RawUri)

    if ([string]::IsNullOrWhiteSpace($RawUri)) {
        throw 'SAFETY BLOCK: No staging URI provided.'
    }

    $trimmedUri = $RawUri.Trim()
    try {
        $uriBuilder = [System.UriBuilder]$trimmedUri
    } catch {
        throw 'SAFETY BLOCK: Invalid URI format.'
    }

    $scheme = if ($null -ne $uriBuilder.Scheme) { $uriBuilder.Scheme.Trim().ToLowerInvariant() } else { '' }
    if ($scheme -ne 'postgres' -and $scheme -ne 'postgresql') {
        throw 'SAFETY BLOCK: URI scheme must be postgres or postgresql.'
    }
    if (-not [string]::IsNullOrEmpty($uriBuilder.Password)) {
        throw 'SAFETY BLOCK: URI must NOT contain an embedded password. Use the hidden prompt.'
    }
    if ($uriBuilder.UserName -cne $expectedUsername) {
        throw "SAFETY BLOCK: Username mismatch. Expected '$expectedUsername'."
    }
    if ($uriBuilder.Host.ToLowerInvariant() -ne $expectedHost) {
        throw "SAFETY BLOCK: Host mismatch. Expected '$expectedHost'."
    }
    if ($uriBuilder.Port -ne $expectedPort) {
        throw "SAFETY BLOCK: Port mismatch. Expected '$expectedPort'."
    }

    $normalizedPath = if ($null -ne $uriBuilder.Path) { $uriBuilder.Path.TrimEnd('/') } else { '' }
    if ($normalizedPath -cne "/$expectedDatabase") {
        throw "SAFETY BLOCK: Database mismatch. Expected '/$expectedDatabase'."
    }
    if (-not [string]::IsNullOrEmpty($uriBuilder.Fragment)) {
        throw 'SAFETY BLOCK: URI fragments are not permitted.'
    }

    $queryText  = $uriBuilder.Query.TrimStart('?')
    $queryPairs = @()
    if (-not [string]::IsNullOrWhiteSpace($queryText)) {
        $queryPairs = @($queryText -split '&')
    }
    if ($queryPairs.Count -ne 1 -or $queryPairs[0] -cne "sslmode=$expectedSslMode") {
        throw "SAFETY BLOCK: Query must be exactly '?sslmode=$expectedSslMode'."
    }

    return $uriBuilder.Uri.AbsoluteUri
}

# 1. Obtain and strictly validate passwordless staging URI before any connection
$rawUri = $env:STAGING_POSTGRES_URL
if ([string]::IsNullOrWhiteSpace($rawUri)) {
    $rawUri = Read-Host -Prompt 'Enter passwordless staging Session Pooler URI'
}
$validatedUri = Test-ApprovedStagingUri -RawUri $rawUri

# 2. Secure credential handling with guaranteed cleanup and PGPASSWORD restoration
$hadPgPassword  = Test-Path Env:PGPASSWORD
$prevPgPassword = if ($hadPgPassword) { $env:PGPASSWORD } else { $null }

$secAdmin    = $null
$secRuntime  = $null
$secMigrator = $null
$secWorker   = $null
$plainAdmin = $plainRuntime = $plainMigrator = $plainWorker = $null
$stdinPayload = $null

function ConvertFrom-SecureToPlain {
    param([Parameter(Mandatory)][Security.SecureString]$Secret)
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secret)
    try {
        return [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
    } finally {
        if ($bstr -ne [IntPtr]::Zero) {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }
}

function Get-MigratorStagingUri {
    param([Parameter(Mandatory)][string]$ValidatedAdminUri)

    $ub = [System.UriBuilder]$ValidatedAdminUri
    $ub.UserName = "sentinel_migrator.$expectedProjectRef"
    $ub.Password = ''
    return $ub.Uri.AbsoluteUri
}

function Test-SafePsqlSetPassword {
    param([AllowEmptyString()][string]$Password)
    # Empty string is allowed on reruns (preserves existing role password via NULLIF in SQL).
    # Otherwise, require printable ASCII (0x20-0x7E) without single quotes (') or backslashes (\),
    # because psql single-quoted \set arguments interpret backslash escapes and PowerShell 5.1
    # defaults $OutputEncoding to ASCII.
    if ($null -eq $Password) { return $true }
    return ($Password -match '^[\x20-\x7E]*$' -and $Password -notmatch "['\\]")
}

function Invoke-PsqlStdin {
    param(
        [Parameter(Mandatory)][string]$ConnectionUri,
        [Parameter(Mandatory)][string]$Payload,
        [Parameter(Mandatory)][string]$StageLabel
    )

    $global:LASTEXITCODE = 0
    $Payload | & psql -X -v ON_ERROR_STOP=1 -d $ConnectionUri --no-psqlrc
    $exitCode = $LASTEXITCODE
    if ($null -eq $exitCode -or $exitCode -ne 0) {
        throw "$StageLabel failed with exit code $exitCode."
    }
}

$stage2Payload = $null
try {
    if (-not $Stage2Only) {
        $secAdmin    = Read-Host -AsSecureString -Prompt 'Enter staging postgres password (hidden)'
        $secRuntime  = Read-Host -AsSecureString -Prompt 'Enter sentinel_runtime password (hidden; empty to keep existing on re-run)'
        $secMigrator = Read-Host -AsSecureString -Prompt 'Enter sentinel_migrator password (hidden; required on initial run or to apply default privileges)'
        $secWorker   = Read-Host -AsSecureString -Prompt 'Enter sentinel_worker password (hidden; empty to keep existing on re-run)'

        $plainAdmin    = ConvertFrom-SecureToPlain -Secret $secAdmin
        $plainRuntime  = ConvertFrom-SecureToPlain -Secret $secRuntime
        $plainMigrator = ConvertFrom-SecureToPlain -Secret $secMigrator
        $plainWorker   = ConvertFrom-SecureToPlain -Secret $secWorker

        if ([string]::IsNullOrEmpty($plainAdmin)) {
            throw 'SAFETY BLOCK: Staging postgres password cannot be empty.'
        }

        foreach ($pw in @($plainRuntime, $plainMigrator, $plainWorker)) {
            if (-not (Test-SafePsqlSetPassword -Password $pw)) {
                throw 'SAFETY BLOCK: Role passwords must be empty (rerun only) or contain only printable ASCII characters (0x20-0x7E) without single quotes ('') or backslashes (\).'
            }
        }

        # Stage 1: Role provisioning & schema/object grants as postgres.ribcfxlaeddfkvghsbpy
        $env:PGPASSWORD = $plainAdmin
        $plainAdmin = $null

        $psqlScriptRef = $sqlScriptPath.Replace('\', '/')
        $stdinPayload = @(
            "\set runtime_password '$plainRuntime'"
            "\set migrator_password '$plainMigrator'"
            "\set worker_password '$plainWorker'"
            "\i '$psqlScriptRef'"
        ) -join "`n"

        $plainRuntime = $plainWorker = $null

        Invoke-PsqlStdin -ConnectionUri $validatedUri -Payload $stdinPayload -StageLabel 'Stage 1 (role provisioning as postgres)'
        $stdinPayload = $null
    } else {
        $secMigrator   = Read-Host -AsSecureString -Prompt 'Enter sentinel_migrator password (hidden; Stage 2 recovery only)'
        $plainMigrator = ConvertFrom-SecureToPlain -Secret $secMigrator
    }

    # Stage 2: Apply sentinel_migrator's own default privileges on a separate sentinel_migrator connection
    if ([string]::IsNullOrEmpty($plainMigrator)) {
        $prefix = if ($Stage2Only) { 'STAGE 2 ABORTED' } else { 'STAGE 2 INCOMPLETE: Role provisioning committed as postgres, but' }
        throw "$prefix sentinel_migrator password was empty so default-privilege configuration did NOT run. Re-run with the sentinel_migrator password to complete setup."
    }

    $migratorUri = Get-MigratorStagingUri -ValidatedAdminUri $validatedUri
    $env:PGPASSWORD = $plainMigrator
    $plainMigrator = $null

    $stage2Payload = @(
        '\set ON_ERROR_STOP on'
        'BEGIN;'
        'ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;'
        'ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON FUNCTIONS FROM PUBLIC;'
        'ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM PUBLIC;'
        'ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM PUBLIC;'
        'ALTER DEFAULT PRIVILEGES REVOKE ALL ON TABLES FROM PUBLIC;'
        'ALTER DEFAULT PRIVILEGES REVOKE ALL ON SEQUENCES FROM PUBLIC;'
        'DO $$'
        'DECLARE'
        '  v_diag       text;'
        '  v_bad_grants text;'
        'BEGIN'
        '  IF NOT EXISTS ('
        '    SELECT 1'
        '    FROM pg_default_acl d'
        '    JOIN pg_roles r ON r.oid = d.defaclrole'
        "    WHERE r.rolname = 'sentinel_migrator'"
        '      AND d.defaclnamespace = 0'
        "      AND d.defaclobjtype = 'f'"
        '  ) THEN'
        '    SELECT COALESCE(string_agg('
        "      format('role=%s ns=%s type=%s acl=%s',"
        '        r.rolname,'
        "        COALESCE(n.nspname, 'global(0)'),"
        '        d.defaclobjtype::text,'
        "        COALESCE(d.defaclacl::text, '<null>')),"
        "      '; '), '<none>')"
        '    INTO v_diag'
        '    FROM pg_default_acl d'
        '    JOIN pg_roles r ON r.oid = d.defaclrole'
        '    LEFT JOIN pg_namespace n ON n.oid = d.defaclnamespace'
        "    WHERE r.rolname = 'sentinel_migrator';"
        "    RAISE EXCEPTION 'FAIL CLOSED: sentinel_migrator global function default ACL (ns=0, type=f) missing (current_user=%, pg_default_acl=%).', current_user, v_diag;"
        '  END IF;'
        ''
        '  SELECT string_agg('
        "    format('%s:%s:%s:%s',"
        "      COALESCE(n.nspname, 'global(0)'),"
        '      d.defaclobjtype::text,'
        "      CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(acl.grantee)::text END,"
        '      acl.privilege_type::text),'
        "    ', ')"
        '  INTO v_bad_grants'
        '  FROM pg_default_acl d'
        '  JOIN pg_roles r ON r.oid = d.defaclrole'
        '  LEFT JOIN pg_namespace n ON n.oid = d.defaclnamespace'
        '  CROSS JOIN LATERAL aclexplode(d.defaclacl) AS acl'
        "  WHERE r.rolname = 'sentinel_migrator'"
        "    AND (d.defaclnamespace = 0 OR n.nspname = 'public')"
        '    AND (acl.grantee = 0 OR acl.grantee <> d.defaclrole);'
        ''
        '  IF v_bad_grants IS NOT NULL THEN'
        "    RAISE EXCEPTION 'FAIL CLOSED: Unexpected default ACL grants for sentinel_migrator: %', v_bad_grants;"
        '  END IF;'
        'END $$;'
        'COMMIT;'
    ) -join "`n"

    try {
        Invoke-PsqlStdin -ConnectionUri $migratorUri -Payload $stage2Payload -StageLabel 'Stage 2 (sentinel_migrator default privileges)'
    } catch {
        $stageNote = if ($Stage2Only) { 'Stage 2-only recovery failed' } else { 'Role provisioning committed as postgres, but sentinel_migrator default-privilege configuration did NOT complete' }
        throw "STAGE 2 FAILED: $stageNote ($($_.Exception.Message)). Re-run with -Stage2Only and the sentinel_migrator password before running verify_pg17_roles.ps1."
    } finally {
        $stage2Payload = $null
    }

    if ($Stage2Only) {
        Write-Host '[PASS] Stage 2-only recovery (sentinel_migrator default privileges) completed.' -ForegroundColor Green
    } else {
        Write-Host '[PASS] Stage 1 (role provisioning) and Stage 2 (sentinel_migrator default privileges) completed.' -ForegroundColor Green
    }
} finally {
    $plainAdmin = $plainRuntime = $plainMigrator = $plainWorker = $null
    $stdinPayload = $null
    $stage2Payload = $null

    foreach ($s in @($secAdmin, $secRuntime, $secMigrator, $secWorker)) {
        if ($null -ne $s) { $s.Dispose() }
    }
    $secAdmin = $secRuntime = $secMigrator = $secWorker = $null

    if ($hadPgPassword) {
        $env:PGPASSWORD = $prevPgPassword
    } else {
        Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
    }
    $prevPgPassword = $null
}
