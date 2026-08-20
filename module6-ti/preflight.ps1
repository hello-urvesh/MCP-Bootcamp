param(
    [ValidateSet("base", "gti", "starter", "tip", "all")]
    [string]$Lab = "base"
)

$ErrorActionPreference = "Stop"
$script:Failures = 0
$ProjectRoot = $PSScriptRoot

function Write-Pass {
    param([string]$Message)
    Write-Host "[PASS] $Message" -ForegroundColor Green
}

function Write-Fail {
    param([string]$Message)
    Write-Host "[FAIL] $Message" -ForegroundColor Red
    $script:Failures++
}

function Convert-ToVersion {
    param([string]$Text)

    $match = [regex]::Match($Text, "\d+\.\d+(?:\.\d+)?")
    if (-not $match.Success) {
        throw "No semantic version found in: $Text"
    }

    $value = $match.Value
    if (($value.Split(".")).Count -eq 2) {
        $value = "$value.0"
    }
    return [version]$value
}

function Test-CommandVersion {
    param(
        [string]$Label,
        [string]$Command,
        [string[]]$Arguments,
        [version]$Minimum
    )

    if (-not (Get-Command $Command -ErrorAction SilentlyContinue)) {
        Write-Fail "$Label is not installed or is not available in PATH."
        return
    }

    try {
        $output = (& $Command @Arguments 2>&1 | Out-String).Trim()
        if ($LASTEXITCODE -ne 0) {
            Write-Fail "$Label returned an error: $output"
            return
        }

        $detected = Convert-ToVersion $output
        if ($detected -lt $Minimum) {
            Write-Fail "$Label $detected is below the required version $Minimum."
            return
        }

        Write-Pass "$Label $detected meets the required version $Minimum."
    }
    catch {
        Write-Fail "$Label check failed: $($_.Exception.Message)"
    }
}

function Get-DotEnvValue {
    param([string]$Name)

    $envPath = Join-Path $ProjectRoot ".env"
    if (-not (Test-Path $envPath)) {
        return $null
    }

    foreach ($line in Get-Content $envPath) {
        if ($line -match "^\s*$([regex]::Escape($Name))\s*=(.*)$") {
            return $Matches[1].Trim().Trim('"').Trim("'")
        }
    }
    return $null
}

function Test-Secret {
    param([string]$Name)

    $value = Get-DotEnvValue $Name
    if ([string]::IsNullOrWhiteSpace($value) -or $value -match "replace|your_|example") {
        Write-Fail "$Name is missing or still contains a placeholder in .env."
        return
    }
    Write-Pass "$Name is configured in .env."
}

Write-Host "Module 6 preflight for lab: $Lab"
Write-Host ""

if ($PSVersionTable.PSVersion -lt [version]"5.1.0") {
    Write-Fail "PowerShell $($PSVersionTable.PSVersion) is below the required version 5.1.0."
}
else {
    Write-Pass "PowerShell $($PSVersionTable.PSVersion) meets the required version 5.1.0."
}

Test-CommandVersion "Docker Engine" "docker" @("version", "--format", "{{.Server.Version}}") ([version]"24.0.0")
Test-CommandVersion "Docker Compose" "docker" @("compose", "version", "--short") ([version]"2.20.0")
Test-CommandVersion "Node.js" "node" @("--version") ([version]"22.19.0")
Test-CommandVersion "npm" "npm" @("--version") ([version]"10.0.0")
Test-CommandVersion "npx" "npx" @("--version") ([version]"10.0.0")

if ($Lab -ne "base") {
    $composePath = Join-Path $ProjectRoot "compose.yaml"
    if (-not (Test-Path $composePath)) {
        Write-Fail "compose.yaml is missing from $ProjectRoot."
    }
    else {
        try {
            Push-Location $ProjectRoot
            docker compose config --quiet
            if ($LASTEXITCODE -eq 0) {
                Write-Pass "compose.yaml is valid."
            }
            else {
                Write-Fail "docker compose config reported an invalid Compose file."
            }
        }
        catch {
            Write-Fail "Compose validation failed: $($_.Exception.Message)"
        }
        finally {
            Pop-Location
        }
    }
}

if ($Lab -in @("gti", "starter", "tip", "all")) {
    Test-Secret "VIRUSTOTAL_API_KEY"
}

if ($Lab -in @("tip", "all")) {
    Test-Secret "ABUSEIPDB_API_KEY"
    Test-Secret "OTX_API_KEY"
}

Write-Host ""
if ($script:Failures -gt 0) {
    Write-Host "Preflight failed with $script:Failures issue(s). Stop here and fix every failure." -ForegroundColor Red
    exit 1
}

Write-Host "Preflight passed. The selected lab can start." -ForegroundColor Green
exit 0