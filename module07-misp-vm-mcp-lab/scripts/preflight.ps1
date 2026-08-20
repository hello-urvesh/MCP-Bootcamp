$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Stop-Lab([string]$Message) {
    Write-Error "FAIL: $Message"
    exit 1
}

function Confirm-Lab([string]$Message) {
    Write-Host "PASS: $Message"
}

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$EnvFile = Join-Path $ProjectRoot ".env"

if (-not (Test-Path -LiteralPath $EnvFile)) {
    Stop-Lab "Missing .env. Copy .env.example to .env and enter the MISP values first"
}

foreach ($Line in Get-Content -LiteralPath $EnvFile) {
    $CleanLine = $Line.Trim()
    if ($CleanLine.Length -eq 0 -or $CleanLine.StartsWith("#") -or -not $CleanLine.Contains("=")) {
        continue
    }
    $Separator = $CleanLine.IndexOf("=")
    $Name = $CleanLine.Substring(0, $Separator).Trim()
    $Value = $CleanLine.Substring($Separator + 1).Trim().Trim('"').Trim("'")
    if ($Name -notmatch '^[A-Za-z_][A-Za-z0-9_]*$') {
        Stop-Lab "Invalid environment variable name in .env: $Name"
    }
    [Environment]::SetEnvironmentVariable($Name, $Value, "Process")
}
Confirm-Lab "loaded configuration from .env"

$PythonCommand = $null
$PythonPrefix = @()
if (Get-Command py -ErrorAction SilentlyContinue) {
    & py -3.14 -c "import sys; raise SystemExit(0 if sys.version_info[:2] == (3, 14) else 1)" 2>$null
    if ($LASTEXITCODE -eq 0) {
        $PythonCommand = "py"
        $PythonPrefix = @("-3.14")
    }
}
if ($null -eq $PythonCommand -and (Get-Command python -ErrorAction SilentlyContinue)) {
    & python -c "import sys; raise SystemExit(0 if sys.version_info[:2] == (3, 14) else 1)" 2>$null
    if ($LASTEXITCODE -eq 0) {
        $PythonCommand = "python"
    }
}
if ($null -eq $PythonCommand) {
    Stop-Lab "Python 3.14 was not found. Install Python 3.14 and include the Python launcher"
}
$PythonVersion = (& $PythonCommand @PythonPrefix -c "import platform; print(platform.python_version())").Trim()
Confirm-Lab "compatible Python $PythonVersion"

& $PythonCommand @PythonPrefix -m uv --version 1>$null 2>$null
if ($LASTEXITCODE -ne 0) {
    Stop-Lab "uv is not installed for Python 3.14. Run: py -3.14 -m pip install --upgrade uv"
}
$UvVersionText = ((& $PythonCommand @PythonPrefix -m uv --version) -split '\s+')[1]
if ([version]$UvVersionText -lt [version]"0.12.0") {
    Stop-Lab "uv 0.12.0 or newer is required. Run: py -3.14 -m pip install --upgrade uv"
}
Confirm-Lab "compatible uv $UvVersionText through Python 3.14"

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    Stop-Lab "Node.js was not found"
}
$NodeVersionText = (& node --version).TrimStart('v')
if ([version]$NodeVersionText -lt [version]"22.19.0") {
    Stop-Lab "Node.js 22.19.0 or newer is required"
}
if (-not (Get-Command npx -ErrorAction SilentlyContinue)) {
    Stop-Lab "npx was not found"
}
Confirm-Lab "compatible Node.js $NodeVersionText and npx"

if (-not (Get-Command curl.exe -ErrorAction SilentlyContinue)) {
    Stop-Lab "curl.exe was not found"
}
$MispUrl = [Environment]::GetEnvironmentVariable("MISP_URL", "Process")
$ReadKey = [Environment]::GetEnvironmentVariable("MISP_API_KEY", "Process")
$SetupKey = [Environment]::GetEnvironmentVariable("MISP_SETUP_API_KEY", "Process")
$VerifyTls = [Environment]::GetEnvironmentVariable("MISP_VERIFY_TLS", "Process")

if ([string]::IsNullOrWhiteSpace($MispUrl)) {
    Stop-Lab "MISP_URL is empty in .env"
}
$ApiKey = $ReadKey
if ([string]::IsNullOrWhiteSpace($ApiKey)) {
    $ApiKey = $SetupKey
}
if ([string]::IsNullOrWhiteSpace($ApiKey)) {
    Stop-Lab "Set MISP_SETUP_API_KEY or MISP_API_KEY in .env"
}

$ResponseFile = [System.IO.Path]::GetTempFileName()
try {
    $CurlArguments = @(
        "--silent",
        "--show-error",
        "--output", $ResponseFile,
        "--write-out", "%{http_code}",
        "--header", "Authorization: $ApiKey",
        "--header", "Accept: application/json",
        "--header", "Content-Type: application/json"
    )
    if ($VerifyTls -match '^(?i:false|0|no)$') {
        $CurlArguments += "--insecure"
        Write-Host "INFO: TLS certificate verification is disabled for the isolated self-signed VM"
    }
    $VersionUrl = "$($MispUrl.TrimEnd('/'))/servers/getVersion.json"
    $Status = (& curl.exe @CurlArguments $VersionUrl).Trim()
    if ($LASTEXITCODE -ne 0) {
        Stop-Lab "could not reach the MISP version endpoint"
    }
    if ($Status -ne "200") {
        Stop-Lab "MISP returned HTTP $Status from the version endpoint"
    }
    $Payload = Get-Content -Raw -LiteralPath $ResponseFile | ConvertFrom-Json
    if ([string]::IsNullOrWhiteSpace([string]$Payload.version)) {
        Stop-Lab "MISP returned JSON without a version field"
    }
    Confirm-Lab "authenticated MISP API response, version $($Payload.version)"
}
finally {
    Remove-Item -LiteralPath $ResponseFile -Force -ErrorAction SilentlyContinue
}

Write-Host "Preflight complete."
