# Module 03 preflight for Windows PowerShell.
#
# Mirrors preflight/preflight.sh. Version comparison uses the [version] type
# rather than string comparison, because "22.9.0" sorts after "22.10.0" as text
# and would wrongly pass a check it should fail.
#
# Usage:  .\preflight\preflight.ps1
#
# Compatible with Windows PowerShell 5.1 and PowerShell 7.

$ErrorActionPreference = 'Continue'
$script:Failures = 0

function Write-Pass($Message) { Write-Host "PASS: $Message" }
function Write-Fail($Message) { Write-Host "FAIL: $Message"; $script:Failures++ }
function Write-Warn($Message) { Write-Host "WARN: $Message" }

function Test-VersionAtLeast($Actual, $Minimum) {
    try { return ([version]$Actual) -ge ([version]$Minimum) } catch { return $false }
}

Write-Host "=== Module 03 preflight ===`n"

# Node.js. Inspector 1.0.0 declares node >=22.7.5, the highest floor in the lab.
if (Get-Command node -ErrorAction SilentlyContinue) {
    $nodeVersion = (node --version) -replace '^v', ''
    if (Test-VersionAtLeast $nodeVersion "22.7.5") {
        Write-Pass "Node.js $nodeVersion meets the Inspector floor of 22.7.5"
    }
    elseif (Test-VersionAtLeast $nodeVersion "18.0.0") {
        Write-Fail "Node.js $nodeVersion runs the three MCP servers but not Inspector 1.0.0, which needs 22.7.5 or newer. Node.js 22 LTS satisfies everything."
    }
    else {
        Write-Fail "Node.js $nodeVersion is below the 18.0.0 floor declared by the MCP servers."
    }
}
else {
    Write-Fail "node was not found on PATH."
}

foreach ($tool in @('npm', 'npx', 'git')) {
    if (Get-Command $tool -ErrorAction SilentlyContinue) {
        # Only a leading v is stripped, and git's "git version" prefix is
        # removed separately, so the output reads cleanly for all three tools.
        $raw = (& $tool --version 2>$null | Select-Object -First 1)
        $v = ($raw -replace '^git version ', '') -replace '^v', ''
        Write-Pass "$tool $v"
    }
    else {
        Write-Fail "$tool was not found on PATH."
    }
}

if (Get-Command npm -ErrorAction SilentlyContinue) {
    npm ping *> $null
    if ($LASTEXITCODE -eq 0) { Write-Pass "npm registry is reachable" }
    else { Write-Warn "npm registry did not respond to a ping. Package resolution may fail." }
}

# Detection corpus. An empty index is the most common failure in this module.
$labRoot = if ($env:MCP_SECURITY_LAB) { $env:MCP_SECURITY_LAB } else { Join-Path $HOME 'mcp-security-lab' }
$sigmaRules = Join-Path $labRoot 'detections\sigma\rules'
$sigmaHunting = Join-Path $labRoot 'detections\sigma\rules-threat-hunting'

if (Test-Path $sigmaRules) {
    $ruleCount = (Get-ChildItem -Path $sigmaRules -Filter *.yml -Recurse -ErrorAction SilentlyContinue).Count
    if ($ruleCount -gt 0) { Write-Pass "Sigma rules directory contains $ruleCount YAML files" }
    else { Write-Fail "Sigma rules directory exists but contains no YAML files. Re-run the sparse checkout." }
}
else {
    Write-Warn "Sigma rules not found at $sigmaRules. Run scripts\02-setup-workspace.ps1 first."
}

if (Test-Path $sigmaHunting) { Write-Pass "Sigma threat hunting directory present" }
else { Write-Warn "Sigma threat hunting directory not found at $sigmaHunting" }

if ($env:VIRUSTOTAL_API_KEY) {
    Write-Pass "VIRUSTOTAL_API_KEY is set in this session. Its value was not displayed."
}
else {
    Write-Warn "VIRUSTOTAL_API_KEY is not set. Only the VirusTotal exercises need it."
}

Write-Host ""
if ($script:Failures -eq 0) {
    Write-Host "PASS: preflight complete."
    exit 0
}
Write-Host "FAIL: $($script:Failures) check(s) failed. Resolve each one before starting the labs."
exit 1
