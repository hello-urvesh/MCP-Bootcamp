# Module section 4: create the lab workspace and download the Sigma corpus.
#
# Each git flag is doing specific work, as set out in section 4.2:
#   --depth 1            latest history only, smaller download
#   --filter=blob:none   defer file content until needed
#   --sparse             allow selecting directories
#   sparse-checkout set  select only the rule directories the server indexes
#
# Safe to re-run. An existing clone is refreshed rather than removed.

$ErrorActionPreference = 'Stop'

$labRoot = if ($env:MCP_SECURITY_LAB) { $env:MCP_SECURITY_LAB } else { Join-Path $HOME 'mcp-security-lab' }
$detections = Join-Path $labRoot 'detections'

Write-Host "Lab root: $labRoot`n"
New-Item -ItemType Directory -Force $detections | Out-Null
Set-Location $detections

if (Test-Path (Join-Path $detections 'sigma\.git')) {
    Write-Host "Sigma clone already present, refreshing sparse checkout."
    Set-Location (Join-Path $detections 'sigma')
    git sparse-checkout set rules rules-threat-hunting
    Set-Location $detections
}
else {
    git clone --depth 1 --filter=blob:none --sparse https://github.com/SigmaHQ/sigma.git
    Set-Location (Join-Path $detections 'sigma')
    git sparse-checkout set rules rules-threat-hunting
    Set-Location $detections
}

$rulesPath = (Resolve-Path (Join-Path $detections 'sigma\rules')).Path
$huntingPath = (Resolve-Path (Join-Path $detections 'sigma\rules-threat-hunting')).Path
$ruleCount = (Get-ChildItem -Path $rulesPath -Filter *.yml -Recurse).Count

Write-Host "`nPASS: $ruleCount YAML rules under the Sigma rules directory"
Write-Host @"

=== Absolute paths for SIGMA_PATHS, module section 4.3 ===
$rulesPath
$huntingPath

Comma separated, for the SIGMA_PATHS environment variable:
$rulesPath,$huntingPath

Use these exact absolute paths. Relative paths often produce an empty index.
When pasting into JSON, escape each backslash as \\.
"@
