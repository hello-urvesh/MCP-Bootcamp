# Module section 7.3: start Security Detections MCP under Inspector, local mode.
# SIGMA_PATHS must contain absolute directory paths, comma separated.

$labRoot = if ($env:MCP_SECURITY_LAB) { $env:MCP_SECURITY_LAB } else { Join-Path $HOME 'mcp-security-lab' }

if (-not $env:SIGMA_PATHS) {
    $rules = Join-Path $labRoot 'detections\sigma\rules'
    $hunting = Join-Path $labRoot 'detections\sigma\rules-threat-hunting'
    $env:SIGMA_PATHS = "$rules,$hunting"
}

foreach ($p in $env:SIGMA_PATHS.Split(',')) {
    if (-not (Test-Path $p)) {
        Write-Host "FAIL: not a directory: $p"
        Write-Host "Run scripts\02-setup-workspace.ps1 first, or set SIGMA_PATHS explicitly."
        exit 1
    }
}

Write-Host "SIGMA_PATHS=$env:SIGMA_PATHS"
Write-Host "After connecting, call get_stats with {} and confirm the count is above zero.`n"

npx -y @modelcontextprotocol/inspector@1.0.0 -e "SIGMA_PATHS=$env:SIGMA_PATHS" -- npx -y security-detections-mcp@3.3.0
