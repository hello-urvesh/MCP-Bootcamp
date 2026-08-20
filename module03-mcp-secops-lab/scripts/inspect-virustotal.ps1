# Module section 6.4: start VirusTotal MCP under Inspector.
# The key is read from the session environment and never written into this file.

if (-not $env:VIRUSTOTAL_API_KEY) {
    Write-Host "FAIL: VIRUSTOTAL_API_KEY is not set in this session."
    Write-Host 'Set it first:  $env:VIRUSTOTAL_API_KEY = "REPLACE_LOCALLY"'
    exit 1
}

Write-Host "Starting Inspector with VirusTotal MCP 1.0.25."
Write-Host "Reminder: the lab does not call get_url_report, because the project"
Write-Host "documents that a cache miss can submit the URL for scanning.`n"

npx -y @modelcontextprotocol/inspector@1.0.0 -e "VIRUSTOTAL_API_KEY=$env:VIRUSTOTAL_API_KEY" -- npx -y @burtthecoder/mcp-virustotal@1.0.25
