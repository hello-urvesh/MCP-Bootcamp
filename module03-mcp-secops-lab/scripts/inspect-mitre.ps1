# Module section 8.3: start MITRE ATT&CK MCP under Inspector.
# The first run downloads and indexes ATT&CK data.

Write-Host "Starting Inspector with MITRE ATT&CK MCP 1.0.1."
Write-Host "Allow the initial index to complete before opening the Tools tab.`n"

npx -y @modelcontextprotocol/inspector@1.0.0 -- npx -y mitre-attack-mcp@1.0.1 --transport stdio
