# Module section 3: read package metadata without starting any MCP server.
#
# npm view queries the registry only. No package code is downloaded or executed,
# which is what makes this safe to run before a trust decision has been made.

$packages = @(
    '@burtthecoder/mcp-virustotal',
    'security-detections-mcp',
    'mitre-attack-mcp',
    '@modelcontextprotocol/inspector'
)

foreach ($pkg in $packages) {
    Write-Host "=== $pkg"
    npm view $pkg version repository.url engines dist.integrity
    Write-Host ""
}

Write-Host @'
=== Reviewed baseline, module section 3, as of 20 July 2026 ===
  @modelcontextprotocol/inspector   1.0.0     modelcontextprotocol/inspector
  @burtthecoder/mcp-virustotal      1.0.25    w0h1v/mcp-virustotal
                                              older package metadata still
                                              references the previous
                                              repository name
  security-detections-mcp           3.3.0     MHaggis/Security-Detections-MCP
  mitre-attack-mcp                  1.0.1     MHaggis/mitre-attack-mcp

The version reported above is the release an unpinned launch would select. It
is expected to be newer than the pin. That is not a failure by itself. The pin
is what the lab executes, and it exists so an unreviewed release is never
selected automatically.
'@
