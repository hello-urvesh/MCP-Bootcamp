#Requires -Version 5.1
<#
    lab.ps1
    One entry point for the ELK SIEM MCP lab.

    Place this file in the lab root, beside .env and docker-compose.yml.
    It resolves its own location, so it works no matter where you run it from
    and no matter whether the Python project sits in the lab root or in a
    subdirectory named elk-mcp.

    Run .\lab.ps1 help for the command list.
#>

[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet(
        'help', 'status', 'up', 'down',
        'key-new', 'key-check', 'key-revoke',
        'load', 'inspect', 'inspect-http', 'claude'
    )]
    [string]$Command = 'help'
)

$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Path resolution
# ---------------------------------------------------------------------------
# $PSScriptRoot is the directory holding this script, which is the lab root.
# Every other path is derived from it, so no command depends on the current
# working directory.

$LabRoot = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$EnvFile = Join-Path $LabRoot '.env'
$ComposeMain = Join-Path $LabRoot 'docker-compose.yml'
$ComposeMcp = Join-Path $LabRoot 'docker-compose.mcp.yml'

# The Python project is whichever directory holds pyproject.toml. Checking two
# candidates supports both the nested layout and a flat one.
$PythonProject = $null
foreach ($candidate in @($LabRoot, (Join-Path $LabRoot 'elk-mcp'))) {
    if (Test-Path (Join-Path $candidate 'pyproject.toml')) {
        $PythonProject = $candidate
        break
    }
}

$ApiKeyName = 'elk-mcp-readonly'

# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

function Write-Ok    { param($m) Write-Host "  [ ok ] $m" -ForegroundColor Green }
function Write-Bad   { param($m) Write-Host "  [fail] $m" -ForegroundColor Red }
function Write-Info  { param($m) Write-Host "  [info] $m" -ForegroundColor Gray }
function Write-Head  { param($m) Write-Host ''; Write-Host $m -ForegroundColor Cyan }

function Read-EnvFile {
    # Parses KEY=value lines into a hashtable. Blank lines and comments are
    # skipped, and surrounding quotes are removed so a quoted value and a bare
    # value behave identically.
    $map = @{}
    if (-not (Test-Path $EnvFile)) { return $map }
    foreach ($raw in Get-Content -Path $EnvFile) {
        $line = $raw.Trim()
        if (-not $line -or $line.StartsWith('#')) { continue }
        $split = $line.IndexOf('=')
        if ($split -lt 1) { continue }
        $key = $line.Substring(0, $split).Trim()
        $value = $line.Substring($split + 1).Trim().Trim('"').Trim("'")
        $map[$key] = $value
    }
    return $map
}

function Set-EnvFileValue {
    param([string]$Key, [string]$Value)
    # Replaces the line for $Key if present, appends it otherwise, so running
    # key-new repeatedly never leaves duplicate entries behind.
    $line = "$Key=$Value"
    if (Test-Path $EnvFile) {
        $existing = @(Get-Content -Path $EnvFile)
        if ($existing -match "^\s*$Key\s*=") {
            $updated = $existing | ForEach-Object {
                if ($_ -match "^\s*$Key\s*=") { $line } else { $_ }
            }
        }
        else {
            $updated = $existing + $line
        }
    }
    else {
        $updated = @($line)
    }
    # ASCII avoids writing a byte order mark. A BOM at the start of .env makes
    # Docker Compose read the first variable name with invisible leading bytes.
    Set-Content -Path $EnvFile -Value $updated -Encoding ascii
}

function Get-BasicAuthHeader {
    param([string]$Password)
    # Elasticsearch basic auth is base64 of "user:password" in an Authorization
    # header. PowerShell has no built in helper, hence the manual encoding.
    $pair = "elastic:$Password"
    $token = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($pair))
    return @{ Authorization = "Basic $token" }
}

function Invoke-Es {
    param(
        [string]$Method = 'GET',
        [Parameter(Mandatory)][string]$Path,
        [hashtable]$Headers = @{},
        [string]$Body
    )
    # Wraps Invoke-RestMethod so a 4xx response becomes data instead of a
    # terminating error. Every caller needs to inspect status codes, and a
    # denied write is a success for our purposes.
    $env = Read-EnvFile
    $base = if ($env.ELASTICSEARCH_URL) { $env.ELASTICSEARCH_URL } else { 'http://127.0.0.1:9200' }
    $params = @{
        Method      = $Method
        Uri         = "$base$Path"
        Headers     = $Headers
        ErrorAction = 'Stop'
    }
    if ($Body) {
        $params.ContentType = 'application/json'
        $params.Body = $Body
    }
    try {
        return @{ Ok = $true; Status = 200; Data = (Invoke-RestMethod @params) }
    }
    catch {
        $status = 0
        if ($_.Exception.PSObject.Properties.Name -contains 'Response' -and $_.Exception.Response) {
            try { $status = [int]$_.Exception.Response.StatusCode } catch { $status = 0 }
        }
        return @{ Ok = $false; Status = $status; Error = $_.Exception.Message }
    }
}

function Test-EncodedApiKey {
    param([string]$Value)
    # An Elasticsearch encoded API key is base64 of "<id>:<api_key>". Checking
    # that locally costs nothing and distinguishes the three ways this value
    # commonly goes wrong, none of which a 401 from the server can tell apart.
    if (-not $Value) {
        return @{ Ok = $false; Reason = 'ELASTIC_API_KEY is not set in .env. Run: .\lab.ps1 key-new' }
    }
    if ($Value -match '^(?i)apikey\s') {
        return @{ Ok = $false; Reason = 'The value carries an "ApiKey " prefix. Store the encoded value alone.' }
    }
    if ($Value -match '^(the |paste_|your_|<)') {
        return @{ Ok = $false; Reason = "The value is still placeholder text: '$Value'" }
    }
    try {
        $bytes = [Convert]::FromBase64String($Value)
    }
    catch {
        return @{ Ok = $false; Reason = 'The value is not valid base64, so it is not an encoded key.' }
    }
    $decoded = [Text.Encoding]::UTF8.GetString($bytes)
    if ($decoded -notmatch ':') {
        # Do not echo undecodable bytes back at the reader.
        $detail = if ($decoded -match '[^\x20-\x7e]') {
            'The value is base64 but decodes to binary, so it is not an encoded key.'
        }
        else {
            "The value decodes to '$decoded', which has no colon."
        }
        return @{
            Ok     = $false
            Reason = "$detail It is most likely the id or api_key field. Store the encoded field."
        }
    }
    return @{ Ok = $true; Id = $decoded.Split(':')[0] }
}

function Assert-Ready {
    # Fails early with a specific message rather than letting a later command
    # produce a confusing error.
    if (-not $PythonProject) {
        throw "No pyproject.toml found in $LabRoot or $LabRoot\elk-mcp. Is lab.ps1 in the lab root?"
    }
    if (-not (Test-Path $EnvFile)) {
        throw "No .env file at $EnvFile. Create it as described in section 4."
    }
}

# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

function Invoke-Help {
    Write-Host @"

lab.ps1 commands

  status         Resolved paths, tool versions, container health, key state
  up             Start the ELK stack and the MCP container
  down           Stop everything, keeping the Elasticsearch volume
  key-new        Replace the read-only API key and write it to .env
  key-check      Prove the key authenticates, can read, and cannot write
  key-revoke     Invalidate the key without touching anything else
  load           Load .env into the current PowerShell session
  inspect        Open MCP Inspector against the local server over STDIO
  inspect-http   Open MCP Inspector against the container over HTTP
  claude         Print the Claude Desktop entry with paths already resolved

Lab root:       $LabRoot
Python project: $PythonProject

"@
}

function Invoke-Status {
    Write-Head 'Paths'
    Write-Info "lab root       $LabRoot"
    Write-Info "python project $(if ($PythonProject) { $PythonProject } else { 'NOT FOUND' })"
    Write-Info "env file       $EnvFile"

    Write-Head 'Tools'
    foreach ($tool in @('docker', 'uv', 'npx', 'python')) {
        $found = Get-Command $tool -ErrorAction SilentlyContinue
        if ($found) { Write-Ok "$tool at $($found.Source)" } else { Write-Bad "$tool not on PATH" }
    }

    Write-Head 'Containers'
    if (Test-Path $ComposeMain) {
        $composeArgs = @('compose', '-f', $ComposeMain)
        if (Test-Path $ComposeMcp) { $composeArgs += @('-f', $ComposeMcp) }
        $composeArgs += @('ps')
        & docker @composeArgs
    }
    else {
        Write-Bad "No docker-compose.yml at $ComposeMain"
    }

    Write-Head 'Elasticsearch'
    $health = Invoke-Es -Path '/_cluster/health'
    if ($health.Status -eq 401) { Write-Ok 'reachable, authentication required' }
    elseif ($health.Ok) { Write-Ok "reachable, status $($health.Data.status)" }
    else { Write-Bad 'not reachable' }

    Write-Head 'API key'
    $shape = Test-EncodedApiKey (Read-EnvFile).ELASTIC_API_KEY
    if ($shape.Ok) { Write-Ok "well formed, id $($shape.Id)" } else { Write-Bad $shape.Reason }

    Write-Head 'MCP endpoint'
    try {
        $r = Invoke-WebRequest -Uri 'http://127.0.0.1:8000/mcp' -Method GET -UseBasicParsing -ErrorAction Stop
        Write-Ok "responding with $($r.StatusCode)"
    }
    catch {
        if ($_.Exception.Response) { Write-Ok 'responding, protocol headers required' }
        elseif (Test-Path $ComposeMcp) { Write-Bad 'defined but not listening on port 8000 (start it with: .\lab.ps1 up)' }
        else { Write-Info 'not deployed yet (the MCP container is created in the packaging step, then started with up)' }
    }
    Write-Host ''
}

function Invoke-Up {
    Assert-Ready
    $composeArgs = @('compose', '-f', $ComposeMain)
    if (Test-Path $ComposeMcp) { $composeArgs += @('-f', $ComposeMcp) }
    $composeArgs += @('up', '-d', '--build')
    Write-Info "docker $($composeArgs -join ' ')"
    & docker @composeArgs
}

function Invoke-Down {
    $composeArgs = @('compose', '-f', $ComposeMain)
    if (Test-Path $ComposeMcp) { $composeArgs += @('-f', $ComposeMcp) }
    $composeArgs += 'down'
    & docker @composeArgs
}

function Invoke-KeyRevoke {
    Assert-Ready
    $envMap = Read-EnvFile
    if (-not $envMap.ELASTIC_PASSWORD) { throw 'ELASTIC_PASSWORD is not set in .env' }
    $headers = Get-BasicAuthHeader $envMap.ELASTIC_PASSWORD
    # Invalidating by name is idempotent. It succeeds whether zero, one, or
    # several keys carry the name, which is what makes key-new safe to repeat.
    $revokeBody = '{"name":"' + $ApiKeyName + '"}'
    $result = Invoke-Es -Method DELETE -Path '/_security/api_key' -Headers $headers -Body $revokeBody
    if ($result.Ok) {
        Write-Ok "invalidated $($result.Data.invalidated_api_keys.Count) key(s) named $ApiKeyName"
    }
    else {
        Write-Bad "could not invalidate (status $($result.Status))"
    }
}

function Invoke-KeyNew {
    Assert-Ready
    $envMap = Read-EnvFile
    if (-not $envMap.ELASTIC_PASSWORD) { throw 'ELASTIC_PASSWORD is not set in .env' }
    $headers = Get-BasicAuthHeader $envMap.ELASTIC_PASSWORD

    Write-Head 'Replacing the read-only API key'
    Invoke-KeyRevoke

    # cluster is empty on purpose. The server needs no cluster level rights,
    # and index rights are limited to reading the lab indices.
    $body = @'
{
  "name": "elk-mcp-readonly",
  "expiration": "30d",
  "role_descriptors": {
    "elk_mcp_reader": {
      "cluster": [],
      "indices": [
        {
          "names": ["logs-*-lab"],
          "privileges": ["read", "view_index_metadata"]
        }
      ]
    }
  },
  "metadata": {
    "application": "elk-siem-mcp-lab",
    "access": "read-only"
  }
}
'@

    $created = Invoke-Es -Method POST -Path '/_security/api_key' -Headers $headers -Body $body
    if (-not $created.Ok) {
        throw "Key creation failed with status $($created.Status)."
    }

    # The response carries id, api_key, and encoded. Only encoded works with
    # the Python client, and confusing the three is the most common failure in
    # this module.
    $encoded = $created.Data.encoded
    if (-not $encoded) { throw 'The response contained no encoded value.' }

    Set-EnvFileValue -Key 'ELASTIC_API_KEY' -Value $encoded
    Write-Ok "wrote ELASTIC_API_KEY to $EnvFile"
    Write-Info "key id $($created.Data.id), expires in 30 days"
    Write-Info 'Next: .\lab.ps1 key-check'
}

function Invoke-KeyCheck {
    Assert-Ready
    $key = (Read-EnvFile).ELASTIC_API_KEY

    Write-Head '1. Shape, checked locally with no network call'
    $shape = Test-EncodedApiKey $key
    if (-not $shape.Ok) { Write-Bad $shape.Reason; return }
    Write-Ok "base64 decodes to <id>:<api_key>, id $($shape.Id)"

    $headers = @{ Authorization = "ApiKey $key" }

    Write-Head '2. Authentication'
    $auth = Invoke-Es -Path '/_security/_authenticate' -Headers $headers
    if (-not $auth.Ok) {
        if ($auth.Status -eq 0) {
            Write-Bad 'Elasticsearch is not reachable.'
            Write-Info 'Start the stack first: .\lab.ps1 up'
        }
        elseif ($auth.Status -eq 401) {
            Write-Bad 'rejected with status 401'
            Write-Info 'The key is well formed but unknown to this cluster.'
            Write-Info 'The usual cause is a volume reset. Run: .\lab.ps1 key-new'
        }
        else {
            Write-Bad "rejected with status $($auth.Status)"
        }
        return
    }
    Write-Ok "authenticated as $($auth.Data.username) via $($auth.Data.authentication_type)"

    Write-Head '3. Read access to the lab indices'
    $count = Invoke-Es -Path '/logs-*-lab/_count' -Headers $headers
    if ($count.Ok) { Write-Ok "read $($count.Data.count) documents" }
    else { Write-Bad "read denied with status $($count.Status)" }

    Write-Head '4. Write access, which must be denied'
    $writeBody = '{"message":"this write must be denied"}'
    $write = Invoke-Es -Method POST -Path '/logs-system.auth-lab/_doc' -Headers $headers -Body $writeBody
    if ($write.Status -eq 403) {
        Write-Ok 'write denied, which is the control working'
    }
    elseif ($write.Ok) {
        Write-Bad 'WRITE SUCCEEDED. The key is over privileged. Run key-revoke and key-new now.'
    }
    else {
        Write-Bad "unexpected status $($write.Status)"
    }
    Write-Host ''
}

function Invoke-Load {
    Assert-Ready
    # $env: assignments modify the process environment, so these persist in the
    # session after the script returns.
    foreach ($pair in (Read-EnvFile).GetEnumerator()) {
        Set-Item -Path "env:$($pair.Key)" -Value $pair.Value
    }
    if (-not $env:ELASTICSEARCH_URL) { $env:ELASTICSEARCH_URL = 'http://127.0.0.1:9200' }
    Write-Ok "loaded $((Read-EnvFile).Keys.Count) values into this session"
}

function Invoke-Inspect {
    Assert-Ready
    $shape = Test-EncodedApiKey (Read-EnvFile).ELASTIC_API_KEY
    if (-not $shape.Ok) { Write-Bad $shape.Reason; return }
    Invoke-Load | Out-Null

    Write-Info 'Open the URL Inspector prints. It carries a session token.'
    # --directory makes uv resolve the project regardless of the working
    # directory. The -- separator stops Inspector from consuming the -m flag.
    & npx '@modelcontextprotocol/inspector' -- uv --directory $PythonProject run python -m elk_mcp.server
}

function Invoke-InspectHttp {
    Write-Info 'Set the transport to Streamable HTTP once Inspector opens.'
    & npx '@modelcontextprotocol/inspector' 'http://127.0.0.1:8000/mcp'
}

function Invoke-Claude {
    Assert-Ready
    $envMap = Read-EnvFile
    $key = $envMap.ELASTIC_API_KEY
    $esUrl = if ($envMap.ELASTICSEARCH_URL) { $envMap.ELASTICSEARCH_URL } else { 'http://127.0.0.1:9200' }
    $shape = Test-EncodedApiKey $key
    if (-not $shape.Ok) { Write-Bad $shape.Reason; return }

    $uv = Get-Command uv -ErrorAction SilentlyContinue
    if (-not $uv) { throw 'uv is not on PATH.' }

    # Claude Desktop starts this process itself. It does not use a shell, does
    # not expand ~, and does not inherit your terminal environment, so every
    # path is absolute and every variable is stated.
    $entry = [ordered]@{
        command = $uv.Source
        args    = @('--directory', $PythonProject, 'run', 'python', '-m', 'elk_mcp.server')
        env     = [ordered]@{
            ELASTICSEARCH_URL = $esUrl
            ELASTIC_API_KEY   = $key
            MCP_TRANSPORT     = 'stdio'
            LOG_LEVEL         = 'INFO'
        }
    }

    Write-Head 'Merge this into the mcpServers object of claude_desktop_config.json'
    ([ordered]@{ mcpServers = [ordered]@{ 'elk-siem' = $entry } } | ConvertTo-Json -Depth 10)
    Write-Info 'Windows: %APPDATA%\Claude\claude_desktop_config.json'
}

# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

switch ($Command) {
    'help'         { Invoke-Help }
    'status'       { Invoke-Status }
    'up'           { Invoke-Up }
    'down'         { Invoke-Down }
    'key-new'      { Invoke-KeyNew }
    'key-check'    { Invoke-KeyCheck }
    'key-revoke'   { Invoke-KeyRevoke }
    'load'         { Invoke-Load }
    'inspect'      { Invoke-Inspect }
    'inspect-http' { Invoke-InspectHttp }
    'claude'       { Invoke-Claude }
}
