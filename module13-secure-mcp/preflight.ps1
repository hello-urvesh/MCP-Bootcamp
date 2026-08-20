$ErrorActionPreference = "Stop"
$failures = 0

function Test-Command {
    param([Parameter(Mandatory = $true)][string]$Name)
    $command = Get-Command $Name -ErrorAction SilentlyContinue
    if ($null -eq $command) {
        Write-Host "[FAIL] $Name is not installed or not on PATH"
        $script:failures++
        return $false
    }
    Write-Host "[OK] ${Name}: $($command.Source)"
    return $true
}

$hasPython = Test-Command "python"
$hasUv = Test-Command "uv"
$hasNode = Test-Command "node"
$hasNpm = Test-Command "npm"
$hasNpx = Test-Command "npx"

if ($hasPython) {
    $pythonVersionText = & python -c "import platform; print(platform.python_version())"
    $pythonVersion = [version]$pythonVersionText
    if ($pythonVersion -lt [version]"3.11.0") {
        Write-Host "[FAIL] Python $pythonVersionText is below 3.11"
        $failures++
    }
    else {
        Write-Host "[OK] Python $pythonVersionText satisfies Python 3.11+"
    }
}

if ($hasNode) {
    $nodeVersionText = (& node --version).TrimStart("v")
    $nodeVersion = [version]$nodeVersionText
    if ($nodeVersion -lt [version]"22.19.0") {
        Write-Host "[FAIL] Node.js $nodeVersionText is below 22.19.0"
        $failures++
    }
    else {
        Write-Host "[OK] Node.js $nodeVersionText satisfies MCP Inspector 2.2.0"
    }
}

if ($failures -ne 0) {
    throw "Preflight failed with $failures problem(s). Stop here and fix them."
}

Write-Host "Preflight passed."
