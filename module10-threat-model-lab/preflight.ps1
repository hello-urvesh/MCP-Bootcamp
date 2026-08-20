$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$failures = 0

function Write-Pass([string]$Message) { Write-Host "PASS: $Message" -ForegroundColor Green }
function Write-Fail([string]$Message) { Write-Host "FAIL: $Message" -ForegroundColor Red; $script:failures++ }
function Write-Info([string]$Message) { Write-Host "INFO: $Message" -ForegroundColor Cyan }

$python = Get-Command python -ErrorAction SilentlyContinue
if ($null -eq $python) {
    Write-Fail "python is not available"
} else {
    $pythonVersionText = & python -c "import platform; print(platform.python_version())"
    $pythonVersion = [version]$pythonVersionText
    if ($pythonVersion -ge [version]"3.11.0" -and $pythonVersion -lt [version]"4.0.0") {
        Write-Pass "Python $pythonVersionText is compatible"
    } else {
        Write-Fail "Python 3.11 or newer and lower than 4.0 is required, found $pythonVersionText"
    }
}

$uv = Get-Command uv -ErrorAction SilentlyContinue
if ($null -eq $uv) {
    Write-Fail "uv is not available"
} else {
    $uvVersionText = ((& uv --version) -split " ")[1]
    if ([version]$uvVersionText -ge [version]"0.6.0") {
        Write-Pass "uv $uvVersionText is compatible"
    } else {
        Write-Fail "uv 0.6.0 or newer is required, found $uvVersionText"
    }
}

$node = Get-Command node -ErrorAction SilentlyContinue
if ($null -eq $node) {
    Write-Fail "node is not available"
} else {
    $nodeVersionText = (& node --version).TrimStart("v")
    if ([version]$nodeVersionText -ge [version]"22.19.0") {
        Write-Pass "Node.js $nodeVersionText is compatible with Inspector 2.2.0"
    } else {
        Write-Fail "Node.js 22.19.0 or newer is required, found $nodeVersionText"
    }
}

if ($null -ne (Get-Command npm -ErrorAction SilentlyContinue) -and $null -ne (Get-Command npx -ErrorAction SilentlyContinue)) {
    Write-Pass "npm and npx are available"
} else {
    Write-Fail "npm and npx are required for MCP Inspector"
}

$requiredFiles = @(
    "pyproject.toml", "uv.lock", "target_server.py", "fixture_api.py", "README.md", "SCENARIO.md",
    "workbook\01-surface-inventory.csv", "workbook\02-tool-review.md",
    "workbook\03-data-flow.mmd", "workbook\04-threat-register.csv",
    "workbook\05-final-threat-model.md",
    "answer-key\01-surface-inventory.csv", "answer-key\02-tool-review.md",
    "answer-key\03-data-flow.mmd", "answer-key\04-threat-register.csv",
    "answer-key\05-final-threat-model.md", "answer-key\06-validation-and-drift.md"
)
foreach ($file in $requiredFiles) {
    if (Test-Path -LiteralPath $file -PathType Leaf) { Write-Pass "found $file" } else { Write-Fail "missing $file" }
}

$venvPython = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (Test-Path -LiteralPath $venvPython -PathType Leaf) {
    & $venvPython -c "import importlib.metadata as m; raise SystemExit(0 if m.version('fastmcp') == '3.4.7' and m.version('mcp') == '1.29.0' else 1)"
    if ($LASTEXITCODE -eq 0) { Write-Pass "FastMCP 3.4.7 and MCP SDK 1.29.0 are installed" } else { Write-Fail "virtual environment package versions do not match the lock" }
} else {
    Write-Info "virtual environment is not present yet; run uv sync --frozen after preflight passes"
}

if ($failures -ne 0) {
    Write-Host "STOP: preflight found $failures failure(s)" -ForegroundColor Red
    exit 1
}
Write-Pass "preflight completed"
