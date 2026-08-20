# preflight.ps1 - validate the host before building the Nightjar range.
$ErrorActionPreference = "Stop"

# 1. Docker Engine present and daemon reachable.
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { throw "MISSING: docker" }
docker info *> $null; if ($LASTEXITCODE -ne 0) { throw "Docker daemon not reachable (is Docker Desktop running?)" }
Write-Host "[ok] docker: $(docker --version)"

# 2. Compose v2 subcommand.
docker compose version *> $null; if ($LASTEXITCODE -ne 0) { throw "docker compose v2 not found" }
Write-Host "[ok] compose: $(docker compose version --short)"

# 3. Docker Desktop handles the memory-map limit in its VM; no host change is needed.
Write-Host "[note] Docker Desktop manages vm.max_map_count in its Linux VM."

# 4. Warn on low memory.
$gb = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB)
if ($gb -lt 8) { Write-Host "WARN only $gb GB RAM; use OLLAMA_MODEL=llama3.2:3b and 'docker compose stop kibana'" }
Write-Host "Preflight complete."
