# 1. Clear any existing temporary alias so we get fresh data
if (Test-Path Alias:python) { Remove-Item Alias:python }

# 2. Find all installed Python executable paths
Write-Host "Scanning system for installed Python versions..." -ForegroundColor Cyan
$pythonPaths = @(where.exe python) + @(Get-Command python.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source) | 
               Select-Object -Unique | 
               Where-Object { $_ -notmatch "WindowsApps" -and $_ -ne "" }

if ($pythonPaths.Count -eq 0) {
    Write-Host "[-] No Python installations found on your system!" -ForegroundColor Red
    return
}

# 3. Create a clean list with versions and paths
$pythonList = [System.Collections.Generic.List[Object]]::new()
foreach ($path in $pythonPaths) {
    if (Test-Path $path) {
        # Run the executable to fetch its exact version string
        $version = & $path --version 2>&1
        $pythonList.Add([PSCustomObject]@{
            Version = $version.ToString().Trim()
            Path    = $path
        })
    }
}

# 4. Display the menu to the user
Write-Host "`nAvailable Python Versions:" -ForegroundColor Green
for ($i = 0; $i -lt $pythonList.Count; $i++) {
    Write-Host "[$($i + 1)] $($pythonList[$i].Version) -> $($pythonList[$i].Path)"
}
Write-Host "[Q] Quit without changes`n"

# 5. Get user choice
$choice = Read-Host "Select a number to activate that Python version"

if ($choice -eq 'q' -or $choice -eq 'Q') {
    Write-Host "Cancelled." -ForegroundColor Yellow
    return
}

# 6. Apply the selected version alias
$index = [int]$choice - 1
if ($index -ge 0 -and $index -lt $pythonList.Count) {
    $selectedPath = $pythonList[$index].Path
    Set-Alias -Name python -Value $selectedPath -Scope Global
    
    Write-Host "`n[+] Success! Active version is now:" -ForegroundColor Green
    python --version
} else {
    Write-Host "[-] Invalid selection. No changes made." -ForegroundColor Red
}
