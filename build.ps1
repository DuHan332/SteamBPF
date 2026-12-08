param([string]$PythonExe, [string]$SourceExe)
$ErrorActionPreference = 'Stop'
$projectRoot = $PSScriptRoot
if (-not $PythonExe) {
    $bundledPython = Join-Path $env:USERPROFILE '.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe'
    if (Test-Path -LiteralPath $bundledPython) { $PythonExe = $bundledPython }
    else { $PythonExe = (Get-Command python -ErrorAction Stop).Source }
}
$previousSource = $env:STEAMBPF_ORIGINAL_SOURCE
$previousPythonPath = $env:PYTHONPATH
$previousConfig = $env:PYINSTALLER_CONFIG_DIR
if ($SourceExe) { $SourceExe = (Resolve-Path -LiteralPath $SourceExe).Path }
Push-Location $projectRoot
try {
    $arguments = @((Join-Path $projectRoot 'build_offline.py'),'--payload-only')
    if ($SourceExe) {
        $env:STEAMBPF_ORIGINAL_SOURCE = (Resolve-Path -LiteralPath $SourceExe).Path
        $arguments += @('--source', $env:STEAMBPF_ORIGINAL_SOURCE)
    }
    & $PythonExe @arguments
    if ($LASTEXITCODE -ne 0) { throw 'Original DLL extraction failed.' }
    & $PythonExe -m unittest discover -s tests
    if ($LASTEXITCODE -ne 0) { throw 'Verification failed.' }
    & $PythonExe tests/check_module_ui.py
    if ($LASTEXITCODE -ne 0) { throw 'UI verification failed.' }
    $env:PYTHONPATH = Join-Path $projectRoot 'packaging/build-tools'
    $env:PYINSTALLER_CONFIG_DIR = Join-Path $projectRoot 'build/cache'
    $appIcon = Join-Path $projectRoot 'assets/steambpf.ico'
    $payload = Join-Path $projectRoot 'payload'
    & $PythonExe -m PyInstaller --noconfirm --onefile --windowed --uac-admin --name SteamBPF --icon $appIcon --add-data "$appIcon;assets" --add-data "$payload;payload" --distpath dist --workpath build/work --specpath build steambpf_gui.py
    if ($LASTEXITCODE -ne 0) { throw 'Packaging failed.' }
    Write-Host "Built: $(Join-Path $projectRoot 'dist/SteamBPF.exe')"
} finally {
    $env:STEAMBPF_ORIGINAL_SOURCE = $previousSource
    $env:PYTHONPATH = $previousPythonPath
    $env:PYINSTALLER_CONFIG_DIR = $previousConfig
    Pop-Location
}
