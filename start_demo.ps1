<#
Start everything for the demo (Windows): Ollama (warmed), the watcher and the dashboard.
Then open http://127.0.0.1:8765 and, in JetBrains Air, choose the agent and type /watch.
Usage: powershell -ExecutionPolicy Bypass -File .\start_demo.ps1
#>
$ErrorActionPreference = "Stop"
$py = Join-Path $PSScriptRoot "venv\Scripts\python.exe"
if (-not (Test-Path $py)) { $py = Join-Path $PSScriptRoot ".venv\Scripts\python.exe" }
if (-not (Test-Path $py)) { throw "No virtual environment found (venv or .venv)." }

& (Join-Path $PSScriptRoot "start_ollama.ps1")

$logDir = Join-Path $PSScriptRoot "data\logs"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
Start-Process -FilePath $py -ArgumentList "-m", "sensing.watcher" -WorkingDirectory $PSScriptRoot -WindowStyle Minimized
Start-Process -FilePath $py -ArgumentList "-m", "dashboard" -WorkingDirectory $PSScriptRoot -WindowStyle Minimized
Start-Sleep -Seconds 2

Write-Host ""
Write-Host "Next steps:"
Write-Host "  1. Dashboard (read-only):  http://127.0.0.1:8765"
Write-Host "  2. In JetBrains Air: pick the agent 'Change Judge', type /watch (approvals happen only there)"
Write-Host "  3. Trigger a change: $py -m knowledge.scenario.run_demo --step 3"
