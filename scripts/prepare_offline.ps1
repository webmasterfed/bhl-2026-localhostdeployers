# Run ONCE while online. Afterwards the whole system works with the network off.
# Usage (from repo root): powershell -ExecutionPolicy Bypass -File scripts\prepare_offline.ps1
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

Write-Host "[1/4] virtual environment (.venv)"
if (-not (Test-Path ".venv")) { if (Get-Command py -ErrorAction SilentlyContinue) { py -3 -m venv .venv } else { python -m venv .venv } }
$VPY = ".venv\Scripts\python.exe"

Write-Host "[2/4] Python dependencies"
& $VPY -m pip install --upgrade pip | Out-Null
if (Test-Path "requirements.txt") { & $VPY -m pip install -r requirements.txt } else { Write-Host "  requirements.txt not found, skipped" }

Write-Host "[3/4] local LLM model (Ollama)"
$MODEL = "qwen3.5:4b"
if (Test-Path "config.json") {
    $cfg = Get-Content "config.json" -Raw | ConvertFrom-Json
    if ($null -ne $cfg.ollama_model) { $MODEL = $cfg.ollama_model }
}
if (Get-Command ollama -ErrorAction SilentlyContinue) { ollama pull $MODEL } else { Write-Host "  ollama not installed: install it, then run: ollama pull $MODEL" }

Write-Host "[4/4] MITRE ATT&CK download + knowledge index"
& $VPY -m knowledge.build_index --download
if ($LASTEXITCODE -ne 0) { throw "knowledge index build failed" }

Write-Host "Done. You can now go offline: start the watcher, open JetBrains Air, run the demo."
