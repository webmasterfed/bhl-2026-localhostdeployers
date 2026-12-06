<#
Start Ollama for this project (Windows, PowerShell).
Stops any running Ollama, restarts `ollama serve` with flash attention + q8_0 KV cache
(so more of the model fits in 4 GB of VRAM), waits for the API, warms the model and shows `ollama ps`.

Usage:  powershell -ExecutionPolicy Bypass -File .\start_ollama.ps1 [-Model qwen3.5:4b] [-NumCtx 4096]
#>
param(
    [string]$Model = "qwen3.5:4b",
    [int]$NumCtx = 4096,
    [int]$TimeoutSeconds = 60
)
$ErrorActionPreference = "Stop"

$exe = Join-Path $env:LOCALAPPDATA "Programs\Ollama\ollama.exe"
if (-not (Test-Path $exe)) {
    $cmd = Get-Command ollama -ErrorAction SilentlyContinue
    if ($cmd) { $exe = $cmd.Source } else { throw "ollama.exe not found. Install it: winget install Ollama.Ollama" }
}

# 1. stop the tray app and any server (the tray app would otherwise hold the port with default settings)
foreach ($name in @("ollama app", "ollama")) {
    Get-Process -Name $name -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
Start-Sleep -Seconds 2

# 2. start the server in the background with GPU-friendly settings (set only for this process tree)
$logDir = Join-Path $PSScriptRoot "data\logs"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$env:OLLAMA_FLASH_ATTENTION = "1"
$env:OLLAMA_KV_CACHE_TYPE = "q8_0"
Start-Process -FilePath $exe -ArgumentList "serve" -WindowStyle Hidden `
    -RedirectStandardOutput (Join-Path $logDir "ollama.out.log") `
    -RedirectStandardError (Join-Path $logDir "ollama.err.log")
Remove-Item Env:OLLAMA_FLASH_ATTENTION, Env:OLLAMA_KV_CACHE_TYPE

# 3. wait for the API
$deadline = (Get-Date).AddSeconds($TimeoutSeconds)
$up = $false
while ((Get-Date) -lt $deadline) {
    try { Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/tags" -TimeoutSec 2 | Out-Null; $up = $true; break }
    catch { Start-Sleep -Milliseconds 500 }
}
if (-not $up) { throw "Ollama did not answer on http://127.0.0.1:11434 within $TimeoutSeconds s. See $logDir\ollama.err.log" }
Write-Host "Ollama is up."

# 4. warm up the model (loads it into memory / VRAM)
$body = @{ model = $Model; prompt = "hi"; stream = $false; think = $false; keep_alive = "30m"
           options = @{ num_ctx = $NumCtx; num_predict = 8 } } | ConvertTo-Json -Depth 4
$sw = [Diagnostics.Stopwatch]::StartNew()
try {
    Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/generate" -Method Post -Body $body `
        -ContentType "application/json" -TimeoutSec 300 | Out-Null
    Write-Host ("Model {0} warmed up in {1:N1} s." -f $Model, $sw.Elapsed.TotalSeconds)
} catch {
    throw "Could not load model $Model (is it pulled? run: ollama pull $Model). $_"
}
& $exe ps
Write-Host ""
Write-Host "Next: start the watcher (python -m sensing.watcher), the dashboard (python -m dashboard -> http://127.0.0.1:8765), then /watch in Air. Or run .\start_demo.ps1 for all of it."
