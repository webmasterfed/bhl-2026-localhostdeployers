# bhl-2026-localhostdeployers
## Starting Ollama (Windows, GPU)

The brain talks to a local Ollama server (`http://127.0.0.1:11434`, model `qwen3.5:4b`). On a laptop with a small
GPU (e.g. GTX 1650, 4 GB) start it with the helper script instead of the tray app:

```powershell
powershell -ExecutionPolicy Bypass -File .\start_ollama.ps1
```

It stops any running Ollama / "ollama app" process, restarts `ollama serve` in the background with
`OLLAMA_FLASH_ATTENTION=1` and `OLLAMA_KV_CACHE_TYPE=q8_0` (a smaller KV cache, so more of the model fits in VRAM),
waits until the API answers, loads the model with a short request and prints `ollama ps`. Check the PROCESSOR column:
the more it says GPU, the faster the verdicts. Server logs go to `data/logs/ollama.*.log`.

Options: `-Model qwen3:4b`, `-NumCtx 4096`. The model must be pulled once (`ollama pull qwen3.5:4b`).
Quick check that tool calling works: `python brain/smoke_test.py`.
