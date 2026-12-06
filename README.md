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

## How the hybrid triage works

Every detected change is judged in this order (code in `brain/judge.py`, contract in `contracts/CONTRACTS.md` §6a).
Verdicts are **SAFE** (green), **REVIEW** (yellow), **DANGEROUS** (red); change notes are not used.

1. **Rules**: a file that looks encrypted is DANGEROUS (T1486) at once; the action is "restore from backup".
2. **Classifier** (`brain/classifier/`, trained model, pure Python) scores every added/removed line; the change's
   score is its worst hunk.
   - score >= 0.85: **DANGEROUS**, revert the flagged hunks; the predicted technique is looked up with `get_technique`
     and cited;
   - score <= 0.15: **SAFE**, offer to accept;
   - the local LLM only writes a 1-2 sentence explanation of these two outcomes (a template sentence if it is down).
3. **Agent**: anything in the 0.15-0.85 middle band goes to the LLM with tools (`search_playbooks`, `get_technique`,
   `get_file_history`, `get_related_changes`). It sees the diff plus the per-line scores and must end with
   `submit_verdict`. If the model is down the verdict is REVIEW decided by rules.
4. **Validation**: code checks every verdict. Evidence lines must exist in the hunks, sources must have been returned
   by a tool in this run, hunk ids must belong to the change, DANGEROUS needs evidence and a source, an agent SAFE needs
   evidence. Invalid once: the agent gets the errors and retries. Invalid twice: REVIEW, ask the operator.

The verdict card in Air shows `Decided by: classifier (0.93)` or `Decided by: AI agent (N tool calls)`.
Architecture diagrams: `brain/ARCHITECTURE_MAP.md`. Classifier: `brain/classifier/MODEL_CARD.md`.

## Running the demo

```powershell
.\start_ollama.ps1                                   # Ollama + qwen3.5:4b (GPU-friendly settings)
venv\Scripts\python.exe -m sensing.watcher           # terminal 1: watcher (leave running)
# terminal 2 / Air: start the agent from acp.json, send  /watch
venv\Scripts\python.exe -m knowledge.scenario.run_demo --list      # the steps
venv\Scripts\python.exe -m knowledge.scenario.run_demo --step 3    # e.g. unknown SSH key
venv\Scripts\python.exe -m knowledge.scenario.run_demo --reset     # restore the demo files
```

| Step | What happens | Expected |
|---|---|---|
| 1 | web port 8080 -> 8081 | SAFE (classifier) |
| 3 | unknown SSH key appended | DANGEROUS (classifier), revert the key hunk |
| 7 | file encrypted + ransom note | DANGEROUS (rules), restore the file |
| 9 | harmless `workers` change + logging switched off in the same file | DANGEROUS, only the logging hunk is reverted |
| 10 | `verify_ssl: true -> false` | classifier is unsure (middle band), so the agent looks it up and decides |

After a reset, restart the watcher with `--rebaseline` (or delete `data/app.db`) so it takes the clean files as known-good.

**Automated end-to-end check with the real model** (separate workspace in `data/eval/`, does not touch `demo/`):
`venv\Scripts\python.exe -m brain.eval_demo` (cases a-e) or `--all`; results in `brain/eval_results.md`.
Unit tests: `venv\Scripts\python.exe -m pytest -q`.
