#!/usr/bin/env sh
# Run ONCE while online. Afterwards the whole system works with the network off.
# Usage (from repo root): sh scripts/prepare_offline.sh
set -e
cd "$(dirname "$0")/.."

PY=${PYTHON:-python3}
command -v "$PY" >/dev/null 2>&1 || PY=python

echo "[1/4] virtual environment (.venv)"
[ -d .venv ] || "$PY" -m venv .venv
if [ -x .venv/bin/python ]; then VPY=.venv/bin/python; else VPY=.venv/Scripts/python.exe; fi

echo "[2/4] Python dependencies"
"$VPY" -m pip install --upgrade pip >/dev/null
if [ -f requirements.txt ]; then "$VPY" -m pip install -r requirements.txt; else echo "  requirements.txt not found, skipped"; fi

echo "[3/4] local LLM model (Ollama)"
MODEL=$("$VPY" -c "import json;print(json.load(open('config.json')).get('ollama_model','qwen3.5:4b'))" 2>/dev/null || echo "qwen3.5:4b")
if command -v ollama >/dev/null 2>&1; then ollama pull "$MODEL"; else echo "  ollama not installed: install it, then run: ollama pull $MODEL"; fi

echo "[4/4] MITRE ATT&CK download + knowledge index"
"$VPY" -m knowledge.build_index --download

echo "Done. You can now go offline: start the watcher, open JetBrains Air, run the demo."
