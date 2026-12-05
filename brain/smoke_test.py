"""Smoke test: does a local Ollama model return a structured tool call?

Usage: python brain/smoke_test.py [model ...]
Default: qwen3.5:4b, falling back to qwen3:4b if no structured tool call.
Stdlib only (urllib), cross-platform.
"""
from __future__ import annotations

import json
import sys
import time
import urllib.request

OLLAMA = "http://127.0.0.1:11434"
DEFAULT_MODELS = ["qwen3.5:4b", "qwen3:4b"]

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "get_change",
            "description": "Fetch a change record by its id.",
            "parameters": {
                "type": "object",
                "properties": {"change_id": {"type": "string"}},
                "required": ["change_id"],
            },
        },
    }
]


def run(model: str) -> bool:
    body = {
        "model": model,
        "stream": False,
        "think": False,
        "messages": [{"role": "user", "content": "Look at change chg_12"}],
        "tools": TOOLS,
        "options": {"num_ctx": 8192, "num_thread": 4, "temperature": 0.2},
    }
    req = urllib.request.Request(
        f"{OLLAMA}/api/chat",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
    )
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=600) as resp:
            data = json.load(resp)
    except Exception as exc:  # noqa: BLE001
        print(f"[{model}] request failed: {exc}")
        return False
    latency = time.perf_counter() - t0
    msg = data.get("message", {})
    calls = msg.get("tool_calls") or []
    print(f"[{model}] structured tool_calls: {'YES' if calls else 'NO'}")
    print(f"[{model}] latency: {latency:.1f}s")
    print(
        f"[{model}] prompt_eval_count={data.get('prompt_eval_count')} "
        f"eval_count={data.get('eval_count')}"
    )
    if calls:
        print(f"[{model}] call: {json.dumps(calls[0].get('function'))}")
    else:
        print(f"[{model}] content: {msg.get('content')!r}")
    return bool(calls)


def main() -> int:
    models = sys.argv[1:] or DEFAULT_MODELS
    for model in models:
        if run(model):
            print(f"\nUse model: {model}")
            return 0
    print("\nNo model produced a structured tool call.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
