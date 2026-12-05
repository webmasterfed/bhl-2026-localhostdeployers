"""Run the brain in a terminal without ACP. This is the ONLY module allowed to print().

Usage:
  python -m brain.cli --watch
  python -m brain.cli "judge chg_12"
  python -m brain.cli --model qwen3:4b "judge chg_12"
Env: AGENT_TOOLS=fake|real (default real, falls back to stubs per missing module).
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys

from brain.api import Brain

ICON = {"green": "🟢", "yellow": "🟡", "red": "🔴"}


async def emit(e: dict) -> None:
    t = e["type"]
    if t == "text":
        print(e["text"], end="" if e["text"].endswith("\n") else "\n", flush=True)
    elif t == "tool_start":
        print(f"  ⏳ [{e['id']}] {e['title']}  ({e['kind']})", flush=True)
    elif t == "tool_end":
        mark = "✓" if e["status"] == "completed" else "✗"
        print(f"  {mark} [{e['id']}] {e['summary']}", flush=True)
    elif t == "verdict":
        v = e["verdict"]
        print(f"\n  VERDICT {v['verdict_id']} {v['verdict']} ({v['confidence']}) — {v['reason']}")
        print(f"    action: {v['recommended_action']}  by: {v.get('decided_by')} ({v.get('classifier_score')})  "
              f"sources: {[s['technique_id'] or s['section'] for s in v['sources']]}", flush=True)
    elif t == "alert":
        print(f"\n{ICON.get(e['level'], '')} ALERT {e['title']} ({e['verdict_id']})\n", flush=True)


async def ask_permission(req: dict) -> str:
    print(f"\n--- PERMISSION {req['request_id']}: {req['title']}\n    {req['explanation']}")
    old, new = req["old_text"].splitlines(), req["new_text"].splitlines()
    for line in old:
        if line not in new:
            print(f"    - {line[:110]}")
    for line in new:
        if line not in old:
            print(f"    + {line[:110]}")
    ans = await asyncio.to_thread(input, "    Approve? [y/N] ")
    return "approved" if ans.strip().lower() in ("y", "yes") else "rejected"


async def amain(args) -> int:
    cfg = {"ollama_model": args.model} if args.model else {}
    brain = Brain(cfg)
    try:
        if args.watch:
            cancelled = asyncio.Event()
            task = asyncio.create_task(brain.watch("cli", emit, ask_permission, cancelled))
            try:
                await task
            except (KeyboardInterrupt, asyncio.CancelledError):
                cancelled.set()
        else:
            stop = await brain.handle_prompt("cli", " ".join(args.question), emit, ask_permission)
            print(f"[{stop}]")
    finally:
        await brain.llm.aclose() if hasattr(brain.llm, "aclose") else None
    return 0


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            pass
    p = argparse.ArgumentParser(prog="python -m brain.cli")
    p.add_argument("--watch", action="store_true", help="watch mode (Ctrl+C to stop)")
    p.add_argument("--model", help="override ollama_model")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("question", nargs="*")
    args = p.parse_args()
    if not args.watch and not args.question:
        p.error("give a question or --watch")
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING, stream=sys.stderr,
                        format="%(levelname)s %(name)s: %(message)s")
    try:
        return asyncio.run(amain(args))
    except KeyboardInterrupt:
        print("\nstopped")
        return 0


if __name__ == "__main__":
    sys.exit(main())
