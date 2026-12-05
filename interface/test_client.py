"""Pretend to be JetBrains Air, so we can test the agent in a terminal.

Usage (from the repo root, with the venv active):
    python interface/test_client.py "What changed?"
    python interface/test_client.py "/watch" --cancel-after 12
    python interface/test_client.py "revert it" --answer reject

It starts run_agent.py, sends initialize -> session/new -> session/prompt,
prints every session/update, answers permission requests automatically,
and finally prints the stopReason.
"""
import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


class FakeAir:
    def __init__(self, proc, answer: str):
        self.proc = proc
        self.answer = answer
        self.next_id = 0
        self.waiting = {}

    async def send(self, msg: dict) -> None:
        self.proc.stdin.write((json.dumps(msg) + "\n").encode())
        await self.proc.stdin.drain()

    async def call(self, method: str, params: dict) -> dict:
        self.next_id += 1
        fut = asyncio.get_running_loop().create_future()
        self.waiting[self.next_id] = fut
        await self.send({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})
        return await fut

    async def read_loop(self) -> None:
        while True:
            line = await self.proc.stdout.readline()
            if not line:
                return
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                print(f"!! NOT JSON ON STDOUT (this breaks Air): {line!r}")
                continue
            if "id" in msg and "method" not in msg:          # answer to our call
                fut = self.waiting.pop(msg["id"], None)
                if fut:
                    fut.set_result(msg)
            elif msg.get("method") == "session/update":
                show_update(msg["params"]["update"])
            elif msg.get("method") == "session/request_permission":
                await self.answer_permission(msg)
            else:
                print(f"?? {msg}")

    async def answer_permission(self, msg: dict) -> None:
        call = msg["params"]["toolCall"]
        print(f"\n[PERMISSION] {call.get('title')}")
        for item in call.get("content", []):
            if item.get("type") == "diff":
                print(f"  diff for {item['path']}: {len(item.get('oldText') or '')} -> {len(item['newText'])} chars")
            elif item.get("type") == "content":
                print(f"  {item['content'].get('text')}")
        if self.answer == "cancel":
            outcome = {"outcome": "cancelled"}
        else:
            outcome = {"outcome": "selected", "optionId": self.answer}
        print(f"  -> answering {outcome}")
        await self.send({"jsonrpc": "2.0", "id": msg["id"], "result": {"outcome": outcome}})


def show_update(update: dict) -> None:
    kind = update.get("sessionUpdate")
    if kind == "agent_message_chunk":
        print(update["content"].get("text", ""), end="", flush=True)
    elif kind == "tool_call":
        print(f"\n[TOOL {update['toolCallId']}] {update.get('title')} ({update.get('kind')}, {update.get('status')})")
    elif kind == "tool_call_update":
        texts = [c["content"].get("text", "") for c in update.get("content", []) if c.get("type") == "content"]
        print(f"[TOOL {update['toolCallId']}] {update.get('status')}: {' '.join(texts)}")
    else:
        print(f"\n[{kind}] {update}")


async def run(prompt: str, answer: str, cancel_after: float, brain: str) -> None:
    env = dict(os.environ, AGENT_BRAIN=brain)
    proc = await asyncio.create_subprocess_exec(
        sys.executable, str(REPO_ROOT / "run_agent.py"),
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL, env=env)  # agent logs are in data/logs/agent.log
    air = FakeAir(proc, answer)
    reader = asyncio.ensure_future(air.read_loop())

    init = await air.call("initialize", {"protocolVersion": 1,
                                         "clientCapabilities": {"fs": {"readTextFile": True, "writeTextFile": True}}})
    print(f"initialize -> {init.get('result') or init}")
    new = await air.call("session/new", {"cwd": str(REPO_ROOT), "mcpServers": []})
    session_id = new["result"]["sessionId"]
    print(f"session/new -> {session_id}\n--- agent says ---")

    turn = asyncio.ensure_future(air.call("session/prompt", {
        "sessionId": session_id, "prompt": [{"type": "text", "text": prompt}]}))
    if cancel_after:
        await asyncio.sleep(cancel_after)
        print("\n--- sending session/cancel ---")
        await air.send({"jsonrpc": "2.0", "method": "session/cancel", "params": {"sessionId": session_id}})
    result = await asyncio.wait_for(turn, timeout=120)
    print(f"\n--- turn finished: {result.get('result') or result} ---")

    proc.stdin.close()
    await proc.wait()
    reader.cancel()


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("prompt", nargs="?", default="hello")
    p.add_argument("--answer", choices=["approve", "reject", "cancel"], default="approve",
                   help="how to answer permission requests")
    p.add_argument("--cancel-after", type=float, default=0, help="send session/cancel after N seconds")
    p.add_argument("--brain", default=os.environ.get("AGENT_BRAIN", "echo"), help="echo | mock | real")
    a = p.parse_args()
    asyncio.run(run(a.prompt, a.answer, a.cancel_after, a.brain))


if __name__ == "__main__":
    main()
