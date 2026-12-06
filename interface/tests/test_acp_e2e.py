"""End-to-end: start run_agent.py with the mock brain and talk ACP to it.

Run: python -m unittest discover -s interface/tests -t .
"""
import asyncio
import json
import os
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


async def run_turn(prompt: str, answer: str = "approve", cancel_after: float = 0):
    env = dict(os.environ, AGENT_BRAIN="mock", MOCK_DELAY="0", MOCK_ALERT_EVERY="0.2")
    proc = await asyncio.create_subprocess_exec(
        sys.executable, str(REPO_ROOT / "run_agent.py"), env=env,
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    seen = {"updates": [], "permissions": [], "bad_lines": []}
    waiting, ids = {}, iter(range(1, 1000))

    async def send(msg):
        proc.stdin.write((json.dumps(msg) + "\n").encode())
        await proc.stdin.drain()

    async def call(method, params):
        i = next(ids)
        waiting[i] = asyncio.get_running_loop().create_future()
        await send({"jsonrpc": "2.0", "id": i, "method": method, "params": params})
        return await waiting[i]

    async def reader():
        while True:
            line = await proc.stdout.readline()
            if not line:
                return
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                seen["bad_lines"].append(line)
                continue
            if "id" in msg and "method" not in msg:
                waiting.pop(msg["id"]).set_result(msg)
            elif msg.get("method") == "session/update":
                seen["updates"].append(msg["params"]["update"])
            elif msg.get("method") == "session/request_permission":
                seen["permissions"].append(msg["params"])
                outcome = ({"outcome": "cancelled"} if answer == "cancel"
                           else {"outcome": "selected", "optionId": answer})
                await send({"jsonrpc": "2.0", "id": msg["id"], "result": {"outcome": outcome}})

    task = asyncio.ensure_future(reader())
    init = await call("initialize", {"protocolVersion": 1, "clientCapabilities": {}})
    sid = (await call("session/new", {"cwd": str(REPO_ROOT), "mcpServers": []}))["result"]["sessionId"]
    turn = asyncio.ensure_future(call("session/prompt", {"sessionId": sid,
                                                         "prompt": [{"type": "text", "text": prompt}]}))
    if cancel_after:
        await asyncio.sleep(cancel_after)
        await send({"jsonrpc": "2.0", "method": "session/cancel", "params": {"sessionId": sid}})
    result = await asyncio.wait_for(turn, 30)
    proc.stdin.close()
    await proc.wait()
    task.cancel()
    seen["init"], seen["result"] = init["result"], result["result"]
    seen["text"] = "".join(u["content"]["text"] for u in seen["updates"]
                           if u["sessionUpdate"] == "agent_message_chunk")
    return seen


def run(*args, **kwargs):
    return asyncio.run(run_turn(*args, **kwargs))


class AcpEndToEnd(unittest.TestCase):
    def test_full_turn_with_approval(self):
        s = run("What happened?", "approve")
        self.assertEqual(s["init"]["protocolVersion"], 1)
        self.assertEqual(s["result"]["stopReason"], "end_turn")
        self.assertEqual(s["bad_lines"], [], "something other than JSON reached stdout")
        kinds = {u["sessionUpdate"] for u in s["updates"]}
        self.assertTrue({"agent_message_chunk", "tool_call", "tool_call_update"} <= kinds)
        self.assertIn("🔴 DANGEROUS", s["text"])
        self.assertIn("Reverted", s["text"])
        perm = s["permissions"][0]
        self.assertEqual(perm["toolCall"]["content"][0]["type"], "diff")
        self.assertEqual({o["optionId"] for o in perm["options"]}, {"approve", "keep", "reject"})

    def test_reject_keeps_file(self):
        s = run("What happened?", "reject")
        self.assertIn("Kept", s["text"])
        self.assertNotIn("Reverted:", s["text"])

    def test_keep_as_is_rejects_without_ending_the_turn(self):
        # Air cancels the turn after a reject_once answer; "keep" is allow-kind so /watch survives
        s = run("What happened?", "keep")
        self.assertEqual(s["result"]["stopReason"], "end_turn")
        self.assertIn("Kept", s["text"])
        self.assertNotIn("Reverted:", s["text"])
        keep = next(o for o in s["permissions"][0]["options"] if o["optionId"] == "keep")
        self.assertEqual(keep["kind"], "allow_once")
        self.assertTrue(any("Kept as is" in json.dumps(u, ensure_ascii=False) for u in s["updates"]
                            if u.get("sessionUpdate") == "tool_call_update"))

    def test_watch_stops_on_cancel(self):
        s = run("/watch", cancel_after=1.5)
        self.assertEqual(s["result"]["stopReason"], "cancelled")
        self.assertIn("heartbeat", s["text"])

    def test_every_text_event_is_its_own_paragraph(self):
        # Air joins chunks and renders Markdown: each chunk must start with a blank line,
        # otherwise heartbeat / results / verdict cards run together on one line.
        s = run("/watch", cancel_after=1.5)
        chunks = [u["content"]["text"] for u in s["updates"] if u["sessionUpdate"] == "agent_message_chunk"]
        self.assertGreater(len(chunks), 1)
        for c in chunks:
            self.assertTrue(c.startswith("\n\n"), repr(c))
            self.assertFalse(c.startswith("\n\n\n"), repr(c))

    def test_commands_are_advertised(self):
        s = run("/watch", cancel_after=1.5)
        cmds = [u for u in s["updates"] if u["sessionUpdate"] == "available_commands_update"]
        self.assertEqual(len(cmds), 1)
        names = {c["name"] for c in cmds[0]["availableCommands"]}
        self.assertEqual(names, {"watch", "status", "report"})
        self.assertEqual(s["bad_lines"], [])


if __name__ == "__main__":
    unittest.main()
