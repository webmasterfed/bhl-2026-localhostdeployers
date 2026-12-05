"""Fake brain that replays P3's recorded events (00_CONTRACTS.md §8, §10).

It lets us build and demo the interface before the real brain exists:
  * handle_prompt: replays the scenario (3 changes: THEIRS, OURS,
    UNEXPLAINED), asks the operator to approve the revert of the THEIRS
    change, then reports "Reverted" or "Kept".
  * watch: same replay, then one extra alert every 10 s until Stop.
Choose it with AGENT_BRAIN=mock. MOCK_DELAY sets seconds between events.
"""
import asyncio
import json
import logging
import os
from pathlib import Path

log = logging.getLogger("mock_brain")

FIXTURE_DIRS = [Path("contracts/fixtures"), Path(__file__).parent / "dev_fixtures"]


def _fixture(name: str) -> Path:
    for folder in FIXTURE_DIRS:
        if (folder / name).exists():
            return folder / name
    raise FileNotFoundError(name)


def load_events() -> list:
    lines = _fixture("brain_events.jsonl").read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def load_permission_request() -> dict:
    return json.loads(_fixture("permission_request.json").read_text(encoding="utf-8"))


class MockBrain:
    def __init__(self, config: dict):
        self.config = config
        self.delay = float(os.environ.get("MOCK_DELAY", "0.2"))
        self.alert_every = float(os.environ.get("MOCK_ALERT_EVERY", "10"))

    async def handle_prompt(self, session_id, text, emit, ask_permission) -> str:
        await emit({"type": "text", "text": "(mock brain) Replaying the demo scenario.\n\n"})
        await self._replay(emit, ask_permission)
        return "end_turn"

    async def watch(self, session_id, emit, ask_permission, cancelled: asyncio.Event) -> str:
        await self._replay(emit, ask_permission, cancelled)
        n = 0
        while not cancelled.is_set():
            if await _wait(cancelled, self.alert_every):
                break
            n += 1
            await emit({"type": "alert", "level": "yellow",
                        "title": f"UNEXPLAINED: mock/heartbeat_{n}.txt", "verdict_id": f"vrd_mock_{n}"})
        return "cancelled"

    async def _replay(self, emit, ask_permission, cancelled: asyncio.Event = None) -> None:
        permission = load_permission_request()
        target_change = permission["action"]["change_id"]
        last_verdict = None
        skip_next_result_line = False

        for event in load_events():
            if cancelled is not None and cancelled.is_set():
                return
            await asyncio.sleep(self.delay)

            # The recording already says "Reverted ..." after the red alert;
            # we replace that line with the operator's real decision.
            if skip_next_result_line and event["type"] == "text":
                skip_next_result_line = False
                continue

            await emit(event)

            if event["type"] == "verdict":
                last_verdict = event["verdict"]
            elif (event["type"] == "alert" and last_verdict
                  and last_verdict.get("change_id") == target_change):
                answer = await ask_permission(permission)
                log.info("mock permission %s -> %s", permission["request_id"], answer)
                if answer == "approved":
                    await emit({"type": "text", "text": f"Reverted: {permission['title']}.\n\n"})
                else:
                    await emit({"type": "text", "text": "Kept: the file was not changed.\n\n"})
                skip_next_result_line = True


async def _wait(event: asyncio.Event, seconds: float) -> bool:
    """Sleep up to `seconds`; return True early if `event` gets set."""
    try:
        await asyncio.wait_for(event.wait(), timeout=seconds)
        return True
    except asyncio.TimeoutError:
        return False
