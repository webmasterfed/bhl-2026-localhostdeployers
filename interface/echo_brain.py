"""Temporary brain for Part 2: repeats the operator's message back.

It follows the Brain interface from 00_CONTRACTS.md §8, so the server
code does not change when the mock brain (Part 5) and the real brain
(P3, at M1) replace it.
"""
import asyncio


class EchoBrain:
    def __init__(self, config: dict):
        self.config = config

    async def handle_prompt(self, session_id, text, emit, ask_permission) -> str:
        await emit({"type": "text", "text": f"Echo: {text}"})
        return "end_turn"

    async def watch(self, session_id, emit, ask_permission, cancelled: asyncio.Event) -> str:
        await emit({"type": "text", "text": "Watching (echo brain: no real alerts)…"})
        await cancelled.wait()
        return "cancelled"
