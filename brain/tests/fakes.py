"""Scripted stand-in for brain.llm.OllamaClient."""
from __future__ import annotations

from brain.llm import LLMResponse


def call(name, **arguments):
    return {"name": name, "arguments": arguments}


def reply(*calls, content=""):
    return LLMResponse(content=content, tool_calls=list(calls), prompt_eval_count=100, eval_count=20,
                       latency=0.01, model="fake")


class ScriptedLLM:
    model = "fake"

    def __init__(self, *script):
        self.script = list(script)
        self.calls: list[list] = []

    async def chat(self, messages, tools=None):
        self.calls.append([dict(m) for m in messages])
        if not self.script:
            raise AssertionError("ScriptedLLM ran out of responses")
        r = self.script.pop(0)
        if isinstance(r, Exception):
            raise r
        return r

    async def warmup(self):
        return True

    async def aclose(self):
        pass
