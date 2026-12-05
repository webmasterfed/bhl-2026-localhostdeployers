"""Async Ollama /api/chat client."""
from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

log = logging.getLogger("brain.llm")


class LLMUnavailable(Exception):
    """Ollama is not reachable, timed out, or the model is missing."""


@dataclass
class LLMResponse:
    content: str = ""
    tool_calls: list[dict] = field(default_factory=list)   # [{"name": str, "arguments": dict}]
    prompt_eval_count: int = 0
    eval_count: int = 0
    latency: float = 0.0
    model: str = ""
    from_content_fallback: bool = False
    message: dict = field(default_factory=dict)             # raw assistant message (to append to history)


_THINK = re.compile(r"<think>.*?</think>", re.S)
_FENCE = re.compile(r"```(?:json)?\s*(.*?)```", re.S)


def _first_json_object(text: str) -> Any | None:
    text = _FENCE.sub(lambda m: m.group(1), text)
    dec = json.JSONDecoder()
    for i, ch in enumerate(text):
        if ch == "{":
            try:
                obj, _ = dec.raw_decode(text[i:])
                return obj
            except ValueError:
                continue
    return None


def _normalise_calls(raw: list[dict]) -> list[dict]:
    calls = []
    for c in raw or []:
        fn = c.get("function", c)
        args = fn.get("arguments", fn.get("parameters", {}))
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except ValueError:
                args = {}
        if fn.get("name"):
            calls.append({"name": fn["name"], "arguments": args if isinstance(args, dict) else {}})
    return calls


def calls_from_content(content: str) -> list[dict]:
    """Fallback for models that print the tool call as JSON text."""
    obj = _first_json_object(content or "")
    if not isinstance(obj, dict):
        return []
    if obj.get("name") and isinstance(obj.get("arguments", obj.get("parameters")), (dict, str)):
        return _normalise_calls([obj])
    if "function" in obj and isinstance(obj["function"], dict):
        return _normalise_calls([obj])
    if "verdict" in obj and "recommended_action" in obj:     # bare verdict object
        return [{"name": "submit_verdict", "arguments": obj}]
    return []


class OllamaClient:
    def __init__(self, config: dict, transport: httpx.AsyncBaseTransport | None = None, timeout: float | None = None):
        self.base = config.get("ollama_url", "http://127.0.0.1:11434").rstrip("/")
        self.model = config.get("ollama_model", "qwen3.5:4b")
        self.options = {"num_predict": 800, **(config.get("ollama_options") or {})}   # cap runaway generations
        self.keep_alive = config.get("ollama_keep_alive", "10m")
        self._http = httpx.AsyncClient(base_url=self.base, timeout=timeout or float(config.get("ollama_timeout", 120)),
                                       transport=transport)

    async def aclose(self) -> None:
        await self._http.aclose()

    async def chat(self, messages: list[dict], tools: list[dict] | None = None) -> LLMResponse:
        body: dict[str, Any] = {
            "model": self.model, "messages": messages, "stream": False, "think": False,
            "options": self.options, "keep_alive": self.keep_alive,
        }
        if tools:
            body["tools"] = tools
        t0 = time.perf_counter()
        try:
            r = await self._http.post("/api/chat", json=body)
            r.raise_for_status()
            data = r.json()
        except (httpx.ConnectError, httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError) as exc:
            raise LLMUnavailable(f"{type(exc).__name__}: {exc}") from exc
        except httpx.HTTPStatusError as exc:
            raise LLMUnavailable(f"HTTP {exc.response.status_code}: {exc.response.text[:200]}") from exc
        except ValueError as exc:
            raise LLMUnavailable(f"bad JSON from Ollama: {exc}") from exc
        latency = time.perf_counter() - t0

        msg = data.get("message") or {}
        content = _THINK.sub("", msg.get("content") or "").strip()
        calls = _normalise_calls(msg.get("tool_calls") or [])
        fallback = False
        if not calls and content:
            calls = calls_from_content(content)
            fallback = bool(calls)
            if fallback:
                log.info("tool call recovered from message content")
        return LLMResponse(
            content=content, tool_calls=calls,
            prompt_eval_count=int(data.get("prompt_eval_count") or 0), eval_count=int(data.get("eval_count") or 0),
            latency=latency, model=self.model, from_content_fallback=fallback, message=msg,
        )

    async def warmup(self) -> bool:
        """Load the model into memory with a tiny request. Returns False when unavailable."""
        try:
            await self.chat([{"role": "user", "content": "ok"}])
            return True
        except LLMUnavailable as exc:
            log.warning("warmup failed: %s", exc)
            return False
