import asyncio
import json

import httpx
import pytest

from brain.llm import LLMUnavailable, OllamaClient, calls_from_content

CFG = {"ollama_url": "http://x", "ollama_model": "m", "ollama_options": {"num_ctx": 1}, "ollama_keep_alive": "1m"}


def client(handler):
    return OllamaClient(CFG, transport=httpx.MockTransport(handler))


def run(coro):
    return asyncio.run(coro)


def test_structured_tool_call_and_request_body():
    seen = {}

    def handler(req):
        seen.update(json.loads(req.content))
        return httpx.Response(200, json={
            "message": {"role": "assistant", "content": "", "tool_calls": [
                {"function": {"name": "get_change", "arguments": {"change_id": "chg_1"}}}]},
            "prompt_eval_count": 11, "eval_count": 5})

    r = run(client(handler).chat([{"role": "user", "content": "hi"}], tools=[{"type": "function"}]))
    assert r.tool_calls == [{"name": "get_change", "arguments": {"change_id": "chg_1"}}]
    assert (r.prompt_eval_count, r.eval_count) == (11, 5) and r.latency >= 0
    assert seen["stream"] is False and seen["think"] is False and seen["keep_alive"] == "1m"
    assert seen["options"] == {"num_predict": 800, "num_ctx": 1} and seen["tools"]


def test_json_content_fallback():
    def handler(req):
        return httpx.Response(200, json={"message": {"content":
            '```json\n{"name":"submit_verdict","arguments":{"verdict":"OURS"}}\n```'}})
    r = run(client(handler).chat([]))
    assert r.from_content_fallback and r.tool_calls[0]["name"] == "submit_verdict"


def test_bare_verdict_and_think_stripped():
    assert calls_from_content('{"verdict":"OURS","recommended_action":{"type":"accept"}}')[0]["name"] == "submit_verdict"
    assert calls_from_content("just text") == []

    def handler(req):
        return httpx.Response(200, json={"message": {"content": "<think>hmm</think>done"}})
    assert run(client(handler).chat([])).content == "done"


def test_string_arguments_parsed():
    def handler(req):
        return httpx.Response(200, json={"message": {"tool_calls": [
            {"function": {"name": "t", "arguments": '{"a": 1}'}}]}})
    assert run(client(handler).chat([])).tool_calls[0]["arguments"] == {"a": 1}


def test_unavailable_on_connect_error_and_404():
    def boom(req):
        raise httpx.ConnectError("refused")
    with pytest.raises(LLMUnavailable):
        run(client(boom).chat([]))
    with pytest.raises(LLMUnavailable):
        run(client(lambda r: httpx.Response(404, text="model not found")).chat([]))
    assert run(client(boom).warmup()) is False
