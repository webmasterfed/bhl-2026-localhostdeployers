import asyncio

from brain import _stubs, fake_tools as ft
from brain.registry import Registry, RunContext, truncate_for_llm
from brain.backend import load_backend

KALI = None


def setup_function(_):
    ft.reset(); _stubs.reset()


def mk():
    events = []

    async def emit(e):
        events.append(e)
    return Registry({}, load_backend("fake")), RunContext(), events, emit


def run(coro):
    return asyncio.run(coro)


def test_dispatch_emits_and_audits():
    reg, ctx, events, emit = mk()
    r = run(reg.dispatch("get_change", {"change_id": "chg_12", "bogus": 1}, ctx, emit))
    assert r["change_id"] == "chg_12" and "chg_12" in ctx.changes
    assert [e["type"] for e in events] == ["tool_start", "tool_end"]
    assert events[0]["kind"] == "read" and events[0]["title"] == "Reading change chg_12"
    assert events[1]["status"] == "completed" and "hunk" in events[1]["summary"]
    a = _stubs.AUDIT[-1]
    assert a["action"] == "tool_called" and set(a["details"]) == {"tool", "args", "ok", "result_summary", "latency_ms"}
    assert a["details"]["args"] == {"change_id": "chg_12"}


def test_unknown_tool_and_error_status():
    reg, ctx, events, emit = mk()
    assert "error" in run(reg.dispatch("nope", {}, ctx, emit))
    assert events[-1]["status"] == "failed"


def test_context_tracks_sources_and_notes():
    reg, ctx, _, emit = mk()
    run(reg.dispatch("get_change_notes", {"path": "ssh/authorized_keys"}, ctx, emit))
    run(reg.dispatch("search_playbooks", {"query": "ssh key"}, ctx, emit))
    assert ctx.seen_notes == {"note_2"} and ("knowledge/data/runbooks/persistence-ssh-keys.md", "## 2. Response") in ctx.seen_sources


def test_submit_verdict_injects_change_id_and_validates():
    reg, ctx, events, emit = mk()
    run(reg.dispatch("get_change", {"change_id": "chg_12"}, ctx, emit))
    run(reg.dispatch("get_change_notes", {}, ctx, emit))
    run(reg.dispatch("search_playbooks", {"query": "ssh"}, ctx, emit))
    ctx.change_id = "chg_12"
    kali = ctx.changes["chg_12"]["hunks"][1]["lines"][2]["text"]
    good = {"verdict": "THEIRS", "confidence": "high", "reason": "x", "evidence": [{"hunk_id": 2, "text": kali}],
            "matched_note_ids": ["note_2"],
            "sources": [{"source_file": "knowledge/data/runbooks/persistence-ssh-keys.md", "section": "## 2. Response"}],
            "recommended_action": {"type": "revert_hunks", "hunk_ids": [2]}, "change_id": "WRONG"}
    bad = dict(good, evidence=[{"hunk_id": 2, "text": "made up"}])
    r = run(reg.dispatch("submit_verdict", bad, ctx, emit))
    assert r["ok"] is False and ctx.verdict is None
    r = run(reg.dispatch("submit_verdict", good, ctx, emit))
    assert r["ok"] and ctx.verdict["change_id"] == "chg_12" and ctx.verdict["verdict_id"].startswith("vrd_")
    assert [a["details"]["valid"] for a in _stubs.AUDIT if a["action"] == "verdict_saved"] == [False, True]


def test_submit_verdict_requires_loaded_change():
    reg, ctx, _, emit = mk()
    ctx.change_id = "chg_12"
    assert run(reg.dispatch("submit_verdict", {}, ctx, emit))["ok"] is False


def test_truncation_only_for_llm_copy():
    big = {"hunks": [{"hunk_id": 1, "lines": [{"op": "+", "text": str(i)} for i in range(100)]}]}
    t = truncate_for_llm(big)
    assert len(t["hunks"][0]["lines"]) == 60 and t["diff_truncated"] and len(big["hunks"][0]["lines"]) == 100


def test_tool_list_options():
    reg, *_ = mk()
    names = lambda inc: {t["function"]["name"] for t in reg.ollama_tools(inc)}  # noqa: E731
    assert "submit_verdict" in names(True) and "submit_verdict" not in names(False)
    sv = [t for t in reg.ollama_tools() if t["function"]["name"] == "submit_verdict"][0]["function"]
    assert "change_id" not in sv["parameters"]["properties"]


def test_evidence_line_reference_is_resolved_from_full_change():
    reg, ctx, events, emit = mk()
    run(reg.dispatch("get_change", {"change_id": "chg_12"}, ctx, emit))
    run(reg.dispatch("get_change_notes", {}, ctx, emit))
    run(reg.dispatch("search_playbooks", {"query": "ssh"}, ctx, emit))
    ctx.change_id = "chg_12"
    v = {"verdict": "THEIRS", "confidence": "high", "reason": "x", "evidence": [{"hunk_id": 2, "line": 3}],
         "matched_note_ids": ["note_2"],
         "sources": [{"source_file": "knowledge/data/runbooks/persistence-ssh-keys.md", "section": "## 2. Response"}],
         "recommended_action": {"type": "revert_hunks", "hunk_ids": [2]}}
    r = run(reg.dispatch("submit_verdict", v, ctx, emit))
    assert r["ok"] and ctx.verdict["evidence"][0]["text"].endswith("root@kali")
    assert set(ctx.verdict["evidence"][0]) == {"hunk_id", "text"}
    bad = dict(v, evidence=[{"hunk_id": 2, "line": 99}])
    assert run(reg.dispatch("submit_verdict", bad, ctx, emit))["ok"] is False
