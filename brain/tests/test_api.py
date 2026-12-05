import asyncio

from brain import _stubs, fake_tools as ft
from brain.api import Brain
from brain.backend import load_backend
from brain.llm import LLMUnavailable
from brain.registry import Registry
from brain.tests.fakes import ScriptedLLM, call, reply
from brain.tests.test_judge import SSH_SRC, kali, theirs

CFG = {"max_agent_steps": 8, "auto_accept_ours": False}


def setup_function(_):
    ft.reset(); _stubs.reset()


def make(llm, cfg=None):
    return Brain({**CFG, **(cfg or {})}, llm=llm, registry=Registry(CFG, load_backend("fake")))


class Harness:
    def __init__(self, answers=("approved",)):
        self.events, self.requests, self.answers = [], [], list(answers)

    async def emit(self, e):
        self.events.append(e)

    async def ask(self, req):
        self.requests.append(req)
        return self.answers.pop(0) if self.answers else "rejected"

    def texts(self):
        return "".join(e["text"] for e in self.events if e["type"] == "text")


def prompt(brain, text, h, session="s1"):
    return asyncio.run(brain.handle_prompt(session, text, h.emit, h.ask))


def test_judge_theirs_approved_reverts():
    h = Harness(["approved"])
    llm = ScriptedLLM(reply(call("submit_verdict", **theirs())))
    assert prompt(make(llm), "Is chg_12 ours?", h) == "end_turn"
    req = h.requests[0]
    assert req["request_id"] == "perm_1" and req["action"] == {"type": "revert_hunks", "change_id": "chg_12", "hunk_ids": [2]}
    assert req["title"] == "Revert 1 hunk in ssh/authorized_keys" and req["path"] == "ssh/authorized_keys"
    assert "root@kali" in req["old_text"] and "root@kali" not in req["new_text"] and "THEIRS" in req["explanation"]
    assert _stubs.ACTION_LOG == [{"action": "revert_hunks", "change_id": "chg_12", "hunk_ids": [2]}]
    assert ft.get_change("chg_12")["status"] == "reverted"
    assert "Reverted 1 hunk(s) in ssh/authorized_keys." in h.texts()
    acts = [a["action"] for a in _stubs.AUDIT]
    assert acts.index("permission_requested") < acts.index("permission_answered") < acts.index("hunks_reverted")


def test_permission_rejected_keeps_judged():
    h = Harness(["rejected"])
    prompt(make(ScriptedLLM(reply(call("submit_verdict", **theirs())))), "judge chg_12", h)
    assert _stubs.ACTION_LOG == [] and ft.get_change("chg_12")["status"] == "judged"
    assert "Kept as is." in h.texts()
    ans = [a for a in _stubs.AUDIT if a["action"] == "permission_answered"][0]
    assert ans["details"]["answer"] == "rejected" and ans["actor"] == "operator"


def test_unexplained_still_offers_revert_on_flagged_hunks():
    v = theirs(verdict="UNEXPLAINED", confidence="medium", matched_note_ids=[], sources=[],
               recommended_action={"type": "ask_human"})
    h = Harness(["rejected"])
    prompt(make(ScriptedLLM(reply(call("submit_verdict", **v)))), "judge chg_12", h)
    assert h.requests[0]["action"]["hunk_ids"] == [2]


def test_encrypted_offers_restore():
    h = Harness(["approved"])
    prompt(make(ScriptedLLM()), "judge chg_15", h)
    assert h.requests[0]["action"] == {"type": "restore_file", "change_id": "chg_15"}
    assert _stubs.ACTION_LOG[0]["action"] == "restore_file"


def test_ours_accept_asks_unless_auto_accept():
    ours = dict(verdict="OURS", confidence="high", reason="note_1", evidence=[{"hunk_id": 1, "text": "  port: 8080"}],
                matched_note_ids=["note_1"], sources=[], recommended_action={"type": "accept"})
    h = Harness(["approved"])
    prompt(make(ScriptedLLM(reply(call("submit_verdict", **ours)))), "judge chg_13", h)
    assert h.requests and ft.get_change("chg_13")["status"] == "accepted"
    ft.reset(); _stubs.reset()
    h = Harness([])
    prompt(make(ScriptedLLM(reply(call("submit_verdict", **ours))), {"auto_accept_ours": True}), "judge chg_13", h)
    assert h.requests == [] and ft.get_change("chg_13")["status"] == "accepted"


def test_judge_all_pending():
    h = Harness(["rejected", "rejected"])
    llm = ScriptedLLM(reply(call("submit_verdict", **theirs())),
                      reply(call("submit_verdict", verdict="OURS", confidence="high", reason="n",
                                 evidence=[{"hunk_id": 1, "text": "  port: 8080"}], matched_note_ids=["note_1"],
                                 sources=[], recommended_action={"type": "accept"})))
    prompt(make(llm), "judge all pending", h)
    alerts = [e["level"] for e in h.events if e["type"] == "alert"]
    assert alerts == ["red", "green", "red"]      # chg_15 (encrypted) judged without LLM


def test_revert_command_uses_existing_verdict():
    b = make(ScriptedLLM(reply(call("submit_verdict", **theirs()))))
    prompt(b, "judge chg_12", Harness(["rejected"]))
    h = Harness(["approved"])
    prompt(b, "revert chg_12", h)
    assert h.requests[0]["action"]["hunk_ids"] == [2] and ft.get_change("chg_12")["status"] == "reverted"


def test_status_router_without_llm():
    h = Harness()
    assert prompt(make(ScriptedLLM()), "what changed?", h) == "end_turn"
    assert "pending" in h.texts() and any(e.get("tool") == "get_status" for e in h.events)


def test_free_chat_uses_tools_without_submit_verdict():
    llm = ScriptedLLM(reply(call("get_file_history", path="ssh/authorized_keys")), reply(content="One change so far."))
    h = Harness()
    assert prompt(make(llm), "tell me about the ssh file", h) == "end_turn"
    assert "One change so far." in h.texts()
    names = {t["function"]["name"] for t in []}   # tools list checked via registry option
    assert "submit_verdict" not in {t["function"]["name"] for t in make(llm).registry.ollama_tools(False)}


def test_free_chat_max_steps_and_unavailable():
    spam = [reply(call("get_status")), reply(call("get_file_history", path="a")), reply(call("get_status"))] * 3
    b = make(ScriptedLLM(*spam), {"max_agent_steps": 3})
    assert prompt(b, "hello there", Harness()) == "max_turn_requests"
    h = Harness()
    assert prompt(make(ScriptedLLM(LLMUnavailable("down"))), "hello there", h) == "end_turn"
    assert "Local model unavailable" in h.texts()


def test_report_stub_and_unknown_change():
    h = Harness()
    assert prompt(make(ScriptedLLM()), "/report", h) == "end_turn"
    h = Harness()
    prompt(make(ScriptedLLM()), "judge chg_999", h)
    assert "don't know" in h.texts()


def test_watch_judges_and_cancels_cleanly():
    async def go():
        b = make(ScriptedLLM(reply(call("submit_verdict", **theirs())),
                             reply(call("submit_verdict", verdict="OURS", confidence="high", reason="n",
                                        evidence=[{"hunk_id": 1, "text": "  port: 8080"}],
                                        matched_note_ids=["note_1"], sources=[],
                                        recommended_action={"type": "accept"}))))
        b.poll_seconds, b.heartbeat_seconds = 0.05, 0.1
        h, cancelled = Harness(["approved", "approved", "approved"]), asyncio.Event()
        task = asyncio.create_task(b.watch("s", h.emit, h.ask, cancelled))
        await asyncio.sleep(0.5)
        cancelled.set()
        return await asyncio.wait_for(task, 2), h

    result, h = asyncio.run(go())
    assert result == "cancelled"
    assert [e["level"] for e in h.events if e["type"] == "alert"] == ["red", "green", "red"]
    assert "watching" in h.texts()
    assert ft.get_status()["pending"] == 0


def test_cancelled_task_returns_cancelled():
    async def go():
        b = make(ScriptedLLM())
        h = Harness()

        async def slow_ask(req):
            await asyncio.sleep(10)
        b2 = make(ScriptedLLM(reply(call("submit_verdict", **theirs()))))
        t = asyncio.create_task(b2.handle_prompt("s", "judge chg_12", h.emit, slow_ask))
        await asyncio.sleep(0.2)
        t.cancel()
        return await t
    assert asyncio.run(go()) == "cancelled"
