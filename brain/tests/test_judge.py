"""Hybrid routing: rules / classifier high / classifier low / agent / model down, validation, related changes."""
import asyncio
import copy

from brain import _stubs, classifier, fake_tools as ft
from brain.backend import load_backend
from brain.judge import judge_change
from brain.llm import LLMUnavailable
from brain.registry import Registry
from brain.tests.fakes import ScriptedLLM, call, reply

SSH_SRC = {"source_file": "knowledge/data/runbooks/persistence-ssh-keys.md", "section": "## 2. Response",
           "technique_id": "T1098.004"}
CFG = {"max_agent_steps": 8, "decision_engine": "hybrid"}


def setup_function(_):
    ft.reset(); _stubs.reset()


def run_judge(change_id, llm, config=None, registry=None):
    events = []

    async def emit(e):
        events.append(e)
    reg = registry or Registry({}, load_backend("fake"))
    v = asyncio.run(judge_change(change_id, emit, None, registry=reg, llm=llm, config={**CFG, **(config or {})}))
    return v, events


def kali():
    return ft.get_change("chg_12")["hunks"][1]["lines"][2]["text"]


def tools_called():
    return [a["details"]["tool"] for a in _stubs.AUDIT if a["action"] == "tool_called"]


def llm_calls():
    return [a for a in _stubs.AUDIT if a["action"] == "llm_called"]


def scored(monkeypatch, p, hunk_scores=None):
    """Make the classifier return overall score p (hunk 2 = the root@kali hunk; hunk 1 stays as it is)."""
    real = classifier.predict_change

    def fake(change, model=None):
        pred = real(change, model)
        for h in pred["hunks"]:
            if hunk_scores is None and h["hunk_id"] in (2, None, 1) and len(pred["hunks"]) and \
                    h["p_malicious"] == max(x["p_malicious"] for x in pred["hunks"]):
                h["p_malicious"] = p
                for ln in h["lines"]:
                    ln["p_malicious"] = p
        pred["p_malicious"] = max(h["p_malicious"] for h in pred["hunks"])
        return pred
    monkeypatch.setattr(classifier, "predict_change", fake)


def agent_verdict(**kw):
    d = dict(verdict="DANGEROUS", confidence="medium", reason="unannounced root key",
             evidence=[{"hunk_id": 2, "text": kali()}], sources=[SSH_SRC],
             recommended_action={"type": "revert_hunks", "hunk_ids": [2]})
    d.update(kw)
    return d


# ------------------------------------------------------------------------------- 1. rules
def test_encrypted_is_decided_by_rules_without_classifier_or_llm(monkeypatch):
    monkeypatch.setattr(classifier, "predict_change", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no")))
    llm = ScriptedLLM()      # any call would raise
    v, events = run_judge("chg_15", llm)
    assert v["verdict"] == "DANGEROUS" and v["decided_by"] == "rules" and v["classifier_score"] is None
    assert v["recommended_action"] == {"type": "restore_file"} and v["sources"][0]["technique_id"] == "T1486"
    assert llm.calls == [] and "classify_change" not in tools_called()
    assert events[-1]["level"] == "red"


# ------------------------------------------------------------------------------- 2. classifier
def test_classifier_high_is_dangerous_with_cited_technique_and_llm_explanation():
    llm = ScriptedLLM(reply(content="An unknown root key from a Kali box gives the attacker a way back in."))
    v, events = run_judge("chg_12", llm)
    assert v["verdict"] == "DANGEROUS" and v["decided_by"] == "classifier" and v["classifier_score"] > 0.85
    assert v["recommended_action"] == {"type": "revert_hunks", "hunk_ids": [2]}
    assert "root@kali" in v["evidence"][0]["text"] and v["evidence"][0]["hunk_id"] == 2
    assert v["sources"] == [SSH_SRC]                      # from get_technique(T1098.004)
    assert "Kali box" in v["reason"] and "tool_calls" not in v
    assert tools_called() == ["get_change", "classify_change", "get_technique"]
    assert len(llm_calls()) == 1 and llm.calls[0][-1]["content"].count("root@kali") >= 1
    assert events[-1]["level"] == "red" and events[-2]["type"] == "verdict"
    assert [a for a in _stubs.AUDIT if a["action"] == "verdict_saved"][-1]["details"]["valid"] is True


def test_classifier_high_with_model_down_uses_a_template_sentence():
    v, _ = run_judge("chg_12", ScriptedLLM(LLMUnavailable("down")))
    assert v["verdict"] == "DANGEROUS" and v["decided_by"] == "classifier"
    assert "T1098.004" in v["reason"] and "root@kali" in v["reason"]


def test_explanation_that_contradicts_dangerous_falls_back_to_the_template():
    llm = ScriptedLLM(reply(content="This is routine for maintaining persistence on key-based systems."))
    v, _ = run_judge("chg_12", llm)
    assert v["verdict"] == "DANGEROUS" and "routine" not in v["reason"] and "T1098.004" in v["reason"]


def test_classifier_low_is_safe_and_accepts():
    llm = ScriptedLLM(reply(content="Only the web port changed."))
    v, events = run_judge("chg_13", llm)
    assert v["verdict"] == "SAFE" and v["decided_by"] == "classifier" and v["classifier_score"] <= 0.15
    assert v["recommended_action"] == {"type": "accept"} and v["sources"] == []
    # evidence: the lowest-risk changed line of each hunk with its score (never "Evidence: none")
    assert v["evidence"] and all({"hunk_id", "text", "score"} <= set(e) and e["score"] <= 0.15 for e in v["evidence"])
    assert v["evidence"][0]["text"].strip() == "port: 80"
    assert v["reason"] == "Only the web port changed." and events[-1]["level"] == "green"
    assert "get_technique" not in tools_called()


def test_no_route_reads_change_notes():
    run_judge("chg_12", ScriptedLLM(LLMUnavailable("x")))
    run_judge("chg_13", ScriptedLLM(LLMUnavailable("x")))
    run_judge("chg_15", ScriptedLLM())
    assert "get_change_notes" not in tools_called()


def test_classifier_high_without_a_citable_source_becomes_review(monkeypatch):
    real = classifier.predict_change

    def fake(change, model=None):
        pred = real(change, model)
        pred["technique"] = "T9999"
        for h in pred["hunks"]:
            h["technique"] = "T9999"
        return pred
    monkeypatch.setattr(classifier, "predict_change", fake)
    v, _ = run_judge("chg_12", ScriptedLLM(LLMUnavailable("x")))
    assert v["verdict"] == "REVIEW" and v["decided_by"] == "classifier" and v["recommended_action"]["type"] == "ask_human"
    saved = [a for a in _stubs.AUDIT if a["action"] == "verdict_saved"][-1]["details"]
    assert saved["valid"] is False and any("source" in e for e in saved["validation_errors"])


# ------------------------------------------------------------------------------- 3. agent
def test_agent_valid_verdict(monkeypatch):
    scored(monkeypatch, 0.5)
    llm = ScriptedLLM(reply(call("search_playbooks", query="ssh authorized_keys")),
                      reply(call("get_related_changes", change_id="chg_12")),
                      reply(call("submit_verdict", **agent_verdict())))
    v, events = run_judge("chg_12", llm)
    assert v["verdict"] == "DANGEROUS" and v["decided_by"] == "agent" and v["classifier_score"] == 0.5
    assert v["tool_calls"] == 2 and v["recommended_action"] == {"type": "revert_hunks", "hunk_ids": [2]}
    first = llm.calls[0][1]["content"]                    # compact diff + per-line scores + runner-up
    assert "P(attack)=0.50" in first and "T1098.004" in first and "runner-up" in first and "root@kali" in first
    assert llm.calls[0][0]["role"] == "system"
    assert tools_called() == ["get_change", "classify_change", "search_playbooks", "get_related_changes",
                              "submit_verdict"]
    assert events[-1]["level"] == "red"


def test_agent_tools_are_the_documented_five(monkeypatch):
    scored(monkeypatch, 0.5)
    seen = {}

    class Spy(ScriptedLLM):
        async def chat(self, messages, tools=None):
            seen["names"] = sorted(t["function"]["name"] for t in tools)
            return await super().chat(messages, tools)
    run_judge("chg_12", Spy(reply(call("search_playbooks", query="ssh")), reply(call("submit_verdict", **agent_verdict()))))
    assert seen["names"] == ["get_file_history", "get_related_changes", "get_technique", "search_playbooks",
                             "submit_verdict"]


def test_agent_invalid_once_gets_the_errors_then_succeeds(monkeypatch):
    scored(monkeypatch, 0.5)
    bad = agent_verdict(sources=[{"source_file": "x.md", "section": "## 1"}])
    llm = ScriptedLLM(reply(call("search_playbooks", query="ssh")), reply(call("submit_verdict", **bad)),
                      reply(call("submit_verdict", **agent_verdict())))
    v, _ = run_judge("chg_12", llm)
    assert v["verdict"] == "DANGEROUS" and v["decided_by"] == "agent"
    assert "was not returned by" in llm.calls[2][-1]["content"]


def test_agent_invalid_twice_is_review_ask_human(monkeypatch):
    scored(monkeypatch, 0.5)
    bad = agent_verdict(sources=[{"source_file": "x.md", "section": "## 1"}])
    v, events = run_judge("chg_12", ScriptedLLM(reply(call("submit_verdict", **bad)),
                                                reply(call("submit_verdict", **bad))))
    assert v["verdict"] == "REVIEW" and v["recommended_action"] == {"type": "ask_human"}
    assert v["decided_by"] == "agent" and v["classifier_score"] == 0.5 and events[-1]["level"] == "yellow"
    assert [e["hunk_id"] for e in v["evidence"]] == [2]              # the flagged hunk, so a revert can be offered
    saved = [a for a in _stubs.AUDIT if a["action"] == "verdict_saved"][-1]["details"]
    assert saved["valid"] is False and saved["validation_errors"]


def test_agent_no_tool_call_is_review(monkeypatch):
    scored(monkeypatch, 0.5)
    v, _ = run_judge("chg_12", ScriptedLLM(reply(content="looks fine"), reply(content="really")))
    assert v["verdict"] == "REVIEW" and v["decided_by"] == "agent"


def test_agent_repeated_identical_calls_stop(monkeypatch):
    scored(monkeypatch, 0.5)
    s = call("search_playbooks", query="ssh")
    v, _ = run_judge("chg_12", ScriptedLLM(reply(s), reply(s), reply(s), reply(s)))
    assert v["verdict"] == "REVIEW"


def test_agent_dangerous_needs_source_and_evidence(monkeypatch):
    scored(monkeypatch, 0.5)
    for bad in (agent_verdict(sources=[]), agent_verdict(evidence=[])):
        ft.reset(); _stubs.reset()
        v, _ = run_judge("chg_12", ScriptedLLM(reply(call("submit_verdict", **bad)), reply(call("submit_verdict", **bad))))
        assert v["verdict"] == "REVIEW"


def test_agent_cannot_call_it_dangerous_on_lines_the_classifier_scored_low(monkeypatch):
    scored(monkeypatch, 0.3)
    search = call("search_playbooks", query="ssh")
    v, _ = run_judge("chg_12", ScriptedLLM(reply(search), reply(call("submit_verdict", **agent_verdict())),
                                           reply(call("submit_verdict", **agent_verdict()))))
    assert v["verdict"] == "REVIEW" and v["recommended_action"] == {"type": "ask_human"}
    ft.reset(); _stubs.reset()
    review = agent_verdict(verdict="REVIEW", recommended_action={"type": "ask_human"})
    llm = ScriptedLLM(reply(search), reply(call("submit_verdict", **agent_verdict())),
                      reply(call("submit_verdict", **review)))
    v, _ = run_judge("chg_12", llm)                      # told why, the agent corrects itself
    assert v["verdict"] == "REVIEW" and v["decided_by"] == "agent" and "scored the evidence lines" in llm.calls[2][-1]["content"]


def test_agent_safe_needs_evidence_and_hunks_must_exist(monkeypatch):
    scored(monkeypatch, 0.5)
    safe = agent_verdict(verdict="SAFE", sources=[], evidence=[], recommended_action={"type": "accept"})
    v, _ = run_judge("chg_12", ScriptedLLM(reply(call("submit_verdict", **safe)), reply(call("submit_verdict", **safe))))
    assert v["verdict"] == "REVIEW"
    ft.reset(); _stubs.reset()
    ok = dict(safe, evidence=[{"hunk_id": 1, "line": 2}])        # evidence by (hunk, line number)
    v, _ = run_judge("chg_12", ScriptedLLM(reply(call("submit_verdict", **ok))))
    assert v["verdict"] == "SAFE" and v["decided_by"] == "agent" and v["evidence"][0]["hunk_id"] == 1 and v["evidence"][0]["text"].startswith("ssh-ed25519")
    ft.reset(); _stubs.reset()
    bad = agent_verdict(recommended_action={"type": "revert_hunks", "hunk_ids": [7]})
    v, _ = run_judge("chg_12", ScriptedLLM(reply(call("submit_verdict", **bad)), reply(call("submit_verdict", **bad))))
    assert v["verdict"] == "REVIEW"


def test_model_down_in_the_agent_branch_is_review_by_rules(monkeypatch):
    scored(monkeypatch, 0.5)
    v, events = run_judge("chg_12", ScriptedLLM(LLMUnavailable("down")))
    assert v["verdict"] == "REVIEW" and v["decided_by"] == "rules" and v["classifier_score"] == 0.5
    assert v["recommended_action"] == {"type": "ask_human"} and [e["hunk_id"] for e in v["evidence"]] == [2]
    assert any(e["type"] == "text" and "unavailable" in e["text"] for e in events)


def test_missing_classifier_sends_the_change_to_the_agent(monkeypatch):
    def boom(*a, **k):
        raise classifier.ModelMissing("model.json not found")
    monkeypatch.setattr(classifier, "predict_change", boom)
    llm = ScriptedLLM(reply(call("search_playbooks", query="ssh")), reply(call("submit_verdict", **agent_verdict())))
    v, _ = run_judge("chg_12", llm)
    assert v["decided_by"] == "agent" and v["classifier_score"] is None
    assert "Classifier: unavailable" in llm.calls[0][1]["content"]


def test_rejudge_does_not_reopen_a_closed_change():
    ft.WORLD.changes["chg_12"]["status"] = "reverted"
    v, _ = run_judge("chg_12", ScriptedLLM(LLMUnavailable("x")))
    assert v["verdict"] == "DANGEROUS" and ft.get_change("chg_12")["status"] == "reverted"


# ------------------------------------------------------------------------------- get_related_changes
def test_get_related_changes():
    other = copy.deepcopy(ft.WORLD.changes["chg_12"])
    other.update(change_id="chg_20", detected_at="2026-12-05T15:10:00Z", status="judged")      # same file, 4 min before
    ft.WORLD.add(other)
    old = copy.deepcopy(other)
    old.update(change_id="chg_21", detected_at="2026-12-05T09:00:00Z", path="cron/crontab")      # far outside the window
    ft.WORLD.add(old)
    _stubs.save_verdict({"change_id": "chg_20", "verdict": "SAFE", "confidence": "high", "reason": "x"})
    reg = Registry({}, load_backend("fake"))
    fn = reg.tools["get_related_changes"]["fn"]
    r = fn(change_id="chg_12", window_minutes=3)                 # chg_13 is 2.5 min later; chg_20 is 4 min earlier
    assert [x["change_id"] for x in r["related"]] == ["chg_13"] and r["related"][0]["verdict"] is None
    r = fn(change_id="chg_12", window_minutes=10)
    assert [x["change_id"] for x in r["related"]] == ["chg_20", "chg_13", "chg_15"] and r["related"][0]["verdict"] == "SAFE"
    assert r["file_changed_before"] == 1 and r["window_minutes"] == 10 and "chg_21" not in str(r)
    wide = fn(change_id="chg_12", window_minutes=24 * 60)
    assert "chg_21" in {x["change_id"] for x in wide["related"]}
    assert "error" in reg.tools["get_related_changes"]["fn"](change_id="chg_999")
    # read-only: nothing changed status
    assert ft.get_change("chg_12")["status"] == "pending"


# ------------------------------------------------------------------ agent loop guards
class RecordingLLM(ScriptedLLM):
    def __init__(self, *script):
        super().__init__(*script)
        self.tools_seen: list[list[str]] = []

    async def chat(self, messages, tools=None):
        self.tools_seen.append([t["function"]["name"] for t in (tools or [])])
        return await super().chat(messages, tools)


def test_repeated_identical_call_stops_the_investigation_and_forces_submit(monkeypatch):
    scored(monkeypatch, 0.5)
    search = call("search_playbooks", query="ssh")
    llm = RecordingLLM(reply(search), reply(search), reply(call("submit_verdict", **agent_verdict())))
    v, _ = run_judge("chg_12", llm)
    assert v["decided_by"] == "agent" and v["verdict"] == "DANGEROUS"
    assert len(llm.tools_seen) == 3 and llm.tools_seen[-1] == ["submit_verdict"]   # last call: only submit offered
    assert tools_called().count("search_playbooks") == 1                           # the repeat was never executed


def test_get_related_changes_only_once_per_verdict(monkeypatch):
    scored(monkeypatch, 0.5)
    rel1, rel2 = call("get_related_changes", change_id="chg_12"), call("get_related_changes", change_id="chg_12", window_minutes=5)
    llm = RecordingLLM(reply(rel1), reply(rel2), reply(call("submit_verdict", **agent_verdict(
        verdict="REVIEW", sources=[], recommended_action={"type": "ask_human"}))))
    v, _ = run_judge("chg_12", llm)
    assert tools_called().count("get_related_changes") == 1
    assert v["verdict"] == "REVIEW" and llm.tools_seen[-1] == ["submit_verdict"]


def test_time_budget_forces_submit_without_further_tools(monkeypatch):
    scored(monkeypatch, 0.5)
    review = agent_verdict(verdict="REVIEW", sources=[], recommended_action={"type": "ask_human"})
    llm = RecordingLLM(reply(call("submit_verdict", **review)))
    v, _ = run_judge("chg_12", llm, config={"agent_time_budget_seconds": 0})
    assert v["verdict"] == "REVIEW" and v["decided_by"] == "agent" and llm.tools_seen == [["submit_verdict"]]


def test_step_limit_forces_submit_and_an_invalid_forced_verdict_becomes_review(monkeypatch):
    scored(monkeypatch, 0.5)
    llm = RecordingLLM(reply(call("search_playbooks", query="ssh")), reply(call("get_technique", technique_id="T1098.004")),
                       reply(call("submit_verdict", **agent_verdict(sources=[]))))     # DANGEROUS without a source
    v, _ = run_judge("chg_12", llm, config={"max_agent_steps": 2})
    assert llm.tools_seen[-1] == ["submit_verdict"]
    assert v["verdict"] == "REVIEW" and v["recommended_action"] == {"type": "ask_human"}
