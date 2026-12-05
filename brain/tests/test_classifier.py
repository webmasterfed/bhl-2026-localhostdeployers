"""The trained change classifier and the judge path that lets it decide."""
import asyncio

from brain import _stubs, classifier, fake_tools as ft
from brain.backend import load_backend
from brain.classifier import dataset, features, train
from brain.classifier.model import LogReg
from brain.judge import judge_change
from brain.llm import LLMUnavailable
from brain.registry import Registry
from brain.tests.fakes import ScriptedLLM, reply

CFG = {"decision_engine": "classifier"}


def setup_function(_):
    ft.reset(); _stubs.reset()


def run(change_id, llm=None):
    events = []

    async def emit(e):
        events.append(e)
    reg = Registry({}, load_backend("fake"))
    v = asyncio.run(judge_change(change_id, emit, None, registry=reg,
                                 llm=llm or ScriptedLLM(LLMUnavailable("no model")), config=CFG))
    return v, events


def tools_called():
    return [a["details"]["tool"] for a in _stubs.AUDIT if a["action"] == "tool_called"]


def test_labels_line_up_with_samples():
    for ev, labels in dataset.generate(150, seed=11):
        hunks = features.change_samples(ev)
        assert len(hunks) == len(labels)
        for hs, labs in zip(hunks, labels):
            assert len(hs["lines"]) == len(labs)
            assert set(labs) <= set(dataset.CLASSES)


def test_generator_keeps_demo_lines_out():
    text = "\n".join(ln["text"] for ev, _ in dataset.generate(400, seed=5) for h in ev["hunks"] for ln in h["lines"])
    for demo_line in ("203.0.113.7", "PL48 1020 4900", "ania@backup", "monitor.internal", "README_DECRYPT"):
        assert demo_line not in text


def test_model_save_load_roundtrip(tmp_path):
    data = dataset.generate(120, seed=3)
    X, y = train.samples_of(data)
    m = LogReg.fit(X, y, dataset.CLASSES, epochs=2)
    m.meta = {"thresholds": {"theirs": 0.9, "ours": 0.1}}
    path = tmp_path / "m.json"
    m.save(path, prune=0)
    m2 = LogReg.load(path)
    for feats in X[:20]:
        assert [round(p, 3) for p in m.proba(feats)] == [round(p, 3) for p in m2.proba(feats)]
    assert classifier.thresholds(m2) == {"theirs": 0.9, "ours": 0.1}


def test_shipped_model_gets_the_demo_scenario_right():
    rows = train.demo_check(classifier.load())
    assert len(rows) == 9
    assert all(r["correct"] for r in rows), rows
    attacks = {r["step"]: r["technique"] for r in rows if r["truth"] == "attack"}
    assert attacks[3] == "T1098.004" and attacks[4] == "T1053.003" and attacks[5] == "T1685"
    assert attacks[6] == "T1565.001" and attacks[7] == "T1486"


def test_shipped_model_reports_its_accuracy():
    meta = classifier.load().meta
    assert meta["holdout"]["hunk_accuracy"] >= 0.95
    assert meta["unseen_vocab"]["hunk_accuracy"] >= 0.85


def test_classifier_decides_theirs_with_cited_source_and_never_reads_notes():
    v, events = run("chg_12")
    assert v["verdict"] == "THEIRS" and v["recommended_action"] == {"type": "revert_hunks", "hunk_ids": [2]}
    assert "root@kali" in v["evidence"][0]["text"]
    assert v["sources"] and v["sources"][0]["technique_id"] == "T1098.004"
    assert v["matched_note_ids"] == []
    assert "get_change_notes" not in tools_called() and "classify_change" in tools_called()
    saved = [a["details"] for a in _stubs.AUDIT if a["action"] == "verdict_saved"]
    assert saved[-1]["valid"] is True
    assert events[-1]["level"] == "red"


def test_classifier_accepts_a_routine_change_without_any_note():
    v, _ = run("chg_13")
    assert v["verdict"] == "OURS" and v["recommended_action"] == {"type": "accept"}
    assert v["matched_note_ids"] == [] and "get_change_notes" not in tools_called()


def test_classifier_restores_an_encrypted_file():
    v, _ = run("chg_15")
    assert v["verdict"] == "THEIRS" and v["recommended_action"] == {"type": "restore_file"}
    assert v["sources"][0]["technique_id"] == "T1486"


def test_llm_only_writes_the_explanation():
    llm = ScriptedLLM(reply(content="An unknown root key from a Kali machine gives the attacker a way back in."))
    v, _ = run("chg_12", llm)
    assert v["verdict"] == "THEIRS"
    assert "Kali machine" in v["reason"] and v["reason"].startswith("Model: ")
    assert [a["action"] for a in _stubs.AUDIT].count("llm_called") == 1


def test_decision_thresholds():
    from brain.judge import _classifier_verdict
    change = {"path": "a.yaml", "hunks": [{"hunk_id": 1, "lines": [{"op": "+", "text": "x: 1"}]}]}

    def pred(p):
        return {"p_malicious": p, "technique": "T1685", "label": "security logging or tools disabled",
                "thresholds": {"theirs": 0.85, "ours": 0.15}, "model": {"holdout_accuracy": 0.99},
                "hunks": [{"hunk_id": 1, "p_malicious": p, "technique": "T1685", "label": "x",
                           "evidence": "x: 1", "signals": ["s"]}]}
    assert _classifier_verdict(change, pred(0.95))["verdict"] == "THEIRS"
    assert _classifier_verdict(change, pred(0.95))["recommended_action"] == {"type": "revert_hunks", "hunk_ids": [1]}
    mid = _classifier_verdict(change, pred(0.5))
    assert mid["verdict"] == "UNEXPLAINED" and mid["recommended_action"] == {"type": "ask_human"}
    assert mid["evidence"] == [{"hunk_id": 1, "text": "x: 1"}]
    low = _classifier_verdict(change, pred(0.05))
    assert low["verdict"] == "OURS" and low["recommended_action"] == {"type": "accept"}
