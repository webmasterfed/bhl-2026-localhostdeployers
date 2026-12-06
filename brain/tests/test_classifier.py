"""The trained change classifier and the judge path that lets it decide."""
from brain import _stubs, classifier, fake_tools as ft
from brain.classifier import dataset, features, train
from brain.classifier.model import LogReg

def setup_function(_):
    ft.reset(); _stubs.reset()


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


def test_predict_change_exposes_per_line_scores_and_runner_up():
    ch = ft.get_change("chg_12")
    pred = classifier.predict_change(ch)
    for h in pred["hunks"]:
        assert h["lines"] and all({"line", "text", "p_malicious", "technique", "p_technique"} <= set(ln)
                                  for ln in h["lines"])
        assert h["p_malicious"] == max(ln["p_malicious"] for ln in h["lines"])
        ru = h["runner_up"]
        assert set(ru) == {"class", "label", "probability"} and 0 <= ru["probability"] <= 1
    bad = next(h for h in pred["hunks"] if h["hunk_id"] == 2)
    assert "root@kali" in bad["lines"][0]["text"] and bad["lines"][0]["line"] == 3
    assert bad["technique"] == "T1098.004" and bad["runner_up"]["class"] == "benign"
