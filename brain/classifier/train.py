"""Train the change classifier, measure it, and save brain/classifier/model.json + MODEL_CARD.md.

    python -m brain.classifier.train            # full run (about a minute)
    python -m brain.classifier.train --quick    # smaller data, for a fast check

Three measurements, all on data the model did not train on:
  1. held-out:      20% of the generated changes, kept apart before training;
  2. unseen vocab:  a model trained on one half of every name pool (people, hosts, attacker hosts,
                    section names, script names, ...) tested on changes that use only the other half;
  3. demo scenario: the 8 steps of knowledge/scenario/run_demo.py, never part of the training data.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import random
import shutil
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from brain import classifier
from brain.classifier import dataset, features
from brain.classifier.dataset import BENIGN, CLASSES
from brain.classifier.model import LogReg

HERE = Path(__file__).resolve().parent
CARD = HERE / "MODEL_CARD.md"


def samples_of(data):
    X, y = [], []
    for ev, labels in data:
        for hs, labs in zip(features.change_samples(ev), labels):
            for (_i, _text, feats), lab in zip(hs["lines"], labs):
                X.append(feats)
                y.append(lab)
    return X, y


def decide(p: float, th: dict) -> str:
    return "DANGEROUS" if p >= th["theirs"] else "SAFE" if p <= th["ours"] else "REVIEW"


def evaluate(model: LogReg, data, th: dict) -> dict:
    """Hunk-level and change-level scores. A hunk is malicious if any of its lines is; its score is
    its worst line's P(malicious), and its predicted technique is that line's most likely class."""
    b = model.classes.index(BENIGN)
    n = ok_bin = ok_cls = n_lines = ok_lines = 0
    conf: Counter = Counter()
    per_true: Counter = Counter()
    per_pred: Counter = Counter()
    per_hit: Counter = Counter()
    dec: Counter = Counter()
    for ev, labels in data:
        worst = 0.0
        for hs, labs in zip(features.change_samples(ev), labels):
            best_pm, best_cls = -1.0, BENIGN
            for (_i, _t, feats), lab in zip(hs["lines"], labs):
                p = model.proba(feats)
                pm = 1 - p[b]
                n_lines += 1
                ok_lines += (pm >= 0.5) == (lab != BENIGN)
                if pm > best_pm:
                    top = max((i for i in range(len(p)) if i != b), key=lambda i: p[i])
                    best_pm, best_cls = pm, (model.classes[top] if pm >= 0.5 else BENIGN)
            truth = next((lab for lab in labs if lab != BENIGN), BENIGN)
            worst = max(worst, best_pm)
            n += 1
            ok_bin += (best_pm >= 0.5) == (truth != BENIGN)
            ok_cls += best_cls == truth
            conf[(truth, best_cls)] += 1
            per_true[truth] += 1
            per_pred[best_cls] += 1
            per_hit[truth] += best_cls == truth
        attack = any(lab != BENIGN for labs in labels for lab in labs)
        dec[("attack" if attack else "benign", decide(worst, th))] += 1
    changes = sum(dec.values())
    auto = sum(v for (t, d), v in dec.items() if d != "REVIEW")
    auto_ok = dec[("attack", "DANGEROUS")] + dec[("benign", "SAFE")]
    return {
        "hunks": n, "changes": changes, "lines": n_lines,
        "line_accuracy": round(ok_lines / n_lines, 4),
        "hunk_accuracy": round(ok_bin / n, 4),
        "technique_accuracy": round(ok_cls / n, 4),
        "per_class": {c: {"support": per_true[c],
                          "recall": round(per_hit[c] / per_true[c], 4) if per_true[c] else None,
                          "precision": round(per_hit[c] / per_pred[c], 4) if per_pred[c] else None}
                      for c in CLASSES},
        "decisions": {f"{t}->{d}": dec[(t, d)] for t in ("attack", "benign")
                      for d in ("DANGEROUS", "REVIEW", "SAFE")},
        "auto_decided": round(auto / changes, 4),
        "auto_decision_accuracy": round(auto_ok / auto, 4) if auto else None,
        "attacks_accepted": dec[("attack", "SAFE")],
        "benign_reverted": dec[("benign", "DANGEROUS")],
        "confusion": {f"{t}->{p}": v for (t, p), v in sorted(conf.items()) if t != p},
    }


def scenario_events():
    """The demo's 8 steps as change events (each diffed against the file just before the step)."""
    from knowledge.scenario import run_demo
    exp = json.loads((Path(run_demo.__file__).with_name("expected.json")).read_text(encoding="utf-8"))["steps"]
    exp = [st for st in exp if st["step"] <= 8]     # the model card replays the 8 sequential steps; 9 and 10 reset in between
    tmp = Path(tempfile.mkdtemp(prefix="clf_demo_"))
    prot = tmp / "protected"
    shutil.copytree(run_demo.BASELINE_DIR, prot)
    saved = run_demo.PROTECTED, run_demo.NOTES
    run_demo.PROTECTED, run_demo.NOTES = prot, tmp / "notes.md"

    def snap():
        return {str(p.relative_to(prot)): p.read_bytes() for p in prot.rglob("*") if p.is_file()}
    out = []
    try:
        for st in exp:
            before = snap()
            with contextlib.redirect_stdout(io.StringIO()):
                run_demo.STEPS[st["step"]][3]()
            after = snap()
            for rel in sorted(set(before) | set(after)):
                if before.get(rel) == after.get(rel):
                    continue
                kind = "created" if rel not in before else "deleted" if rel not in after else "modified"
                ev = dataset.to_event(rel, kind, before.get(rel, b""), after.get(rel, b""))
                info = st if rel == st["path"] else st.get("also", {})
                attack = st["actor"] == "Attacker"
                out.append({"step": st["step"], "path": rel, "event": ev, "attack": attack,
                            "technique": info.get("technique_id"), "notes_era": info.get("expected_verdict")})
    finally:
        run_demo.PROTECTED, run_demo.NOTES = saved
        shutil.rmtree(tmp, ignore_errors=True)
    return out


def demo_check(model: LogReg) -> list[dict]:
    th = classifier.thresholds(model)
    rows = []
    for item in scenario_events():
        pred = classifier.predict_change(item["event"], model)
        v = decide(pred["p_malicious"], th)
        safe = (v == "DANGEROUS") if item["attack"] else (v != "DANGEROUS")
        rows.append({"step": item["step"], "path": item["path"], "truth": "attack" if item["attack"] else "legit",
                     "verdict": v, "p_malicious": pred["p_malicious"], "technique": pred["technique"],
                     "expected_technique": item["technique"], "notes_era": item["notes_era"], "correct": safe,
                     "evidence": max(pred["hunks"], key=lambda h: h["p_malicious"])["evidence"],
                     "signals": max(pred["hunks"], key=lambda h: h["p_malicious"])["signals"]})
    return rows


def write_card(meta: dict, demo: list[dict]) -> None:
    h, u = meta["holdout"], meta["unseen_vocab"]

    def pct(x):
        return "n/a" if x is None else f"{x * 100:.1f}%"
    lines = [
        "# Change classifier: model card", "",
        f"Generated by `python -m brain.classifier.train` on {meta['trained_at']} "
        f"({meta['train_seconds']:.0f} s on this laptop, pure Python, no GPU).", "",
        "## What it is",
        "- Multinomial logistic regression over sparse features of each changed line (words and word pairs, "
        "setting name + old/new value, section, SSH key comment, hosts entries, IP/URL/IBAN classes, whether a value "
        "was replaced by a different one) plus its hunk and file (path, size, entropy before/after).",
        f"- {len(CLASSES)} classes: benign + {len(CLASSES) - 1} MITRE ATT&CK techniques: "
        + ", ".join(f"{c} ({dataset.LABELS[c]})" for c in CLASSES if c != BENIGN) + ".",
        f"- Trained on {meta['train_changes']} synthetic labelled changes ({meta['train_hunks']} changed lines, "
        f"{meta['features']} features). The change notes file is NOT an input.", "",
        "## Decision rule",
        "- P(malicious) = 1 - P(benign) for each changed line; a hunk gets its worst line, the change its worst hunk.",
        f"- P >= {meta['thresholds']['theirs']:.2f} → **DANGEROUS** (offer to revert those hunks / restore the file); "
        f"P <= {meta['thresholds']['ours']:.2f} → **SAFE** (offer to accept); otherwise **REVIEW** (operator decides).",
        "", "## Accuracy (data the model never trained on)", "",
        "| test set | hunks | hunk accuracy | technique accuracy | decided automatically | accuracy of automatic decisions | attacks accepted | benign changes reverted |",
        "|---|---|---|---|---|---|---|---|",
        f"| held-out 20% | {h['hunks']} | {pct(h['hunk_accuracy'])} | {pct(h['technique_accuracy'])} | {pct(h['auto_decided'])} | "
        f"{pct(h['auto_decision_accuracy'])} | {h['attacks_accepted']} | {h['benign_reverted']} |",
        f"| unseen names/hosts/sections | {u['hunks']} | {pct(u['hunk_accuracy'])} | {pct(u['technique_accuracy'])} | "
        f"{pct(u['auto_decided'])} | {pct(u['auto_decision_accuracy'])} | {u['attacks_accepted']} | {u['benign_reverted']} |",
        "", "Per class on the held-out set (recall / precision):", "",
        "| class | support | recall | precision |", "|---|---|---|---|",
        *[f"| {c} {dataset.LABELS[c]} | {v['support']} | {pct(v['recall'])} | {pct(v['precision'])} |"
          for c, v in h["per_class"].items()],
        "", "## Demo scenario (out of sample: its lines are not in the training data)", "",
        "| step | file | truth | model verdict | P(malicious) | technique | expected technique | verdict with notes (old) | ok |",
        "|---|---|---|---|---|---|---|---|---|",
        *[f"| {r['step']} | {r['path']} | {r['truth']} | {r['verdict']} | {r['p_malicious']:.3f} | "
          f"{r['technique'] if r['verdict'] != 'SAFE' else '-'} | {r['expected_technique'] or '-'} | {r['notes_era']} | "
          f"{'yes' if r['correct'] else 'NO'} |" for r in demo],
        "", "## Limits (say these out loud)",
        "- The training data is synthetic: generated by our own templates during the hackathon. Real deployments "
        "should retrain on the organisation's own labelled change history.",
        "- A content model cannot know who made a change. An attacker who writes an SSH key with an ordinary-looking "
        "name, or a 'routine-looking' value, can get a low score. That is why middle scores go to the operator "
        "(REVIEW) instead of being decided automatically.",
        "- Accuracy on unseen vocabulary is lower than on the held-out set: the model generalises from word "
        "pieces it knows, not from understanding.", "",
    ]
    CARD.write_text("\n".join(lines), encoding="utf-8")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--quick", action="store_true", help="smaller data for a fast check")
    ap.add_argument("--changes", type=int, default=None, help="number of generated training changes")
    ap.add_argument("--epochs", type=int, default=10)
    ap.add_argument("--no-save", action="store_true")
    args = ap.parse_args(argv)
    n = args.changes or (1500 if args.quick else 6000)
    th = dict(classifier.DEFAULT_THRESHOLDS)

    def log(msg):
        print(msg, flush=True)

    t0 = time.time()
    log(f"generating {n} labelled changes ...")
    data = dataset.generate(n, seed=1)
    rnd = random.Random(7)
    idx = list(range(len(data)))
    rnd.shuffle(idx)
    cut = int(len(idx) * 0.8)
    train, test = [data[i] for i in idx[:cut]], [data[i] for i in idx[cut:]]

    log("1/3 held-out test: training on 80% ...")
    X, y = samples_of(train)
    m_eval = LogReg.fit(X, y, CLASSES, epochs=args.epochs, log=log)
    holdout = evaluate(m_eval, test, th)
    log(f"   held-out line accuracy {holdout['line_accuracy']:.4f}, hunk accuracy {holdout['hunk_accuracy']:.4f}, technique {holdout['technique_accuracy']:.4f}, "
        f"attacks accepted {holdout['attacks_accepted']}, benign reverted {holdout['benign_reverted']}")

    log("2/3 unseen-vocabulary test ...")
    tr2 = dataset.generate(n, seed=2, vocab="train")
    te2 = dataset.generate(max(300, n // 4), seed=3, vocab="test")
    X2, y2 = samples_of(tr2)
    m_vocab = LogReg.fit(X2, y2, CLASSES, epochs=args.epochs)
    unseen = evaluate(m_vocab, te2, th)
    log(f"   unseen-vocab hunk accuracy {unseen['hunk_accuracy']:.4f}, technique {unseen['technique_accuracy']:.4f}, "
        f"attacks accepted {unseen['attacks_accepted']}, benign reverted {unseen['benign_reverted']}")

    log("3/3 final model on all data ...")
    Xa, ya = samples_of(data)
    model = LogReg.fit(Xa, ya, CLASSES, epochs=args.epochs)
    secs = time.time() - t0
    model.meta = {
        "name": "change-classifier (logistic regression)",
        "trained_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "train_seconds": round(secs, 1), "train_changes": len(data), "train_hunks": len(Xa),
        "features": len(model.vocab), "thresholds": th,
        "holdout": {k: v for k, v in holdout.items() if k != "confusion"},
        "unseen_vocab": {k: v for k, v in unseen.items() if k != "confusion"},
    }
    demo = demo_check(model)
    for r in demo:
        log(f"   demo step {r['step']} {r['path']:<30} truth {r['truth']:<6} -> {r['verdict']:<11} "
            f"p={r['p_malicious']:.3f} {r['technique'] if r['verdict'] != 'SAFE' else ''}  {'ok' if r['correct'] else 'WRONG'}"
            f"  | {'; '.join(r['signals'])}")
    model.meta["demo"] = [{k: r[k] for k in ("step", "path", "truth", "verdict", "p_malicious", "technique", "correct")}
                          for r in demo]
    if not args.no_save:
        model.save(classifier.MODEL_PATH)
        write_card(model.meta, demo)
        log(f"saved {classifier.MODEL_PATH} ({classifier.MODEL_PATH.stat().st_size // 1024} KB) and {CARD}")
    log(f"held-out confusions: {holdout['confusion']}")
    log(f"unseen-vocab confusions: {unseen['confusion']}")
    log(f"done in {time.time() - t0:.0f} s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
