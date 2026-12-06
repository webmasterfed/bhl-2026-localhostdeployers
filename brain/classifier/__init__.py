"""Change classifier: a trained model that predicts whether a file change is an attack.

    from brain import classifier
    pred = classifier.predict_change(change)      # change = CONTRACTS §3 event
    pred["p_malicious"], pred["technique"], pred["hunks"]

Every added/removed line is scored; a hunk's score is its worst line, a change's score is its
worst hunk. The model (model.json, trained by `python -m brain.classifier.train`) decides;
nothing here reads the change notes or uses hand-written attack rules.
"""
from __future__ import annotations

import threading
from pathlib import Path

from brain.classifier import features
from brain.classifier.dataset import BENIGN, LABELS
from brain.classifier.model import LogReg

MODEL_PATH = Path(__file__).with_name("model.json")
DEFAULT_THRESHOLDS = {"theirs": 0.85, "ours": 0.15}
_lock = threading.Lock()
_model: LogReg | None = None


class ModelMissing(RuntimeError):
    pass


def load(path: str | Path | None = None) -> LogReg:
    global _model
    with _lock:
        if path is not None:
            return LogReg.load(path)
        if _model is None:
            if not MODEL_PATH.exists():
                raise ModelMissing(f"{MODEL_PATH} not found: run python -m brain.classifier.train")
            _model = LogReg.load(MODEL_PATH)
        return _model


def thresholds(model: LogReg) -> dict:
    return {**DEFAULT_THRESHOLDS, **(model.meta.get("thresholds") or {})}


def _signals(model: LogReg, feats: list[str], towards: int, ref: int, k: int = 3) -> list[str]:
    """The k features that push hardest towards class `towards`; the line's own evidence first,
    file-wide context (path, entropy, size) only when the line itself says little."""
    pos = [f for f, c in model.contributions(feats, towards, ref) if c > 0]
    ordered = [f for f in pos if not features.is_context(f)] + [f for f in pos if features.is_context(f)]
    if any(f in ("enc", "nohunk") for f in pos):
        ordered = pos
    out: list[str] = []
    for f in ordered:
        d = features.describe(f)
        if d not in out:
            out.append(d)
        if len(out) >= k:
            break
    return out


def predict_change(change: dict, model: LogReg | None = None) -> dict:
    """Per-hunk probability (its worst line), most likely technique, the deciding line and why."""
    model = model or load()
    b = model.classes.index(BENIGN)
    hunks = []
    for hs in features.change_samples(change):
        best = None
        lines = []
        for li, text, feats in hs["lines"]:
            p = model.proba(feats)
            pm = 1.0 - p[b]
            ltop = max((i for i in range(len(p)) if i != b), key=lambda i: p[i])
            lines.append({"line": None if li is None else li + 1, "text": text, "p_malicious": round(pm, 4), "technique": model.classes[ltop],
                          "p_technique": round(p[ltop], 4)})
            if best is None or pm > best[0]:
                best = (pm, p, text, feats)
        pm, p, text, feats = best
        top = max((i for i in range(len(p)) if i != b), key=lambda i: p[i])
        ranked = sorted(range(len(p)), key=lambda i: p[i], reverse=True)
        ru = ranked[1]                      # second most likely class overall (may be 'benign')
        malicious = pm >= 0.5
        hunks.append({
            "hunk_id": hs["hunk_id"], "p_malicious": round(pm, 4),
            "technique": model.classes[top], "p_technique": round(p[top], 4),
            "label": LABELS.get(model.classes[top], model.classes[top]),
            "evidence": text or None,
            "lines": lines,
            "runner_up": {"class": model.classes[ru], "label": LABELS.get(model.classes[ru], model.classes[ru]),
                          "probability": round(p[ru], 4)},
            "signals": _signals(model, feats, top, b) if malicious else _signals(model, feats, b, top),
        })
    worst = max(hunks, key=lambda h: h["p_malicious"])
    meta = model.meta or {}
    return {"p_malicious": worst["p_malicious"], "technique": worst["technique"], "label": worst["label"],
            "hunks": hunks, "thresholds": thresholds(model),
            "model": {"name": meta.get("name", "change-classifier"), "trained_at": meta.get("trained_at"),
                      "holdout_accuracy": (meta.get("holdout") or {}).get("hunk_accuracy"),
                      "unseen_vocab_accuracy": (meta.get("unseen_vocab") or {}).get("hunk_accuracy")}}
