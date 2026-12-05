"""Multinomial logistic regression on sparse string features, in plain Python (no numpy needed).

Trained with AdaGrad; the saved model is a JSON file of weights, so the agent loads it offline
in milliseconds. Each prediction comes with per-feature contributions, which explain it.
"""
from __future__ import annotations

import json
import math
import random
from collections import Counter
from operator import add
from pathlib import Path


def _softmax(z: list[float]) -> list[float]:
    m = max(z)
    e = [math.exp(x - m) for x in z]
    s = sum(e)
    return [x / s for x in e]


class LogReg:
    def __init__(self, classes: list[str], vocab: dict[str, int], weights: list[list[float]],
                 bias: list[float], meta: dict | None = None):
        self.classes = classes
        self.vocab = vocab
        self.W = weights
        self.b = bias
        self.meta = meta or {}

    # ------------------------------------------------------------------ training
    @classmethod
    def fit(cls, X: list[list[str]], y: list[str], classes: list[str], *, epochs: int = 12,
            lr: float = 0.4, l2: float = 1e-6, min_count: int = 2, seed: int = 0,
            balance: float = 0.5, log=None) -> "LogReg":
        counts = Counter(f for feats in X for f in set(feats))
        vocab = {f: i for i, f in enumerate(sorted(f for f, n in counts.items() if n >= min_count))}
        C = len(classes)
        ci = {c: i for i, c in enumerate(classes)}
        rows = [[vocab[f] for f in set(feats) if f in vocab] for feats in X]
        ys = [ci[label] for label in y]
        # class weights: rare classes count more (balance=0: none, 1: fully balanced)
        n_c = Counter(ys)
        cw = [((len(ys) / (C * n_c[k])) ** balance) if n_c.get(k) else 1.0 for k in range(C)]
        W = [[0.0] * C for _ in vocab]
        G = [1e-8] * len(vocab)
        b = [0.0] * C
        Gb = 1e-8
        order = list(range(len(rows)))
        rnd = random.Random(seed)
        for ep in range(epochs):
            rnd.shuffle(order)
            loss = 0.0
            for i in order:
                feats, t = rows[i], ys[i]
                z = b[:]
                for j in feats:
                    z = list(map(add, z, W[j]))
                p = _softmax(z)
                loss -= math.log(max(p[t], 1e-12)) * cw[t]
                g = p
                g[t] -= 1.0
                w_t = cw[t]
                g = [x * w_t for x in g]
                gg = sum(x * x for x in g)
                for j in feats:
                    G[j] += gg
                    step = lr / math.sqrt(G[j])
                    W[j] = [w - step * (gk + l2 * w) for w, gk in zip(W[j], g)]
                Gb += gg
                sb = lr / math.sqrt(Gb)
                b = [w - sb * gk for w, gk in zip(b, g)]
            if log:
                log(f"  epoch {ep + 1}/{epochs}: loss {loss / max(1, len(rows)):.4f}")
        return cls(classes, vocab, W, b)

    # ---------------------------------------------------------------- prediction
    def logits(self, feats: list[str]) -> list[float]:
        z = self.b[:]
        for f in set(feats):
            j = self.vocab.get(f)
            if j is not None:
                z = list(map(add, z, self.W[j]))
        return z

    def proba(self, feats: list[str]) -> list[float]:
        return _softmax(self.logits(feats))

    def contributions(self, feats: list[str], cls: int, ref: int = 0) -> list[tuple[str, float]]:
        """How much each feature pushes towards class `cls` rather than class `ref`, largest first."""
        out = []
        for f in set(feats):
            j = self.vocab.get(f)
            if j is not None:
                out.append((f, self.W[j][cls] - self.W[j][ref]))
        out.sort(key=lambda x: -x[1])
        return out

    # --------------------------------------------------------------------- files
    def save(self, path: str | Path, prune: float = 1e-3) -> None:
        weights = {}
        for f, j in self.vocab.items():
            row = self.W[j]
            if max(abs(x) for x in row) >= prune:
                weights[f] = [round(x, 4) for x in row]
        data = {"format": "logreg-v1", "classes": self.classes, "bias": [round(x, 4) for x in self.b],
                "meta": self.meta, "weights": weights}
        Path(path).write_text(json.dumps(data, separators=(",", ":"), sort_keys=True), encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> "LogReg":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        feats = sorted(data["weights"])
        vocab = {f: i for i, f in enumerate(feats)}
        W = [data["weights"][f] for f in feats]
        return cls(data["classes"], vocab, W, data["bias"], data.get("meta"))
