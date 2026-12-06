"""Verdict validation (CONTRACTS §6). Pure functions, no I/O. Change notes play no part.

Always validate against the FULL change (never the copy truncated for the LLM).
"""
from __future__ import annotations

from typing import Any, Iterable

VERDICTS = ("SAFE", "REVIEW", "DANGEROUS")
DECIDED_BY = ("rules", "classifier", "agent")
CONFIDENCES = ("low", "medium", "high")
ACTION_TYPES = ("accept", "revert_hunks", "restore_file", "ask_human")
MIN_FRAGMENT = 8


def norm(text: str) -> str:
    """Whitespace-normalise a line for comparison."""
    return " ".join(str(text).split())


def hunk_texts(change: dict, hunk_id: int) -> list[str]:
    for h in change.get("hunks") or []:
        if h.get("hunk_id") == hunk_id:
            return [ln.get("text", "") for ln in h.get("lines") or []]
    return []


def hunk_ids(change: dict) -> list[int]:
    return [h["hunk_id"] for h in change.get("hunks") or [] if "hunk_id" in h]


def evidence_in_hunk(change: dict, hunk_id: int, text: str) -> bool:
    wanted = norm(text)
    if not wanted:
        return False
    # CONTRACTS §6: the text must "appear verbatim in the hunks" - a whole line or an exact fragment of one
    # (fragments save the small model from copying 500-character keys; very short ones prove nothing).
    return any(t == text or norm(t) == wanted or (len(wanted) >= MIN_FRAGMENT and wanted in norm(t))
               for t in hunk_texts(change, hunk_id))


def validate_verdict(
    verdict: dict,
    change: dict,
    seen_sources: Iterable[tuple[str, str]],
    *,
    decided_by: str | None = None,
) -> list[str]:
    """Return a list of human-readable errors (empty list = valid).

    Rules (CONTRACTS §6): evidence lines must exist in that hunk; sources must have been returned by a
    tool in this run; hunk_ids must belong to the change; DANGEROUS needs >=1 evidence line (unless the file has no text hunks) and >=1 source;
    SAFE decided by the agent needs >=1 evidence line (a SAFE from the classifier rests on its score).
    `decided_by` defaults to verdict["decided_by"]."""
    errors: list[str] = []
    if not isinstance(verdict, dict):
        return ["verdict must be an object"]
    decided_by = decided_by or verdict.get("decided_by")

    sources_seen = {(f, norm(s)) for f, s in seen_sources}
    valid_hunks = set(hunk_ids(change))

    v = verdict.get("verdict")
    if v not in VERDICTS:
        errors.append(f"verdict must be one of {list(VERDICTS)}, got {v!r}")
    if verdict.get("confidence") not in CONFIDENCES:
        errors.append(f"confidence must be one of {list(CONFIDENCES)}, got {verdict.get('confidence')!r}")
    if not str(verdict.get("reason") or "").strip():
        errors.append("reason must be a non-empty string")

    evidence = verdict.get("evidence", [])
    if not isinstance(evidence, list):
        errors.append("evidence must be a list")
        evidence = []
    for i, e in enumerate(evidence):
        if not isinstance(e, dict) or "hunk_id" not in e or not e.get("text"):
            errors.append(f"evidence[{i}] must have hunk_id and a line number that exists in that hunk")
            continue
        if e["hunk_id"] not in valid_hunks:
            errors.append(f"evidence[{i}]: hunk_id {e['hunk_id']!r} does not exist in {change.get('change_id')} "
                          f"(hunks: {sorted(valid_hunks)})")
        elif not evidence_in_hunk(change, e["hunk_id"], e["text"]):
            errors.append(f"evidence[{i}]: text not found verbatim in hunk {e['hunk_id']}: {str(e['text'])[:80]!r}")

    sources = verdict.get("sources", [])
    if not isinstance(sources, list):
        errors.append("sources must be a list")
        sources = []
    for i, s in enumerate(sources):
        if not isinstance(s, dict) or "source_file" not in s or "section" not in s:
            errors.append(f"sources[{i}] must have source_file and section")
        elif (s["source_file"], norm(s["section"])) not in sources_seen:
            errors.append(f"sources[{i}]: ({s['source_file']!r}, {s['section']!r}) was not returned by "
                          "search_playbooks/get_technique in this run")

    action = verdict.get("recommended_action")
    if not isinstance(action, dict) or action.get("type") not in ACTION_TYPES:
        errors.append(f"recommended_action.type must be one of {list(ACTION_TYPES)}")
    elif action["type"] == "revert_hunks":
        ids = action.get("hunk_ids")
        if not isinstance(ids, list) or not ids:
            errors.append("recommended_action.hunk_ids must be a non-empty list for revert_hunks")
        else:
            bad = [h for h in ids if h not in valid_hunks]
            if bad:
                errors.append(f"recommended_action.hunk_ids {bad} do not exist (hunks: {sorted(valid_hunks)})")

    if "decided_by" in verdict and verdict["decided_by"] not in DECIDED_BY:
        errors.append(f"decided_by must be one of {list(DECIDED_BY)}")
    score = verdict.get("classifier_score")
    if score is not None and not (isinstance(score, (int, float)) and not isinstance(score, bool)
                                  and 0.0 <= score <= 1.0):
        errors.append("classifier_score must be a number between 0 and 1, or null")

    if v == "DANGEROUS":
        if not evidence and valid_hunks:     # an encrypted/binary file has no lines to quote
            errors.append("DANGEROUS requires at least one evidence line (hunk_id + line number)")
        if not sources:
            errors.append("DANGEROUS requires at least one source from search_playbooks/get_technique")
    if v == "SAFE" and decided_by == "agent" and not evidence and valid_hunks:
        errors.append("SAFE requires at least one evidence line (hunk_id + line number) showing why it is routine")

    return errors


MIN_DANGER_LINE_SCORE = 0.5


def check_agent_escalation(verdict: dict, pred: dict | None) -> list[str]:
    """The agent may settle a middle-band change, but DANGEROUS must rest on a changed line that the classifier
    itself found more likely malicious than not (score >= 0.5). Otherwise the right answer is REVIEW: a plain
    addition with no sign of attack is a question for the operator, not an alarm. No classifier scores: no check."""
    if not pred or verdict.get("verdict") != "DANGEROUS":
        return []
    scored: dict[int, list[tuple[str, float]]] = {}
    for h in pred.get("hunks", []):
        scored[h.get("hunk_id")] = [(ln.get("text") or "", ln.get("p_malicious", 0.0)) for ln in h.get("lines", [])]
    if not scored or not any(scored.values()):
        return []
    best = 0.0
    for e in verdict.get("evidence") or []:
        want = norm(e.get("text", "")) if isinstance(e, dict) else ""
        for text, p in scored.get(e.get("hunk_id") if isinstance(e, dict) else None, []):
            if want and (norm(text) == want or want in norm(text) or norm(text) in want):
                best = max(best, p)
    if best >= MIN_DANGER_LINE_SCORE:
        return []
    return [f"DANGEROUS is not supported: the classifier scored the evidence lines at {best:.2f} (needs >= "
            f"{MIN_DANGER_LINE_SCORE}). Without a concrete sign of attack the verdict is REVIEW (ask the operator)."]


def is_valid(verdict: dict, change: dict, seen_sources, **kw) -> bool:
    return not validate_verdict(verdict, change, seen_sources, **kw)


def forced_review(change_id: str, errors: list[str], reason: str | None = None, *, decided_by: str = "rules",
                  classifier_score: float | None = None, evidence: list[dict] | None = None) -> dict[str, Any]:
    """Fallback verdict when the model fails validation twice or cannot run (§6): REVIEW, ask the operator."""
    return {
        "change_id": change_id,
        "verdict": "REVIEW",
        "confidence": "low",
        "reason": reason or "Automatic verdict could not be validated; operator review required.",
        "evidence": list(evidence or []),
        "sources": [],
        "recommended_action": {"type": "ask_human"},
        "decided_by": decided_by,
        "classifier_score": classifier_score,
        "validation_errors": list(errors),
    }


_RANK = {"SAFE": 0, "REVIEW": 1, "DANGEROUS": 2}


def normalise(verdict: dict, change: dict) -> dict:
    """Post-process a validated agent verdict.

    If the model also gave optional per-hunk judgements (`hunk_verdicts`), the overall verdict is the
    worst across hunks and a revert action covers only the non-SAFE hunks. The field is then dropped
    so the stored verdict matches CONTRACTS §6 exactly.
    """
    v = dict(verdict)
    hv = v.pop("hunk_verdicts", None)
    if isinstance(hv, list) and hv:
        valid = set(hunk_ids(change))
        per = {h.get("hunk_id"): h.get("verdict") for h in hv if isinstance(h, dict)}
        per = {k: x for k, x in per.items() if k in valid and x in _RANK}
        if per:
            worst = max(per.values(), key=_RANK.get)
            bad = sorted(k for k, x in per.items() if x != "SAFE")
            if _RANK[worst] > _RANK.get(v.get("verdict"), 0):
                v["verdict"] = worst
            act = v.get("recommended_action") or {}
            if bad and act.get("type") in ("revert_hunks", "ask_human", "accept") and v["verdict"] != "SAFE":
                v["recommended_action"] = {"type": "revert_hunks", "hunk_ids": bad}                     if v["verdict"] == "DANGEROUS" or act.get("type") == "revert_hunks" else act
    return v
