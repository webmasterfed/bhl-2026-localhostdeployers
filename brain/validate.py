"""Verdict validation (CONTRACTS §6). Pure functions, no I/O.

Always validate against the FULL change (never the copy truncated for the LLM).
"""
from __future__ import annotations

from typing import Any, Iterable

VERDICTS = ("OURS", "UNEXPLAINED", "THEIRS")
CONFIDENCES = ("low", "medium", "high")
ACTION_TYPES = ("accept", "revert_hunks", "restore_file", "ask_human")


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
    return any(t == text or norm(t) == wanted for t in hunk_texts(change, hunk_id))


def validate_verdict(
    verdict: dict,
    change: dict,
    seen_sources: Iterable[tuple[str, str]],
    seen_note_ids: Iterable[str],
) -> list[str]:
    """Return a list of human-readable errors (empty list = valid)."""
    errors: list[str] = []
    if not isinstance(verdict, dict):
        return ["verdict must be an object"]

    sources_seen = {(f, norm(s)) for f, s in seen_sources}
    notes_seen = set(seen_note_ids)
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
        if not isinstance(e, dict) or "hunk_id" not in e or "text" not in e:
            errors.append(f"evidence[{i}] must have hunk_id and text")
            continue
        if e["hunk_id"] not in valid_hunks:
            errors.append(f"evidence[{i}]: hunk_id {e['hunk_id']!r} does not exist in {change.get('change_id')} "
                          f"(hunks: {sorted(valid_hunks)})")
        elif not evidence_in_hunk(change, e["hunk_id"], e["text"]):
            errors.append(f"evidence[{i}]: text not found verbatim in hunk {e['hunk_id']}: {str(e['text'])[:80]!r}")

    notes = verdict.get("matched_note_ids", [])
    if not isinstance(notes, list):
        errors.append("matched_note_ids must be a list")
        notes = []
    for n in notes:
        if n not in notes_seen:
            errors.append(f"matched_note_ids: {n!r} was not returned by get_change_notes in this run")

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

    if v == "THEIRS" and not sources:
        errors.append("THEIRS requires at least one source from search_playbooks/get_technique")
    if v == "OURS" and not notes:
        errors.append("OURS requires at least one matched_note_ids entry")

    return errors


def is_valid(verdict: dict, change: dict, seen_sources, seen_note_ids) -> bool:
    return not validate_verdict(verdict, change, seen_sources, seen_note_ids)


def forced_unexplained(change_id: str, errors: list[str], reason: str | None = None) -> dict[str, Any]:
    """Fallback verdict used when the model fails validation twice (§6)."""
    return {
        "change_id": change_id,
        "verdict": "UNEXPLAINED",
        "confidence": "low",
        "reason": reason or "Automatic verdict could not be validated; operator review required.",
        "evidence": [],
        "matched_note_ids": [],
        "sources": [],
        "recommended_action": {"type": "ask_human"},
        "validation_errors": list(errors),
    }


_RANK = {"OURS": 0, "UNEXPLAINED": 1, "THEIRS": 2}


def normalise(verdict: dict, change: dict) -> dict:
    """Post-process a validated LLM verdict.

    If the model also gave optional per-hunk judgements (`hunk_verdicts`), the overall verdict is the
    worst across hunks and a revert action covers only the non-OURS hunks. The field is then dropped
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
            bad = sorted(k for k, x in per.items() if x != "OURS")
            if _RANK[worst] > _RANK.get(v.get("verdict"), 0):
                v["verdict"] = worst
            act = v.get("recommended_action") or {}
            if bad and act.get("type") in ("revert_hunks", "ask_human", "accept") and v["verdict"] != "OURS":
                v["recommended_action"] = {"type": "revert_hunks", "hunk_ids": bad} \
                    if v["verdict"] == "THEIRS" or act.get("type") == "revert_hunks" else act
    return v
