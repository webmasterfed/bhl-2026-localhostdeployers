"""Verdict validation (CONTRACTS §6). Pure functions, no I/O.

Always validate against the FULL change (never the copy truncated for the LLM).
"""
from __future__ import annotations

from typing import Any, Iterable

VERDICTS = ("OURS", "UNEXPLAINED", "THEIRS")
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


_GENERIC = {"ssh", "rsa", "ed25519", "ecdsa", "added", "changed", "change", "file", "line", "true", "false", "with",
            "from", "that", "this", "because", "user", "new", "the", "and", "for"}


def tokens(text: str) -> set[str]:
    import re
    return {t for t in re.findall(r"[a-z0-9][a-z0-9_.-]{2,}", str(text).lower()) if t not in _GENERIC}


def hunk_coverage(change: dict, note_texts: dict[str, str]) -> tuple[set[str], list[tuple[int, str]]]:
    """Which notes share a distinctive word with each hunk that adds lines, and which such hunks no note covers.

    Returns (matched note ids, [(hunk_id, first added line)] of uncovered hunks)."""
    note_tokens = {nid: tokens(t) for nid, t in note_texts.items()}
    matched: set[str] = set()
    uncovered: list[tuple[int, str]] = []
    for h in change.get("hunks") or []:
        added = [ln.get("text", "") for ln in h.get("lines") or [] if ln.get("op") == "+"]
        if not added:
            continue
        toks = set().union(*(tokens(a) for a in added))
        hit = {nid for nid, nt in note_tokens.items() if toks & nt}
        if hit:
            matched |= hit
        else:
            uncovered.append((h["hunk_id"], added[0]))
    return matched, uncovered


def validate_verdict(
    verdict: dict,
    change: dict,
    seen_sources: Iterable[tuple[str, str]],
    seen_note_ids: Iterable[str],
    note_texts: dict[str, str] | None = None,
    *,
    ours_needs_note: bool = True,
) -> list[str]:
    """Return a list of human-readable errors (empty list = valid).

    ours_needs_note=False is for verdicts decided by the trained classifier: there OURS rests on the
    model's prediction, not on a change note; every other check still applies."""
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
        if not isinstance(e, dict) or "hunk_id" not in e or not e.get("text"):
            errors.append(f"evidence[{i}] must have hunk_id and a line number that exists in that hunk")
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
    if v == "OURS" and not notes and ours_needs_note:
        errors.append("OURS requires at least one matched_note_ids entry")
    if v == "OURS" and notes and note_texts is not None:
        _, unc = hunk_coverage(change, {n: note_texts[n] for n in notes if n in note_texts})
        if unc:
            errors.append("OURS is wrong: hunk(s) " + ", ".join(str(i) for i, _ in unc) +
                          " add lines that none of the matched notes explain; use UNEXPLAINED or THEIRS "
                          "and revert those hunks")

    return errors


def is_valid(verdict: dict, change: dict, seen_sources, seen_note_ids, note_texts=None) -> bool:
    return not validate_verdict(verdict, change, seen_sources, seen_note_ids, note_texts)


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


def narrow_revert(v: dict, change: dict, note_texts: dict[str, str] | None) -> None:
    """Small models revert every hunk they mention. Keep only hunks that the matched notes do NOT explain
    (plus hunks that only remove lines), so a legitimate edit in the same file survives the revert."""
    act = v.get("recommended_action") or {}
    if act.get("type") != "revert_hunks" or note_texts is None or v.get("verdict") == "OURS":
        return
    matched = {n: note_texts[n] for n in v.get("matched_note_ids") or [] if n in note_texts}
    _, unc = hunk_coverage(change, matched)
    bad = {i for i, _ in unc} | {h["hunk_id"] for h in change.get("hunks") or []
                                 if not any(ln.get("op") == "+" for ln in h.get("lines") or [])}
    keep = [h for h in act.get("hunk_ids") or [] if h in bad]
    if keep and keep != act["hunk_ids"]:
        v["recommended_action"] = {"type": "revert_hunks", "hunk_ids": keep}


def normalise(verdict: dict, change: dict, note_texts: dict[str, str] | None = None) -> dict:
    """Post-process a validated LLM verdict.

    If the model also gave optional per-hunk judgements (`hunk_verdicts`), the overall verdict is the
    worst across hunks and a revert action covers only the non-OURS hunks. The field is then dropped
    so the stored verdict matches CONTRACTS §6 exactly.
    """
    v = dict(verdict)
    narrow_revert(v, change, note_texts)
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
