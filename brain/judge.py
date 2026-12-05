"""Guided pipeline that judges one change: code fetches the facts, the LLM only decides."""
from __future__ import annotations

import json
import logging
import re
from typing import Awaitable, Callable

from brain import prompts, validate
from brain.llm import LLMUnavailable
from brain.registry import Registry, RunContext, truncate_for_llm

log = logging.getLogger("brain.judge")
Emit = Callable[[dict], Awaitable[None]]

LEVEL = {"OURS": "green", "UNEXPLAINED": "yellow", "THEIRS": "red"}
NOTES_WINDOW_MIN = 60 * 24 * 365      # "large" lookback: notes are filtered by path, not by age
MAX_SUBMIT_FAILURES = 2
UNAVAILABLE_TEXT = "⚠️ Local model unavailable — showing rule-based verdicts only.\n"


def _query(change: dict) -> str:
    added = [ln["text"].strip()[:60] for h in change.get("hunks", []) for ln in h["lines"] if ln["op"] == "+"]
    return " ".join([change["path"], *added[:3]])


async def _llm_call(llm, registry: Registry, messages: list, tools: list, step: int):
    resp = await llm.chat(messages, tools)
    registry.audit("llm_called", {"model": resp.model or getattr(llm, "model", ""), "step": step,
                                  "latency_ms": int(resp.latency * 1000),
                                  "prompt_tokens": resp.prompt_eval_count, "completion_tokens": resp.eval_count})
    return resp


def _encrypted_verdict(change: dict, technique: dict, search: dict) -> dict:
    src = None
    if technique.get("source_file"):
        src = {"source_file": technique["source_file"], "section": technique.get("section", ""),
               "technique_id": technique.get("technique_id", "T1486")}
    elif search.get("results"):
        r = search["results"][0]
        src = {"source_file": r["source_file"], "section": r["section"], "technique_id": r.get("technique_id")}
    sources = [src] if src else []
    return {
        "verdict": "THEIRS", "confidence": "high",
        "reason": (f"{change['path']} now looks encrypted (entropy {change.get('entropy_before')} -> "
                   f"{change.get('entropy_after')}), matching Data Encrypted for Impact (T1486). Restore from backup."),
        "evidence": [], "matched_note_ids": [], "sources": sources,
        "recommended_action": {"type": "restore_file"},
    }


def _rule_based(change: dict, notes: dict) -> dict:
    """No-model verdict. Never trusts a note just because it targets the same file: every hunk with added
    lines must share a distinctive word with a note, otherwise that hunk stays UNEXPLAINED."""
    ns = notes.get("notes", [])
    matched, uncovered = validate.hunk_coverage(change, {n["note_id"]: n["text"] for n in ns})
    if ns and matched and not uncovered:
        return {"verdict": "OURS", "confidence": "low",
                "reason": "Rule-based (no model): every changed hunk shares details with a change note.",
                "evidence": [], "matched_note_ids": sorted(matched), "sources": [],
                "recommended_action": {"type": "accept"}}
    why = "no change note explains it" if not uncovered or not ns else \
        f"hunk(s) {', '.join(str(i) for i, _ in uncovered)} are not covered by any note"
    return {"verdict": "UNEXPLAINED", "confidence": "low",
            "reason": f"Rule-based (no model): {why} in {change['path']}.",
            "evidence": [{"hunk_id": i, "text": t} for i, t in uncovered],
            "matched_note_ids": sorted(matched), "sources": [],
            "recommended_action": {"type": "ask_human"}}


# Known attack patterns for the no-model fallback: (technique, what it is, path test, line regex,
# context regex that some line of the hunk must match, or None). Only lines that share no word
# with any change note count, so an announced change is never called an attack by these rules.
ATTACK_PATTERNS = [
    ("T1098.004", "an SSH key nobody announced", re.compile(r"authorized_keys"),
     re.compile(r"^\s*(ssh-(rsa|ed25519|dss)|ecdsa-sha2-\S+|sk-\S+)\s+\S+"), None),
    ("T1053.003", "a scheduled job that downloads and runs code", re.compile(r"cron"),
     re.compile(r"(curl|wget|fetch)\b.*\|\s*(ba|z|da)?sh\b|/dev/tcp/|\bnc\b.*-e\s", re.I), None),
    ("T1685", "logging or auditing switched off", re.compile(r"."),
     re.compile(r"^\s*(enabled|enable|active)\s*[:=]\s*(false|off|no|0)\b", re.I),
     re.compile(r"\b(log|logging|audit\w*)\s*[:=]?\s*$", re.I)),
    ("T1565.001", "changed payment details", re.compile(r"financ|invoice|payment|bank", re.I),
     re.compile(r"\b[A-Z]{2}\d{2}(\s?[0-9A-Z]{4}){3,}"), None),
    ("T1486", "a ransom note", re.compile(r"."),
     re.compile(r"files\s+(have\s+been|are|were)\s+encrypted|decrypt(ion)?\s+key|ransom|bitcoin|\.onion\b", re.I),
     None),
]


def _attack_hits(change: dict, notes: dict) -> list[tuple[str, str, int, str]]:
    """[(technique_id, label, hunk_id, line)] for added lines that match a known attack pattern and
    share no distinctive word with any change note."""
    note_tokens = set().union(*(validate.tokens(n.get("text", "")) for n in notes.get("notes", []))) \
        if notes.get("notes") else set()
    hits = []
    for tid, label, path_re, line_re, ctx_re in ATTACK_PATTERNS:
        if not path_re.search(change.get("path", "")):
            continue
        for h in change.get("hunks") or []:
            lines = h.get("lines") or []
            if ctx_re and not any(ctx_re.search(ln.get("text", "")) for ln in lines):
                continue
            for ln in lines:
                text = ln.get("text", "")
                if ln.get("op") == "+" and line_re.search(text) and not (validate.tokens(text) & note_tokens):
                    hits.append((tid, label, h["hunk_id"], text))
                    break  # one line per hunk is enough evidence
    return hits


async def _source_for(tid: str, search: dict, ctx: RunContext, emit: Emit, registry: Registry) -> dict | None:
    """A citable source for technique `tid`: a runbook section the search already returned, else
    one from a search by ID, else the MITRE entry. Every one is returned by a tool in this run."""
    def pick(results):
        mine = [r for r in results or [] if r.get("technique_id") == tid]
        mine.sort(key=lambda r: ("runbooks/" not in r["source_file"], "response" not in r["section"].lower()))
        return mine[0] if mine else None

    r = pick(search.get("results"))
    if r is None:
        more = await registry.dispatch("search_playbooks", {"query": tid, "k": 5}, ctx, emit)
        r = pick(more.get("results") if "error" not in more else [])
    if r is None:
        tech = await registry.dispatch("get_technique", {"technique_id": tid}, ctx, emit)
        if "error" in tech or not tech.get("source_file"):
            return None
        r = {"source_file": tech["source_file"], "section": tech.get("section", ""),
             "technique_id": tech.get("technique_id", tid)}
    return {"source_file": r["source_file"], "section": r["section"], "technique_id": r.get("technique_id") or tid}


async def _rule_based_attack(change: dict, notes: dict, search: dict, ctx: RunContext, emit: Emit,
                             registry: Registry) -> dict | None:
    """THEIRS without a model when an unannounced line matches a known attack pattern (with a cited source)."""
    hits = _attack_hits(change, notes)
    sources, evidence, labels, hunks = [], [], [], []
    for tid, label, hunk_id, text in hits:
        src = await _source_for(tid, search, ctx, emit, registry)
        if src is None:
            continue  # nothing to cite: leave it to the UNEXPLAINED rule
        if src not in sources:
            sources.append(src)
        evidence.append({"hunk_id": hunk_id, "text": text})
        labels.append(f"{label} ({tid})")
        hunks.append(hunk_id)
    if not evidence:
        return None
    return {"verdict": "THEIRS", "confidence": "medium",
            "reason": (f"Rule-based (no model): {'; '.join(dict.fromkeys(labels))} in {change['path']}, "
                       "and no change note explains it."),
            "evidence": evidence, "matched_note_ids": [], "sources": sources,
            "recommended_action": {"type": "revert_hunks", "hunk_ids": sorted(set(hunks))}}


async def judge_change(change_id: str, emit: Emit, ctx: RunContext | None, *, registry: Registry, llm,
                       config: dict) -> dict | None:
    """Judge one change; saves the verdict, sets status 'judged', emits verdict + alert. Returns the verdict."""
    ctx = ctx or RunContext()
    ctx.change_id = change_id
    ctx.verdict = None
    change = await registry.dispatch("get_change", {"change_id": change_id}, ctx, emit)
    if "error" in change:
        await emit({"type": "text", "text": f"Cannot judge {change_id}: {change['error']}\n"})
        return None
    notes = await registry.dispatch("get_change_notes", {"path": change["path"], "since_minutes": NOTES_WINDOW_MIN},
                                    ctx, emit)
    query = ("ransomware data encrypted for impact T1486 " + change["path"]) if change.get("looks_encrypted")         else _query(change)
    search = await registry.dispatch("search_playbooks", {"query": query, "k": 3}, ctx, emit)
    notes = notes if "error" not in notes else {"notes": []}
    search = search if "error" not in search else {"results": []}

    verdict: dict | None = None
    errors: list[str] = []
    forced = False
    try:
        if change.get("looks_encrypted"):
            tech = await registry.dispatch("get_technique", {"technique_id": "T1486"}, ctx, emit)
            verdict = _encrypted_verdict(change, tech if "error" not in tech else {}, search)
            errors = validate.validate_verdict(verdict, change, ctx.seen_sources, ctx.seen_notes)
            if errors:
                verdict = None
        else:
            verdict, errors = await _llm_pipeline(change, notes, search, ctx, emit, registry, llm, config)
    except LLMUnavailable as exc:
        log.warning("LLM unavailable: %s", exc)
        await emit({"type": "text", "text": UNAVAILABLE_TEXT})
        verdict = await _rule_based_attack(change, notes, search, ctx, emit, registry)
        if verdict is None or validate.validate_verdict(verdict, change, ctx.seen_sources, ctx.seen_notes):
            verdict = _rule_based(change, notes)
        errors = validate.validate_verdict(verdict, change, ctx.seen_sources, ctx.seen_notes)
        if errors:
            verdict = None

    if ctx.verdict is None:      # not yet saved by submit_verdict
        if verdict is None:
            verdict = validate.forced_unexplained(change_id, errors)
            forced = True
        final = validate.normalise(verdict, change, ctx.note_texts)
        registry.save_verdict(change_id, final, ctx, errors=errors if forced else [], valid=not forced)
    saved = ctx.verdict
    assert saved is not None
    if change.get("status") in ("pending", "processing"):     # never reopen a reverted/accepted change
        registry.backend.set_change_status(change_id, "judged")
    await emit({"type": "verdict", "verdict": saved})
    await emit({"type": "alert", "level": LEVEL[saved["verdict"]],
                "title": f"{saved['verdict']}: {change['path']}", "verdict_id": saved["verdict_id"]})
    return saved


async def _llm_pipeline(change, notes, search, ctx, emit, registry: Registry, llm, config):
    messages = [{"role": "system", "content": prompts.JUDGE_SYSTEM},
                {"role": "user", "content": prompts.judge_user_message(change, notes, search)}]
    tools = registry.ollama_tools(only=["submit_verdict", "search_playbooks", "get_technique"])
    max_steps = int(config.get("max_agent_steps", 8))
    failures, nudged, last_call, dups = 0, False, None, 0
    errors: list[str] = []
    for step in range(1, max_steps + 1):
        resp = await _llm_call(llm, registry, messages, tools, step)
        messages.append({"role": "assistant", "content": "" if resp.tool_calls else resp.content,   # drop leaked reasoning
                         **({"tool_calls": [{"function": {"name": c["name"], "arguments": c["arguments"]}}
                                            for c in resp.tool_calls]} if resp.tool_calls else {})})
        if not resp.tool_calls:
            if nudged:
                errors = ["model did not call submit_verdict"]
                break
            nudged = True
            messages.append({"role": "user", "content": "Call submit_verdict now with your verdict."})
            continue
        for call in resp.tool_calls:
            key = (call["name"], json.dumps(call["arguments"], sort_keys=True, default=str))
            if key == last_call and call["name"] != "submit_verdict":
                dups += 1
                messages.append({"role": "tool", "tool_name": call["name"],
                                 "content": json.dumps({"error": "repeated identical call; call submit_verdict now"})})
                continue
            last_call = key
            result = await registry.dispatch(call["name"], call["arguments"], ctx, emit)
            messages.append({"role": "tool", "tool_name": call["name"],
                             "content": json.dumps(truncate_for_llm(result), ensure_ascii=False, default=str)})
            if call["name"] == "submit_verdict":
                if result.get("ok"):
                    return None, []
                failures += 1
                errors = list(result.get("errors", []))
                if failures >= MAX_SUBMIT_FAILURES:
                    return None, errors
        if dups >= 2:
            errors = errors or ["model repeated identical tool calls"]
            break
    else:
        errors = errors or ["max_agent_steps reached without a valid verdict"]
    return None, errors
